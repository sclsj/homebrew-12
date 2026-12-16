#!/usr/bin/env python3
"""Emit only fixed observations from one failed pinned Brew test invocation."""
import argparse
import errno
import json
import os
from pathlib import Path
import re
import stat


CHUNK = 65536
MAX_COMPILER_LOGS = 4
PHASES = ("ordinary-source-formula-test", "ordinary-poured-formula-test")
COMPILER_LOG = re.compile(r"test\.[0-9]{2}\.(?:clang|clang\+\+|cc|c\+\+|gcc|ld|ld64)\.log\Z")
ANSI_SGR = re.compile(r"\033\[[0-9;]{0,24}m")
# Prefer concrete tool signatures to generic "failed"; a Homebrew wrapper
# print or command echo by itself is not a test-origin diagnostic.
PATTERNS = (
    ("brew-ruby-test-timeout-reported", r"\b(?:Timeout::Error|execution expired|test timed out|test timeout exceeded)\b"),
    ("sandbox-launch-or-initialization-refused",
     r"^(?:sandbox-exec:\s*(?:sandbox_apply|Operation not permitted|Permission denied|execvp)|"
     r"(?:Error:\s*)?(?:The sandbox is not available|Missing sandbox command|Refusing to skip the sandbox|"
     r"Inherited sandbox permits writes))"),
    ("apple-toolchain-selection-refused",
     r"^(?:xcrun:\s*error:|xcode-select:\s*error:|(?:Error:\s*)?Could not find a suitable compiler)"),
    ("brew-test-precondition-refused",
     r"^(?:Error:\s*)?(?:Testing requires the latest version of (?:homebrew/core/)?cheapglk\b|"
     r"(?:homebrew/core/)?cheapglk (?:defines no test|is not linked|is missing test dependencies|has outdated test dependencies)\b)"),
    ("brew-ruby-or-test-bootstrap-error",
     r"\b(?:Bundler::GemNotFound|Bundler::VersionConflict|"
     r"Could not find gem|cannot load such file --|"
     r"Cannot (?:find child processes without [\x60']?pgrep|kill child processes without [\x60']?pkill)|"
     r"Test path is unexpectedly unset)\b"),
    ("brew-test-resource-fetch-error",r"^(?:Error:\s*)?Failed to fetch test resources\.\s*$"),
    ("compiler-header-unavailable",r"(?m):\s*fatal error:\s*['\"<][^\n>'\"]{1,192}[>'\"]\s+file not found\b"),
    ("linker-undefined-symbols",
     r"^Undefined symbols(?: for architecture [A-Za-z0-9_-]{1,24})?:\s*$|"
     r"^(?:ld|ld64):[ \t]*(?:error:[ \t]*)?(?:undefined symbol(?:s)?\b|symbol\(s\) not found\b)"),
    ("linker-library-or-architecture-diagnostic",
     r"^(?:(?:ld|ld64):\s*(?:library(?: not found for| ['\"][^\n'\"]{1,160}['\"] not found)|"
     r"framework(?: not found for| ['\"][^\n'\"]{1,160}['\"] not found)|"
     r"file is incompatible with|building for .{0,100} but (?:attempting to )?link(?:ing)?|"
     r"archive has no table of contents|(?:file|object) was built for))"),
    ("linker-command-rejected",r"^(?:clang|clang\+\+|cc|gcc):\s*error:\s*linker command failed\b"),
    ("compile-error-diagnostic",
     r"^(?:(?:clang|clang\+\+|cc|gcc):\s*(?:fatal )?error:\s*(?!linker command failed)|"
     r"[^\n]{1,240}\.(?:c|h):[0-9]{1,8}(?::[0-9]{1,8})?:\s*(?:fatal )?error:)"),
    ("consumer-runtime-loader-error",
     r"^dyld\[[0-9]{1,12}\]:\s*(?:Library not loaded|Symbol not found|missing symbol called)\b"),
    ("version-banner-assertion-rejected",
     r"^Expected[ \t]+[^\n]{0,240}(?:[\"'/]|\\)1(?:\\)?\.0(?:\\)?\.7[\"'/][^\n]{0,240}"
     r"(?:to match|to include)|"
     r"^Expected[ \t]+[^\n]{0,240}(?:to match|to include)[ \t]+[^\n]{0,120}"
     r"(?:[\"'/]|\\)1(?:\\)?\.0(?:\\)?\.7[\"'/]"),
    ("test-executable-nonzero-exit-assertion",
     r"^Expected:[ \t]*0[ \t]*\n[ \t]*Actual:[ \t]*-?[1-9][0-9]{0,3}[ \t]*$"),
    ("test-assertion-error-unspecified",r"\b(?:Minitest::Assertion|Test::Unit::AssertionFailedError)\b"),
    ("permission-error-reported",r"\b(?:Permission denied|Operation not permitted|Errno::EACCES|Errno::EPERM)\b"),
    ("brew-test-failed-without-specific-error",r"^(?:Error:\s*)?(?:homebrew/core/)?cheapglk:\s*failed\s*$"),
)
RULES = tuple((category,re.compile(pattern,re.M|re.I)) for category,pattern in PATTERNS)
SANDBOX_DENIAL = re.compile(
    r"^(?:[^\n]{0,160}\bSandbox:\s+[^\n]{1,160}\bdeny(?:\([0-9]+\))?\s|"
    r"[ \t]*deny(?:\([0-9]+\))?\s+(?:file-|process-|network-|mach-))",re.M|re.I)


def read_sample(path, *, dir_fd=None):
    """Sample at most 128 KiB from a private regular non-linked log."""
    try:
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=dir_fd)
    except OSError as e:
        return "", ("absent" if e.errno==errno.ENOENT else "refused")
    with os.fdopen(fd,"rb") as f:
        st=os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            return "", "refused"
        head=f.read(CHUNK)
        if not head:
            return "", "empty"
        if st.st_size<=2*CHUNK:
            return (head+f.read(CHUNK)).decode("utf-8",errors="replace"), "complete-bounded"
        f.seek(st.st_size-CHUNK)
        tail=f.read(CHUNK)
        # A partial line at a sample boundary must not look like an anchored diagnostic.
        a,_,_=head.rpartition(b"\n")
        _,_,b=tail.partition(b"\n")
        return (a+b"\n\n"+b).decode("utf-8",errors="replace"), "sampled-head-tail"


def optional_logs(root):
    try:
        directory=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    except OSError:
        return [], "", "unavailable"
    compiler, sandbox = [], ""
    try:
        with os.scandir(directory) as entries:
            names=[]
            for entry in entries:
                if len(names)>=16:
                    return [], "", "directory-entry-budget-exceeded"
                names.append(entry.name)
        for name in sorted(names):
            if COMPILER_LOG.fullmatch(name):
                if len(compiler)>=MAX_COMPILER_LOGS:
                    return [], "", "compiler-log-budget-exceeded"
                compiler.append(read_sample(name,dir_fd=directory)[0])
            elif name=="test.sandbox.log":
                sandbox=read_sample(name,dir_fd=directory)[0]
    finally:
        os.close(directory)
    return compiler, sandbox, "sampled-reviewed-log-names"


def classify(phase, code, process, compiler, sandbox, coverage, private_coverage):
    assert phase in PHASES
    # Search sources separately so spoofed cross-file fragments cannot form a match.
    process = ANSI_SGR.sub("",process).replace("\r\n","\n")
    compiler = [ANSI_SGR.sub("",b).replace("\r\n","\n") for b in compiler]
    stages=[]
    for name,rx in RULES:
        if any(rx.search(b) for b in [process,*compiler]):
            stages.append(name)
    if "brew-test-failed-without-specific-error" in stages and len(stages)>1:
        stages.remove("brew-test-failed-without-specific-error")
    if "test-assertion-error-unspecified" in stages and any(
        x in stages for x in ("version-banner-assertion-rejected","test-executable-nonzero-exit-assertion")):
        stages.remove("test-assertion-error-unspecified")
    if code==124:
        completion="exit-124-timeout-convention-only"
    elif code in (130,137,143):
        completion="signal-convention-exit-observed"
    else:
        completion="ordinary-nonzero-test-exit"
    return {
        "phase":phase, "test_completion":completion,
        "observed":stages or ["no-specific-diagnostic-observed"],
        "sandbox_denial":"observed-not-attributed" if SANDBOX_DENIAL.search(sandbox) or SANDBOX_DENIAL.search(process) else
                           "not-seen-in-retained-sample",
        "process_log_coverage":coverage,"private_log_coverage":private_coverage,
    }


class QuietParser(argparse.ArgumentParser):
    def error(self,_message):
        self.exit(2,"cheapglk-test-diagnostic-arguments-refused\n")


def main():
    p=QuietParser(description=__doc__)
    p.add_argument("phase",choices=PHASES)
    p.add_argument("status",type=int)
    p.add_argument("process_log",type=Path)
    p.add_argument("private_formula_logs",type=Path)
    a=p.parse_args()
    if not 1<=a.status<=255:
        return 2
    try:
        process,coverage=read_sample(a.process_log)
        compiler,sandbox,private_coverage=optional_logs(a.private_formula_logs)
        result=classify(a.phase,a.status,process,compiler,sandbox,coverage,private_coverage)
    except Exception:
        print("::error title=CheapGlk ordinary test diagnosis::diagnostic-incomplete")
    else:
        print("::error title=CheapGlk ordinary test diagnosis::"+json.dumps(result,sort_keys=True,separators=(",",":")))
    return 2  # A diagnostic cannot authorize continuing.


if __name__=="__main__":
    raise SystemExit(main())
