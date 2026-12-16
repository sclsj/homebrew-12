#!/usr/bin/env python3
"""Names-only, no-build hosted diagnostic for the exact libedit environment guard."""
import argparse
import json
import os
import platform
import re
import subprocess
import sys
from pathlib import Path

REVIEWED = (
    "DEVELOPER_DIR", "SDKROOT", "DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH",
    "DYLD_FALLBACK_LIBRARY_PATH", "DYLD_FRAMEWORK_PATH", "DYLD_FALLBACK_FRAMEWORK_PATH",
    "DYLD_VERSIONED_LIBRARY_PATH", "DYLD_VERSIONED_FRAMEWORK_PATH", "DYLD_IMAGE_SUFFIX",
    "DYLD_ROOT_PATH", "DYLD_FORCE_FLAT_NAMESPACE", "DYLD_SHARED_REGION",
    "DYLD_PRINT_LIBRARIES", "DYLD_PRINT_TO_STDERR", "DYLD_PRINT_TO_FILE",
    "DYLD_PRINT_ENV", "DYLD_PRINT_SEARCHING", "DYLD_PRINT_APIS", "DYLD_PRINT_INITIALIZERS",
)
# Exactly the existing verify-libedit-runtime-witness child env. No change to
# an actual witness guard or parent environment, and no use to approve a build.
LINKAGE_CHILD_ENV = {"PATH":"/usr/bin:/bin:/usr/sbin:/sbin", "LANG":"C", "LC_ALL":"C",
                     "TERM":"dumb", "MACOSX_DEPLOYMENT_TARGET":"12.0"}
PATTERN = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}")
FAMILIES = (
    "dyld-any", "dyld-known", "dyld-unlisted", "dyld-print-family", "dyld-search-or-injection",
    "developer-dir", "sdkroot",
)
MASK = re.compile(r"[a-f0-9]{2}[a-f0-9]{5}")
BASH_KNOWN_BLOCK = frozenset(("DEVELOPER_DIR","SDKROOT","DYLD_INSERT_LIBRARIES","DYLD_LIBRARY_PATH",
    "DYLD_FALLBACK_LIBRARY_PATH","DYLD_FRAMEWORK_PATH","DYLD_FALLBACK_FRAMEWORK_PATH","DYLD_VERSIONED_LIBRARY_PATH",
    "DYLD_IMAGE_SUFFIX","DYLD_ROOT_PATH","DYLD_PRINT_LIBRARIES"))


def relevant(keys):
    # Iterate exported key names only. No access to variable values.
    return {k for k in keys if k.startswith("DYLD_") or k in {"DEVELOPER_DIR", "SDKROOT"}}


def project(keys):
    dyn = {k for k in keys if k.startswith("DYLD_")}
    families = (bool(dyn), bool(dyn & set(REVIEWED)), bool(dyn - set(REVIEWED)),
                any(k.startswith("DYLD_PRINT_") for k in dyn),
                any(any(n in k for n in ("PATH","INSERT","ROOT","NAMESPACE")) for k in dyn),
                "DEVELOPER_DIR" in keys, "SDKROOT" in keys)
    return (f"{sum(1<<n for n,x in enumerate(families) if x):02x}"
            f"{sum(1<<n for n,key in enumerate(REVIEWED) if key in keys):05x}")


def summarize(shell, direct, clean, xcrun):
    shell, direct, clean, xcrun = map(relevant,(shell,direct,clean,xcrun))
    return {"shell":project(shell), "direct":project(direct), "child_added":project(direct-shell),
            "shell_only":project(shell-direct), "allowlisted_direct":project(clean),
            "xcrun_dispatch":project(xcrun), "xcrun_added":project(xcrun-clean),
            "original_direct_guard": "refused" if direct else "clear",
            "bash_reviewed_names": "present" if shell & BASH_KNOWN_BLOCK else "clear",
            "allowlisted_child_guard": "refused" if clean else "clear"}


def checked(lines):
    names=set(lines)
    if len(names)>4096 or not all(isinstance(k,str) and PATTERN.fullmatch(k) for k in names):
        raise ValueError("unexpected private key shape")
    return names


def probe(argv, env):
    # The private child result is names-only and remains in an anonymous pipe.
    result = subprocess.run(argv, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, check=True, timeout=15)
    if len(result.stdout) > 16384:
        raise ValueError("unexpected private child output")
    rows = json.loads(result.stdout)
    if not isinstance(rows,list):
        raise ValueError("unexpected private child envelope")
    return checked(rows)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--private-child-keys", action="store_true")
    p.add_argument("--github-output", action="store_true")
    args=p.parse_args()
    if args.private_child_keys:
        print(json.dumps(sorted(relevant(os.environ.keys()))))
        return
    try:
        if (os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted" or
            os.environ.get("GITHUB_REPOSITORY") != "sclsj/homebrew-12" or
            os.environ.get("GITHUB_REF") != "refs/heads/dot/monterey-libedit-env-preflight" or
            platform.system() != "Darwin" or platform.machine()!="arm64" or not platform.mac_ver()[0].startswith("15.")):
            raise ValueError("not-hosted")
        from_shell = sys.stdin.buffer.read(65537)
        if len(from_shell) > 65536:
            raise ValueError("oversize private key list")
        shell = checked(from_shell.decode("ascii", "strict").splitlines())
        script=str(Path(__file__).resolve())
        direct=list(os.environ.keys())  # process already launched by selected /usr/bin/python3
        child=["/usr/bin/python3","-I",script,"--private-child-keys"]
        clean=probe(child,LINKAGE_CHILD_ENV)
        try:
            xcrun=probe(["/usr/bin/xcrun","--sdk","macosx",*child],LINKAGE_CHILD_ENV)
            dispatch="measured"
        except (OSError, UnicodeError, ValueError, TypeError, subprocess.SubprocessError):
            xcrun=set()
            dispatch="unavailable"
        report=summarize(shell,direct,clean,xcrun)
        report["xcrun_probe"]=dispatch
        if dispatch == "unavailable":
            report["xcrun_added"] = "0000000"  # explicitly not a measurement
        rendered=json.dumps(report,sort_keys=True)
        if args.github_output:
            for key,val in report.items():
                if not (MASK.fullmatch(val) or val in {"refused","clear","present","measured","unavailable"}):
                    raise ValueError("unexpected public diagnostic field")
                print(f"{key}={val}")
        else:
            print(rendered)
    except (AttributeError, OSError, UnicodeError, ValueError, TypeError, subprocess.SubprocessError):
        p.exit(1,"libedit-env-preflight-refused:fixed-probe-unavailable\n")


if __name__=="__main__":
    main()
