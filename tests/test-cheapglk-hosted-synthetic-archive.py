#!/usr/bin/env python3
"""Real Apple compiler/ar/linker on generated C only; never builds CheapGlk."""
import hashlib
import json
import os
from pathlib import Path
import platform
import re
from runpy import run_path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
STATIC = run_path(str(ROOT/"scripts/audit-cheapglk-static-bottle.py"))
SDK = run_path(str(ROOT/"scripts/probe-monterey-sdk.py"))
OBJECTS = STATIC["OBJECTS"]
TARGET = "arm64-apple-macos12.0"
NEWER = "arm64-apple-macos13.0"
FIXTURE_LIB = """extern int fixture_host_callback(void);
int fixture_static_entry(void) { return fixture_host_callback() + 1; }
"""
FIXTURE_APP = """extern int fixture_static_entry(void);
int fixture_host_callback(void) { return 41; }
int main(void) { return fixture_static_entry() == 42 ? 0 : 1; }
"""


def need(ok, stage):
    if not ok:
        raise ValueError(stage)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def execute(work, argv, *, must_succeed=True):
    result = subprocess.run([str(v) for v in argv], cwd=work,
                            env={"PATH":"/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL":"C",
                                 "HOME":str(work), "TMPDIR":str(work)},
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            timeout=40, check=False, text=True)
    if must_succeed and result.returncode:
        # Inputs are generated and public tool names only, but keep the job record compact.
        raise ValueError("tool-invocation-failed:" + Path(argv[0]).name)
    return result


def run(work):
    xcrun = "/usr/bin/xcrun"
    clang = execute(work, [xcrun, "--sdk", "macosx", "--find", "clang"]).stdout.strip()
    ar = execute(work, [xcrun, "--sdk", "macosx", "--find", "ar"]).stdout.strip()
    sdk = execute(work, [xcrun, "--sdk", "macosx", "--show-sdk-path"]).stdout.strip()
    need(all(Path(v).is_absolute() for v in (clang, ar, sdk)), "unexpected-toolchain-path")
    tool_version = execute(work, [clang, "--version"]).stdout.splitlines()
    need(tool_version and tool_version[0].startswith("Apple clang version "), "not-apple-clang")
    host = execute(work, ["/usr/bin/sw_vers", "-buildVersion"]).stdout.strip()
    need(re.fullmatch(r"[0-9]{2}[A-Z][0-9]+[a-z]?", host) is not None, "unexpected-host-build")
    by_member = work/"members"
    by_member.mkdir()
    shadow = work/"newer"
    shadow.mkdir()

    def compile_obj(text, source, obj, target):
        source.write_text(text, encoding="ascii")
        execute(work, [clang, "-target", target, "-isysroot", sdk, "-fno-lto", "-Werror",
                       "-x", "c", "-c", source, "-o", obj])

    for i, name in enumerate(OBJECTS):
        text = FIXTURE_LIB if name == "main.o" else f"int filler_{i}(void) {{ return {i}; }}\n"
        compile_obj(text, by_member/(name+".c"), by_member/name, TARGET)
    positive = work/"libgenerated.a"
    execute(work, [ar, "-rcs", positive, *(by_member/n for n in OBJECTS)])
    pre = STATIC["object_fingerprint"](positive.read_bytes())
    need(pre["sha256"] == sha(positive) and [r["name"] for r in pre["members"]] == list(OBJECTS),
         "positive-static-archive-mismatch")
    picked = next(row for row in pre["members"] if row["name"] == "main.o")
    need("_fixture_host_callback" in picked["mandatory_undefined"] and
         pre["undefined_provider_status"].startswith("unresolved-in-archive"),
         "stored-undefined-symbol-not-witnessed")

    last = OBJECTS[-1]
    compile_obj(f"int filler_{len(OBJECTS)-1}(void) {{ return 73; }}\n",
                shadow/(last+".c"), shadow/last, NEWER)
    invalid = work/"libgenerated-newer-last-member.a"
    execute(work, [ar, "-rcs", invalid, *(by_member/n for n in OBJECTS[:-1]), shadow/last])
    try:
        STATIC["object_fingerprint"](invalid.read_bytes())
    except ValueError as exc:
        need("deployment target is incompatible with macOS 12.0" in str(exc),
             "wrong-after-last-object-rejection")
    else:
        raise ValueError("newer-last-object-not-rejected")

    app = work/"consumer.o"
    compile_obj(FIXTURE_APP, work/"consumer.c", app, TARGET)
    output = work/"consumer"
    linked_map = work/"consumer.map"
    link = [clang, "-target", TARGET, "-isysroot", sdk]
    execute(work, [*link, app, positive, f"-Wl,-map,{linked_map}", "-o", output])
    ((macho_platform, minimum, sdk_version), providers) = SDK["output_metadata"](output.read_bytes())
    need((macho_platform, minimum) == (1, 0x000c0000) and providers == ["/usr/lib/libSystem.B.dylib"],
         "unexpected-final-consumer-metadata")
    need(f"{positive}(main.o)" in linked_map.read_text(encoding="utf-8"), "exact-archive-member-not-in-link-map")
    execute(work, [output])

    mismatch = work/"mismatch.o"
    marker = "int fixture_host_callback(void)"
    need(FIXTURE_APP.count(marker) == 1, "ambiguous-negative-source")
    compile_obj(FIXTURE_APP.replace(marker, "int fixture_host_callback_mismatch(void)"),
                work/"mismatch.c", mismatch, TARGET)
    negative = work/"consumer-mismatch"
    result = execute(work, [*link, mismatch, positive, "-o", negative], must_succeed=False)
    need(result.returncode > 0 and "Undefined symbols" in result.stderr and
         re.search(r"(?<![A-Za-z0-9_])_fixture_host_callback(?![A-Za-z0-9_])",result.stderr) and
         not negative.exists(), "callback-negative-not-specific")
    need(STATIC["object_fingerprint"](positive.read_bytes()) == pre, "test-changed-archive")
    return {
        "scope": "generated C, hosted modern macOS only, no CheapGlk bottle, no Monterey ABI or runtime claim",
        "host_build": host,
        "compiler": tool_version[0],
        "exact_fixture_archive_sha256": sha(positive),
        "fixture_member_sha256": {row["name"]: row["sha256"] for row in pre["members"]},
        "linked_fixture_consumer_sha256": sha(output),
        "linked_fixture_map_sha256": sha(linked_map),
        "linked_fixture_sdk_number": sdk_version,
        "generated_macos13_member_rejected": True,
        "explicit_archive_selected_and_consumer_passed": True,
        "same_archive_missing_application_callback_rejected": True,
    }


def main():
    if (os.environ.get("GITHUB_ACTIONS") != "true" or
        os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted" or
        platform.system() != "Darwin" or platform.machine() != "arm64"):
        print("hosted-apple-arm64-required")
        return 2
    try:
        root = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
        with tempfile.TemporaryDirectory(prefix="synthetic-static-archive-", dir=root) as folder:
            report = run(Path(folder))
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print(str(exc).splitlines()[0][:200])
        return 1
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
