#!/usr/bin/env python3
"""Gate one marker-only activation; report only fixed parent-owned telemetry."""
import hashlib
import json
import os
import stat
from pathlib import Path
import re
import subprocess
import sys

REPOSITORY = "sclsj/homebrew-12"
REF = "refs/heads/dot/monterey-fixed-cflow-inventory-v4"
MARKER = "locks/cflow-fixed-inventory-v4.active"
MARKER_BYTES = b"cflow-fixed-inventory-v4-once\n"
META = (
    "HOME", "USER", "LOGNAME", "RUNNER_ENVIRONMENT", "RUNNER_TEMP", "GITHUB_ACTIONS",
    "GITHUB_REPOSITORY", "GITHUB_REF", "GITHUB_SHA", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT",
    "GITHUB_EVENT_NAME", "GITHUB_WORKSPACE",
)
FORBIDDEN = frozenset("""
GH_TOKEN GITHUB_TOKEN HOMEBREW_RELOCATE_BUILD_PREFIX HOMEBREW_NO_RELOCATE_BUILD_PREFIX
HOMEBREW_FORCE_BOTTLE HOMEBREW_BOTTLE_DOMAIN HOMEBREW_ARTIFACT_DOMAIN
HOMEBREW_ARTIFACT_DOMAIN_NO_FALLBACK HOMEBREW_INSTALL_FROM_API HOMEBREW_BUILD_FROM_SOURCE
HOMEBREW_NO_SANDBOX HOMEBREW_CURLRC DYLD_INSERT_LIBRARIES DYLD_LIBRARY_PATH
DYLD_FALLBACK_LIBRARY_PATH DYLD_FRAMEWORK_PATH DYLD_FALLBACK_FRAMEWORK_PATH
HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy
""".split())
PHASES = {
    60: "host-scope", 61: "exact-local-fixtures-and-empty-keg", 62: "pinned-brew-and-core",
    63: "ordinary-brew-tooling", 64: "exact-source-plan", 65: "ambient-gettext",
    66: "source-and-gpl-gfdl", 67: "stock-build-test-audit-and-repour", 68: "fixed-metadata-and-receipt",
    69: "private-scratch-cleanup",
    70: "inventory-result-refused", 71: "inventory-unsafe-shape", 72: "inventory-outside-keg",
    73: "inventory-unexpected-mode-or-duplicate", 74: "inventory-original-binding-refused",
    75: "inventory-unreviewed-members", 76: "inventory-profiles-not-exact",
    77: "inventory-manuals-not-exact", 78: "inventory-translations-not-exact",
    79: "inventory-emacs-or-optional-docs-not-exact", 80: "inventory-notices-not-exact",
    81: "inventory-stock-metadata-missing",
}
SHA = re.compile(r"[0-9a-f]{40}")
CODE_PINS = {
    "scripts/hosted-cflow-fixed-inventory-v4.sh": "5d5b160ec5a0d430c5ede309d8938c90713f33f7222a5726a9d4e51ebe1cf185",
    "scripts/classify-cflow-fresh-inventory-v4.py": "dcd6560dc0195c7194970b5faa9264f6d2bc90b983f43dcae84cf1e56090b52d",
    "scripts/check-cflow-fixed-readiness.py": "91833d71f00846a42db683373ccc115ead0205b605ffb27c9b444768813eb8b7",
    "scripts/verify-cflow-fixed-source.py": "7cfce8749eded8ac08883f165f242bd07defdf82b7190123c39554232aa05351",
    "tests/test-check-cflow-fixed-readiness.py": "479ce451793712cc0058171081f1ea534d5aff2eacbdf60398d29698bfd67dda",
    "tests/test-verify-cflow-fixed-source.py": "e4246e8b660ab14cd8dbfb6c49776f6da65fa2377899a71a814695be888dfc3f",
    "locks/cflow-1.8-fixed-readiness-cohort.json": "fd1505758c702e3da95d38c3bd890a610e5c1da8443699daefa18334de2cfebb",
}


def child_env(env):
    return {**{key: env[key] for key in META if key in env}, "PATH": "/usr/bin:/bin",
            "LC_ALL": "C", "CI": "true", "GIT_TERMINAL_PROMPT": "0", "PYTHONDONTWRITEBYTECODE": "1"}


def git_capture(repo, env, *args):
    return subprocess.check_output(
        ["/usr/bin/git", "--no-replace-objects", "-c", "protocol.allow=never", *args],
        cwd=repo, env={**env, "GIT_NO_LAZY_FETCH": "1"}, close_fds=True,
        stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )


def activation_allowed(git, head, event_parent):
    if not SHA.fullmatch(head) or not SHA.fullmatch(event_parent):
        return False
    if git("rev-parse", "HEAD") != (head + "\n").encode():
        return False
    if git("status", "--porcelain=v1", "-z", "--untracked-files=all"):
        return False
    # Compare precisely one parent; merge commits, changed code, symlink or
    # mutated/reused marker do not activate. No path input from workflow.
    parents = git("rev-list", "--parents", "-n", "1", head).decode("ascii").strip().split()
    if len(parents) != 2 or parents[0] != head or parents[1] != event_parent:
        return False
    if git("diff-tree", "--no-commit-id", "--no-renames", "--name-status", "-r", "-z", parents[1], head) != (
        b"A\0" + MARKER.encode() + b"\0"
    ):
        return False
    tree = git("ls-tree", "-z", head, "--", MARKER)
    if re.fullmatch(rb"100644 blob [0-9a-f]{40}\t" + re.escape(MARKER.encode()) + rb"\0", tree) is None:
        return False
    return git("cat-file", "blob", f"{head}:{MARKER}") == MARKER_BYTES


def run_worker(repo, env):
    return subprocess.run(["/bin/bash", str(repo / "scripts/hosted-cflow-fixed-inventory-v4.sh")],
                          cwd=repo, env=env, close_fds=True,
                          stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL, check=False).returncode


SINGLE_INVENTORY = {
    "unsafe-shape":71, "outside-keg":72, "unexpected-known-mode":73,
    "duplicate-logical-member":73, "original-source-or-modern-binding-refused":74,
}
FAMILY = {"source-exact-all","source-exact-partial","source-difference","absent"}
FAMILY_FAILURE = (
    ("profiles",76), ("manual",77), ("translations",78), ("elisp",79),
    ("other_source_docs",79), ("notices",80), ("stock_metadata",81),
)


def unique(pairs):
    fields={}
    for k,v in pairs:
        if k in fields:
            raise ValueError("duplicate field")
        fields[k]=v
    return fields


def project(raw, status):
    if not 0 < len(raw) <= 1024 or status not in ("0","1","2"):
        return 70
    try:
        obj=json.loads(raw.decode("ascii"), object_pairs_hook=unique)
        if not isinstance(obj,dict) or any(not isinstance(f,str) for f in obj.values()):
            return 70
        if obj.keys()=={"inventory"}:
            expected = "2" if obj["inventory"]=="original-source-or-modern-binding-refused" else "1"
            return SINGLE_INVENTORY.get(obj["inventory"],70) if status==expected else 70
        expected = {f for f,_ in FAMILY_FAILURE} | {"inventory"}
        if obj.keys()!=expected or obj["inventory"] not in {"known-path-families-only","unreviewed-members-present"}:
            return 70
        if any(obj[k] not in FAMILY for k in ("profiles","manual","translations","elisp","notices")) or (
            obj["stock_metadata"] not in {"required-shape-present","required-shape-missing"} or
            obj["other_source_docs"] not in {"source-exact-or-absent","source-difference"}
        ):
            return 70
        if obj["inventory"]=="unreviewed-members-present":
            return 75 if status=="1" else 70
        ok={
            "profiles":{"source-exact-all"},"manual":{"source-exact-all"},"translations":{"source-exact-all"},
            "elisp":{"source-exact-all","absent"},"notices":{"source-exact-all"},
            "other_source_docs":{"source-exact-or-absent"},"stock_metadata":{"required-shape-present"},
        }
        code=next((code for k,code in FAMILY_FAILURE if obj[k] not in ok[k]),0)
        return code if status==("0" if code==0 else "1") else 70
    except (ValueError, UnicodeError, RecursionError):
        return 70


def project_file(path, status):
    try:
        with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as f:
            mode=os.fstat(f.fileno())
            if not stat.S_ISREG(mode.st_mode) or mode.st_nlink!=1:
                return 70
            return project(f.read(1025),status)
    except OSError:
        return 70


def pinned_code(repo):
    for path,want in CODE_PINS.items():
        with os.fdopen(os.open(repo/path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as f:
            mode=os.fstat(f.fileno())
            if not stat.S_ISREG(mode.st_mode) or mode.st_nlink!=1 or not 0 < mode.st_size <= 65536:
                return False
            raw=f.read(65537)
            if len(raw)!=mode.st_size or hashlib.sha256(raw).hexdigest()!=want:
                return False
    return True


def main():
    # A private data-to-exit-code projection; it never writes telemetry.
    if len(sys.argv)==4 and sys.argv[1]=="--project-inventory":
        return project_file(sys.argv[2],sys.argv[3])
    if len(sys.argv)!=1:
        return 70
    try:
        env = child_env(os.environ)
        repo = Path.cwd().resolve(strict=True)
        if FORBIDDEN.intersection(os.environ) or env.get("GITHUB_ACTIONS") != "true" or env.get("GITHUB_RUN_ATTEMPT")!="1" or (
            env.get("GITHUB_REPOSITORY"), env.get("GITHUB_REF"), env.get("GITHUB_EVENT_NAME"),
            env.get("RUNNER_ENVIRONMENT"), env.get("GITHUB_WORKSPACE")
        ) != (REPOSITORY, REF, "push", "github-hosted", str(repo)) or not activation_allowed(
            lambda *command: git_capture(repo, env, *command), env["GITHUB_SHA"],os.environ["CFLOW_ACTIVATION_PARENT"]
        ) or not pinned_code(repo):
            raise ValueError("activation-refused")
        rc = run_worker(repo, env)
    except (KeyError, OSError, ValueError, subprocess.SubprocessError):
        print("::error title=Cflow fixed inventory::activation-or-worker-refused")
        return 1
    if rc == 0:
        print("::notice title=Cflow fixed inventory::source-families-exact-modern-only-no-bytes-retained")
        return 0
    print("::error title=Cflow fixed inventory::" + PHASES.get(rc, "worker-refused"))
    return 1


if __name__ == "__main__":
    sys.exit(main())
