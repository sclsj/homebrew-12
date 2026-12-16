#!/usr/bin/env python3
"""Gate one marker-only activation; report only fixed parent-owned telemetry."""
import os
from pathlib import Path
import re
import subprocess
import sys

REPOSITORY = "sclsj/homebrew-12"
REF = "refs/heads/dot/monterey-fixed-cflow-readiness-v2"
MARKER = "locks/cflow-fixed-readiness.active"
MARKER_BYTES = b"cflow-fixed-metadata-readiness-v1\n"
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
}
SHA = re.compile(r"[0-9a-f]{40}")


def child_env(env):
    return {**{key: env[key] for key in META if key in env}, "PATH": "/usr/bin:/bin",
            "LC_ALL": "C", "CI": "true", "GIT_TERMINAL_PROMPT": "0", "PYTHONDONTWRITEBYTECODE": "1"}


def git_capture(repo, env, *args):
    return subprocess.check_output(
        ["/usr/bin/git", "--no-replace-objects", "-c", "protocol.allow=never", *args],
        cwd=repo, env={**env, "GIT_NO_LAZY_FETCH": "1"}, close_fds=True,
        stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )


def activation_allowed(git, head):
    if not SHA.fullmatch(head):
        return False
    if git("rev-parse", "HEAD") != (head + "\n").encode():
        return False
    if git("status", "--porcelain=v1", "-z", "--untracked-files=all"):
        return False
    # Compare precisely one parent; merge commits, changed code, symlink or
    # mutated/reused marker do not activate. No path input from workflow.
    parents = git("rev-list", "--parents", "-n", "1", head).decode("ascii").strip().split()
    if len(parents) != 2 or parents[0] != head or not SHA.fullmatch(parents[1]):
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
    return subprocess.run(["/bin/bash", str(repo / "scripts/hosted-cflow-fixed-readiness.sh")],
                          cwd=repo, env=env, close_fds=True,
                          stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL, check=False).returncode


def main():
    try:
        env = child_env(os.environ)
        repo = Path.cwd().resolve(strict=True)
        if FORBIDDEN.intersection(os.environ) or os.environ.get("GITHUB_ACTIONS") != "true" or (
            env.get("GITHUB_REPOSITORY"), env.get("GITHUB_REF"), env.get("GITHUB_EVENT_NAME"),
            env.get("RUNNER_ENVIRONMENT"), env.get("GITHUB_WORKSPACE")
        ) != (REPOSITORY, REF, "push", "github-hosted", str(repo)) or not activation_allowed(
            lambda *command: git_capture(repo, env, *command), env["GITHUB_SHA"]
        ):
            raise ValueError("activation-refused")
        rc = run_worker(repo, env)
    except (KeyError, OSError, ValueError, subprocess.SubprocessError):
        print("::error title=Cflow fixed readiness::activation-or-worker-refused")
        return 1
    if rc == 0:
        print("::notice title=Cflow fixed readiness::fixed-standard-modern-only-no-bytes-retained")
        return 0
    print("::error title=Cflow fixed readiness::" + PHASES.get(rc, "worker-refused"))
    return 1


if __name__ == "__main__":
    sys.exit(main())
