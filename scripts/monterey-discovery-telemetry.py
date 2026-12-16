#!/usr/bin/env python3
"""Own the runner command channel; give ordinary workers no command-file handles."""
import argparse
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

MAX_JSON = 512
LANE = re.compile(r"discover-[a-z][a-z0-9]*(?:-[a-z0-9]+)*\Z", re.ASCII)
META = (
    "HOME", "USER", "LOGNAME", "RUNNER_ENVIRONMENT", "RUNNER_TEMP",
    "GITHUB_ACTIONS", "GITHUB_REPOSITORY", "GITHUB_REF", "GITHUB_SHA",
    "GITHUB_RUN_ID", "DISCOVERY_LANE",
)
PHASE = {
    60: "host-scope",
    61: "reviewed-lock",
    62: "pinned-brew-and-core",
    63: "reviewed-source-plan",
    64: "real-os-cmake",
    65: "ambient-gettext",
    66: "stock-build-audit-test-and-repour",
    67: "private-stock-export-check",
    68: "cleanup",
}


def child_env(parent):
    return {
        **{name: parent[name] for name in META if name in parent},
        "PATH": "/usr/bin:/bin",
        "LC_ALL": "C",
        "CI": "true",
        "GIT_TERMINAL_PROMPT": "0",
        "PYTHONDONTWRITEBYTECODE": "1",
    }


def captured_worker(cmd, env, cwd):
    with subprocess.Popen(cmd, cwd=cwd, env=env, close_fds=True,
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as p:
        # Read at most limit+1. Killing on excess avoids a blocked producer.
        raw = p.stdout.read(MAX_JSON + 1)
        if len(raw) > MAX_JSON:
            p.kill()
            raise ValueError("oversized matrix result")
        if p.wait() != 0:
            raise ValueError("matrix validator failed")
    return raw


def unique(rows):
    obj = {}
    for key, value in rows:
        if key in obj:
            raise ValueError("duplicate key in matrix result")
        obj[key] = value
    return obj


def normalize_matrix(raw):
    if not 0 < len(raw) <= MAX_JSON:
        raise ValueError("wrong matrix output size")
    obj = json.loads(raw.decode("ascii"), object_pairs_hook=unique)
    if not isinstance(obj, dict) or obj.keys() != {"include"}:
        raise ValueError("wrong matrix object")
    jobs = obj["include"]
    if not isinstance(jobs, list) or not 1 <= len(jobs) <= 4:
        raise ValueError("wrong number of lanes")
    ids = []
    for row in jobs:
        if (not isinstance(row, dict) or row.keys() != {"id"} or not isinstance(row["id"], str)
            or len(row["id"]) > 30 or not LANE.fullmatch(row["id"])):
            raise ValueError("wrong matrix lane")
        ids.append(row["id"])
    if ids != sorted(set(ids)):
        raise ValueError("unordered or duplicate lanes")
    canonical = json.dumps(obj, separators=(",", ":")).encode("ascii")
    if raw != canonical + b"\n":
        raise ValueError("noncanonical matrix output")
    return canonical


def write_matrix(path, raw):
    data = b"lanes=" + normalize_matrix(raw) + b"\n"
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK), "ab", buffering=0) as out:
        if not stat.S_ISREG(os.fstat(out.fileno()).st_mode):
            raise ValueError("not an ordinary runner output")
        if out.write(data) != len(data):
            raise OSError("incomplete runner output")


def run_worker(cmd, env, cwd):
    return subprocess.run(cmd, cwd=cwd, env=env, close_fds=True,
                          stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL, check=False).returncode


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("matrix", "root"))
    mode = parser.parse_args().mode
    repo = Path.cwd()
    env = child_env(os.environ)
    try:
        if mode == "matrix":
            raw = captured_worker(
                [sys.executable, "-I", "-B", str(repo / "scripts/review-monterey-discovery.py"),
                 "matrix", "--repo", str(repo), "--head", env["GITHUB_SHA"]], env, repo)
            write_matrix(os.environ["GITHUB_OUTPUT"], raw)
            return 0
        rc = run_worker(["/bin/bash", str(repo / "scripts/discover-original-stock-root.sh")], env, repo)
        if rc == 0:
            print("::notice title=Original-stock discovery::modern-proof-only-no-bytes-retained")
            return 0
        print("::error title=Original-stock discovery::" + PHASE.get(rc, "worker-refused"))
        return 1
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        print("::error title=Original-stock discovery::" +
              ("matrix-review-refused" if mode == "matrix" else "worker-refused"))
        return 1


if __name__ == "__main__":
    sys.exit(main())
