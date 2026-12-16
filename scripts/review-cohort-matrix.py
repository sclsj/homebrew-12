#!/usr/bin/env python3
"""Select a small matrix of exact source-only cohort locks; authorize no release."""
import argparse
import importlib.util
import json
import re
import subprocess
from pathlib import Path

s = importlib.util.spec_from_file_location("public", Path(__file__).with_name("cache-public-bottles.py"))
p = importlib.util.module_from_spec(s)
s.loader.exec_module(p)
require = p.require
CORE = "a3533922a798949706845bbaf0a03f642ef1f7da"
BREW = "b8443ca5951c6e793802490f83ebfab3c45aa338"
MANIFEST = "locks/monterey-matrix-reviewed.json"
LIMIT_GROUPS, LIMIT_GROUP, LIMIT_TOTAL = 4, 4, 10
HOSTS = {"autoconf", "automake", "libtool", "m4", "docbook2x", "cmake", "pkgconf"}
GROUP = re.compile(r"[a-z][a-z0-9-]{0,29}\Z")
VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+@-]*\Z")


def git(repo, *args):
    return subprocess.check_output(["git", "--no-replace-objects", "-C", str(repo), *args])


def exact_file(repo, path):
    path_on_disk = repo / path
    require(path_on_disk.is_file() and path_on_disk.resolve() == repo.resolve() / path and
            0 < path_on_disk.stat().st_size <= 150_000, f"Invalid reviewed tracked input: {path}")
    entry = git(repo, "ls-tree", "HEAD", "--", path).decode().strip()
    require(re.fullmatch(r"100644 blob [a-f0-9]{40}\t" + re.escape(path), entry),
            "Matrix input is not an ordinary tracked file: " + path)
    raw = path_on_disk.read_bytes()
    require(git(repo, "show", f"HEAD:{path}") == raw, "Matrix input differs from pinned checkout: " + path)
    return raw


def distinct(value):
    require(isinstance(value, list) and all(isinstance(n, str) and p.NAME.fullmatch(n) for n in value)
            and len(set(value)) == len(value), "Expected distinct standard formula names")
    return set(value)


def source_cohort(lock):
    require(set(lock) == {"schema", "target", "core_revision", "sources", "official_dependencies",
                         "reviewed_system_build_tools", "roots", "formulas"} and lock["schema"] == 1 and
            lock["target"] == p.TARGET and lock["core_revision"] == CORE and
            lock["sources"] == [] and lock["official_dependencies"] == {}, "Matrix requires the reviewed source-only lane")
    jobs, system = lock["formulas"], lock["reviewed_system_build_tools"]
    require(isinstance(jobs, dict) and 1 <= len(jobs) <= LIMIT_GROUP, "Too many formulas in a reviewed group")
    names, roots = distinct(list(jobs)), distinct(lock["roots"])
    require(bool(roots) and roots <= names and isinstance(system, dict) and system.keys() <= names and
            all(x == ["m4"] for x in system.values()), "Unknown roots or build-only system tool review")
    hosts = {"m4"} if system else set()
    for n, info in jobs.items():
        require(set(info) == {"path", "sha256", "version", "dependencies", "host_tools"} and
                info["path"] in {f"Formula/{n[0]}/{n}.rb", f"Formula/lib/{n}.rb"} and
                p.HEX.fullmatch(info["sha256"]) and VERSION.fullmatch(info["version"]),
                f"Unreviewed recipe path or stable version: {n}")
        deps = distinct(info["dependencies"])
        require(n not in deps and deps <= names, f"Cross-group or unreviewed runtime dependency: {n}")
        hosts.update(distinct(info["host_tools"]))
    require(hosts <= HOSTS and not hosts & names, "Unexpected or colliding host roles in group")
    closure = public_closure(jobs, roots)
    require(closure == names, "Unreachable extra formulas in a reviewed group")
    return names, hosts


def public_closure(jobs, roots):
    finished, active = set(), set()
    def visit(n):
        require(n not in active, "Dependency cycle in reviewed matrix group")
        if n in finished:
            return
        active.add(n)
        for dep in jobs[n]["dependencies"]:
            visit(dep)
        active.remove(n)
        finished.add(n)
    for n in roots:
        visit(n)
    return finished


def check(matrix, read):
    require(set(matrix) == {"schema", "target", "mode", "core_revision", "brew_sha", "groups"} and
            matrix["schema"] == 1 and matrix["target"] == p.TARGET and matrix["mode"] == "reviewed-source-cohort-matrix-v1"
            and matrix["core_revision"] == CORE and matrix["brew_sha"] == BREW and
            isinstance(matrix["groups"], list) and 1 <= len(matrix["groups"]) <= LIMIT_GROUPS,
            "Invalid reviewed matrix scope")
    groups, seen, all_hosts = {}, set(), set()
    for row in matrix["groups"]:
        require(set(row) == {"id", "lock", "sha256"} and GROUP.fullmatch(row["id"]) and
                row["lock"] == f"locks/monterey-matrix/{row['id']}.json" and
                p.HEX.fullmatch(row["sha256"]) and row["id"] not in groups, "Unknown, duplicate or unreviewed matrix path")
        raw = read(row["lock"])
        require(p.digest(raw) == row["sha256"], "Reviewed cohort lock checksum mismatch")
        lock = p.parse(raw)
        names, hosts = source_cohort(lock)
        require(not seen & names, "Overlapping formulas in reviewed cohorts")
        require(not ((seen & hosts) or (all_hosts & names)), "Cross-group host/target role contamination")
        groups[row["id"]] = {**row, "formulas": sorted(names)}
        seen.update(names)
        all_hosts.update(hosts)
        require(len(seen) <= LIMIT_TOTAL, "Too many total formulas in the reviewed matrix")
    return groups


def load(repo, example=False):
    path = "locks/monterey-matrix-smoke-example.json" if example else MANIFEST
    raw = exact_file(repo, path)
    return check(p.parse(raw), lambda path: exact_file(repo, path)), p.digest(raw)


def fingerprint(groups, group, manifest_sha, run, attempt, head):
    require(group in groups and isinstance(run, int) and run > 0 and
            isinstance(attempt, int) and attempt > 0 and p.REV.fullmatch(head), "Invalid reviewed matrix run/group identity")
    return {"schema": 1, "status": "isolated-source-cohort-build-evidence-not-publishable",
            "group": groups[group], "matrix_sha256": manifest_sha, "run_id": run,
            "run_attempt": attempt, "workflow_head": head, "core_revision": CORE, "brew_sha": BREW,
            "release_admitted": False, "monterey_abi_verified": False, "native_runtime_verified": False}


if __name__ == "__main__":
    a = argparse.ArgumentParser(description=__doc__)
    a.add_argument("phase", choices=("matrix", "select", "fingerprint"))
    a.add_argument("--repo", type=Path, required=True)
    a.add_argument("--group")
    a.add_argument("--run", type=int)
    a.add_argument("--attempt", type=int)
    a.add_argument("--head")
    a.add_argument("--example", action="store_true", help="validate example only; cannot select it for execution")
    opt = a.parse_args()
    try:
        require(not opt.example or opt.phase == "matrix", "Smoke-example locks cannot select runner input")
        groups, manifest = load(opt.repo, example=opt.example)
        if opt.phase == "matrix":
            output = {"include": [{"id": k} for k in groups]}
            print(json.dumps(output, separators=(",", ":")))
        elif opt.phase == "select":
            print(groups[opt.group]["lock"])
        else:
            require(git(opt.repo, "rev-parse", "HEAD").decode().strip() == opt.head,
                    "Checked-out workflow head differs")
            print(json.dumps(fingerprint(groups, opt.group, manifest, opt.run, opt.attempt, opt.head), indent=2))
    except (AttributeError, KeyError, OSError, TypeError, ValueError, subprocess.CalledProcessError) as e:
        a.exit(1, f"Matrix refused: {e}\n")
