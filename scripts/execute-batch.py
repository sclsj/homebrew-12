#!/usr/bin/env python3
"""Execute a fail-closed pilot plan on a disposable GitHub-hosted ARM Mac.

No remote writes, no implicit fallback from a missing pin to a source build.
The plan must have been resolved from the same pinned core checkout.
"""
import argparse
import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

def reuse_guard(lock):
    if "reuse_policy" not in lock:
        if (lock.get("stage") == "reviewed-published-ci-reuse" or
            any("artifact_sha256" in item for item in lock["sources"])):
            raise ValueError("An exact published CI lock cannot be downgraded to legacy staging")
        return None
    spec = importlib.util.spec_from_file_location(
        "verified_reuse", Path(__file__).with_name("verified-cohort-staging.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.validate_lock(lock)  # Reject unknown or weakened explicit reuse policies.
    return mod


def run(*args, cwd=None):
    print("+", " ".join(map(str, args)), flush=True)
    subprocess.run([str(a) for a in args], cwd=cwd, check=True)

def out(*args):
    return subprocess.check_output([str(a) for a in args], text=True).strip()

def sha(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()

def check_sha(path, expected):
    if not re.fullmatch(r"[0-9a-f]{64}", expected) or sha(path) != expected:
        raise ValueError(f"Digest mismatch: {path}")

def snapshot(job):
    name, version = job["name"], job["version"]
    keg = Path("/opt/homebrew/Cellar") / name / version
    receipt = json.loads((keg / "INSTALL_RECEIPT.json").read_text())
    if not receipt["poured_from_bottle"]:
        raise ValueError(f"Not poured from a bottle: {name}")
    if {p.name for p in keg.parent.iterdir() if p.is_dir()} != {version}:
        raise ValueError(f"Unexpected installed version: {name}")
    return {str(p.relative_to(keg)): ("link", str(p.readlink())) if p.is_symlink()
            else ("sha256", sha(p)) for p in sorted(keg.rglob("*"))
            if p.is_symlink() or p.is_file()}

def execute(plan, stage, lock, output):
    if (os.environ.get("GITHUB_ACTIONS") != "true"
        or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted"
        or out("uname", "-m") != "arm64"
        or out("brew", "--prefix") != "/opt/homebrew"
        or os.environ.get("HOMEBREW_FAKE_MACOS") != "12.0"
        or os.environ.get("MACOSX_DEPLOYMENT_TARGET") != "12.0"):
        raise ValueError("Refusing to replace packages outside disposable target CI")
    core = Path(out("brew", "--repository", "homebrew/core"))
    if out("/usr/bin/git", "-C", core, "rev-parse", "HEAD") != plan["core_revision"]:
        raise ValueError("Core checkout changed")
    if out("/usr/bin/git", "-C", core, "status", "--porcelain"):
        raise ValueError("Core checkout is dirty")
    if plan["target"] != "arm64_monterey" or plan["status"] != "pilot-plan-only":
        raise ValueError("Unexpected plan")
    scripts = Path(__file__).resolve().parent
    run(sys.executable, scripts / "stage-bottles.py", "verify", lock, stage)
    jobs = plan["jobs"]
    by_name = {j["name"]: j for j in jobs}
    if len(by_name) != len(jobs):
        raise ValueError("Duplicate target")
    for j in jobs:
        if not re.fullmatch(r"[a-z0-9][a-z0-9+_.@-]*", j["name"]) or not re.fullmatch(r"[A-Za-z0-9_.+@-]+", j["version"]):
            raise ValueError("Unexpected formula name or version")
        if j["action"] not in ("staged", "official", "build") or not set(j["dependencies"]) <= by_name.keys():
            raise ValueError("Unresolved task")
    strict_lock = json.loads(lock.read_text())
    reuse = reuse_guard(strict_lock)
    if reuse:
        source = reuse.validate_lock(strict_lock)
        pins = source["bottles"]
        reuse.require(plan["core_revision"] == strict_lock["core_revision"],
                      "Strict staging core revision differs from execution")
        for name, job in by_name.items():
            if job["action"] == "staged" or name in pins:
                pin = pins[name]
                deps = set(job["dependencies"])
                reuse.require(job["action"] == "staged" and job["version"] == pin["version"] and
                              job["sha256"] == pin["sha256"] and job["run_id"] == source["run_id"] and
                              deps == set(pin["dependencies"]) and all(
                                  by_name[d]["action"] == "staged" and
                                  by_name[d]["sha256"] == pin["dependencies"][d] for d in deps),
                              f"Execution plan altered strict staged closure: {name}")
    output.mkdir(parents=True, exist_ok=True)
    incoming = output / "inputs"
    incoming.mkdir()
    manifest = json.loads((stage / "manifest.json").read_text())
    # Acquire every source/blob before changing installed native kegs.
    archives = {}
    for job in jobs:
        name, version, action = job["name"], job["version"], job["action"]
        if action == "build":
            run("brew", "fetch", "--build-from-source", "homebrew/core/" + name)
            continue
        archive = incoming / f"{name}--{version}.arm64_monterey.bottle.tar.gz"
        if action == "staged":
            pin = manifest["bottles"][name]
            if pin["version"] != version or pin["sha256"] != job["sha256"]:
                raise ValueError("Plan and staging manifest disagree")
            shutil.copyfile(stage / pin["blob"], archive)
        else:
            pin = manifest["official_dependencies"][name]
            if pin["version"] != version or pin["sha256"] != job["sha256"]:
                raise ValueError("Official pin mismatch")
            run("/usr/bin/curl", "--fail", "--location", "--retry", "3",
                "--proto", "=https", "--proto-redir", "=https",
                "--header", "Authorization: Bearer QQ==",
                f"https://ghcr.io/v2/homebrew/core/{name}/blobs/sha256:{job['sha256']}",
                "--output", archive)
        check_sha(archive, job["sha256"])
        archives[name] = archive
    for job in reversed(jobs):
        name = job["name"]
        if (Path("/opt/homebrew/Cellar") / name).exists():
            run("brew", "uninstall", "--ignore-dependencies", "--force", name)
        if (Path("/opt/homebrew/Cellar") / name).exists():
            raise ValueError(f"Old keg remains: {name}")

    def closure(name):
        result, todo = set(), list(by_name[name]["dependencies"])
        while todo:
            dep = todo.pop()
            if dep not in result:
                result.add(dep)
                todo.extend(by_name[dep]["dependencies"])
        return result

    def audit(job, suffix):
        name = job["name"]
        cmd = [sys.executable, scripts / "inspect-keg.py", out("brew", "--prefix", name),
               "--formula", name]
        for dep in sorted(closure(name)):
            cmd += ["--allow-dep", dep]
        report = subprocess.run([str(x) for x in cmd], stdout=subprocess.PIPE, text=True)
        (output / f"{name}-{suffix}.json").write_text(report.stdout)
        print(report.stdout, flush=True)
        report.check_returncode()
        run("brew", "linkage", "--test", name)

    snapshots, records = {}, {}
    # Stage dependencies first; their closure must already be pinned.
    # Sorting is stable, retaining dependency-first order within both groups.
    for job in sorted(jobs, key=lambda j: j["action"] == "build"):
        name, action = job["name"], job["action"]
        if not set(job["dependencies"]) <= snapshots.keys():
            raise ValueError(f"Dependency not installed: {name}")
        if action == "build":
            run("brew", "install", "--build-bottle", "--verbose", "homebrew/core/" + name)
            audit(job, "source-audit")
            run("brew", "test", name)
            run("brew", "bottle", "--json", "--no-rebuild", name, cwd=output)
            archive, = output.glob(f"{name}--{job['version']}.arm64_monterey.bottle.tar.gz")
            meta, = output.glob(f"{name}--{job['version']}.arm64_monterey.bottle.json")
            entry, = json.loads(meta.read_text()).values()
            if entry["formula"]["name"] != name or entry["formula"]["pkg_version"] != job["version"]:
                raise ValueError(f"Bottle metadata mismatch: {name}")
            expected = entry["bottle"]["tags"]["arm64_monterey"]["sha256"]
            check_sha(archive, expected)
            run("brew", "uninstall", "--ignore-dependencies", "--force", name)
        else:
            archive = archives[name]
            expected = job["sha256"]
        check_sha(archive, expected)
        run("brew", "install", archive)
        audit(job, "poured-audit")
        run("brew", "test", name)
        for dep, original in snapshots.items():
            if snapshot(by_name[dep]) != original:
                raise ValueError(f"Previously poured keg changed during {name}: {dep}")
        snapshots[name] = snapshot(job)
        records[name] = {"action": action, "version": job["version"],
                         "sha256": expected, "dependencies": {
                             dep: records[dep]["sha256"] for dep in job["dependencies"]}}
        (output / "execution.json").write_text(json.dumps(records, indent=2) + "\n")
    print("Completed pilot batch:", json.dumps(plan["counts"], sort_keys=True))

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("plan", type=Path)
    p.add_argument("staging", type=Path)
    p.add_argument("lock", type=Path)
    p.add_argument("output", type=Path)
    args = p.parse_args()
    execute(json.loads(args.plan.read_text()), args.staging.resolve(), args.lock.resolve(), args.output.resolve())
