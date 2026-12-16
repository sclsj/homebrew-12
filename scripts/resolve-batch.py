#!/usr/bin/env python3
"""Resolve a bounded pilot batch from live, pinned target formula metadata.

Staged bottles are approved by an explicit core-revision lock, not matched
merely by version. Official reuse is limited to explicitly pinned leaf
formulas. Unknown requirements and host/target role collisions fail closed.
This emits a plan; it never installs or publishes anything.
"""
import argparse
import importlib.util
import json
import re
import subprocess
from pathlib import Path

spec = importlib.util.spec_from_file_location("planner", Path(__file__).with_name("plan-dependencies.py"))
planner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(planner)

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


def name_of(f):
    name = f["full_name"].removeprefix("homebrew/core/")
    if f.get("tap") != "homebrew/core" or not re.fullmatch(r"[a-z0-9][a-z0-9+_.@-]*", name):
        raise ValueError(f"Not a supported core formula: {name}")
    return name

def collect(roots):
    data = {"formulae": []}
    seen = set()
    while True:
        graph = planner.plan(data, roots)
        missing = graph["missing_runtime_metadata"]
        if not missing:
            return data, graph
        if seen.intersection(missing):
            raise ValueError(f"Unresolved formula metadata: {missing}")
        if len(seen) + len(missing) > 500:
            raise ValueError("Pilot metadata discovery limit exceeded")
        for name in missing:
            if not re.fullmatch(r"[a-z0-9][a-z0-9+_.@-]*", name):
                raise ValueError(f"Unsupported name: {name}")
        seen.update(missing)
        result = json.loads(subprocess.check_output(
            ["brew", "info", "--json=v2", *["homebrew/core/" + n for n in missing]],
            text=True))
        known = {name_of(f) for f in data["formulae"]}
        for f in result["formulae"]:
            name = name_of(f)
            if name not in known:
                data["formulae"].append(f)
                known.add(name)

def classify(data, graph, lock, revision, allow_build, allow_host):
    if lock["schema"] != 1 or lock["target"] != "arm64_monterey" or lock["core_revision"] != revision:
        raise ValueError("Staging lock does not match core revision or target")
    reuse = reuse_guard(lock)
    for key in ("missing_runtime_metadata", "blocked_by_cycles_or_missing_metadata",
                "dual_role_candidates"):
        if graph[key]:
            raise ValueError(f"Requires manual review: {key}: {graph[key]}")
    if set(graph["host_tool_candidates"]) - set(allow_host):
        raise ValueError("Unapproved host build tools")
    formulas = {name_of(f): f for f in data["formulae"]}
    review = graph["manual_review"]
    approved = lock.get("reviewed_system_build_tools", {})
    if approved.keys() != review.keys():
        raise ValueError(f"Requires manual review: {review}")
    # The only currently supported exception is a reviewed, unbounded, build-only
    # Apple-system m4 on a named formula at this pinned core revision. No runtime,
    # optional, version-qualified, or miscellaneous requirements are inferred.
    for name, tools in approved.items():
        specials = review[name]
        if (tools != ["m4"] or specials != {"uses_from_macos": [{"m4": "build"}]} or
            formulas[name].get("uses_from_macos_bounds") not in (None, [], [{}]) or
            "m4" not in allow_host):
            raise ValueError(f"Unapproved or changed build-only system requirement: {name}: {specials}")
    staged = {}
    for source in lock["sources"]:
        for name, item in source["bottles"].items():
            if name in staged:
                raise ValueError(f"Duplicate locked formula: {name}")
            staged[name] = {**item, "run_id": source["run_id"]}
    official = lock["official_dependencies"]
    if set(staged).intersection(official):
        raise ValueError("Ambiguous source lock")
    jobs = []
    for layer in graph["layers"]:
        for name in layer:
            f = formulas[name]
            stable = f["versions"]["stable"]
            if not isinstance(stable, str) or not stable:
                raise ValueError(f"No stable version for {name}")
            version = stable + ("_" + str(f["revision"]) if f["revision"] else "")
            deps = graph["target_dependencies"][name]
            job = {"name": name, "version": version, "dependencies": deps,
                   "host_tools": graph["host_tools_by_target"][name]}
            if name in staged or name in official:
                pinned = staged.get(name, official.get(name))
                if pinned["version"] != version or not re.fullmatch(r"[0-9a-f]{64}", pinned["sha256"]):
                    raise ValueError(f"Stale or malformed pin for {name}")
                if name in official:
                    tag = f.get("bottle", {}).get("stable", {}).get("files", {}).get("arm64_monterey", {})
                    if deps or tag.get("sha256") != pinned["sha256"]:
                        raise ValueError(f"Official leaf bottle not verified in current metadata: {name}")
                    job.update(action="official", sha256=pinned["sha256"])
                else:
                    if any(d not in staged and d not in official for d in deps):
                        raise ValueError(f"Staged dependency closure changed: {name}")
                    if reuse:
                        reuse.require(set(deps) == set(pinned["dependencies"]) and
                                      all(staged[d]["sha256"] == pinned["dependencies"][d] for d in deps),
                                      f"Resolved runtime edges changed for strict staged bottle: {name}")
                    job.update(action="staged", sha256=pinned["sha256"], run_id=pinned["run_id"])
            elif name in allow_build:
                job.update(action="build")
            else:
                raise ValueError(f"Unapproved missing bottle: {name}")
            jobs.append(job)
    return {"schema": 1, "core_revision": revision, "target": lock["target"],
            "roots": graph["roots"], "host_tools": graph["host_tool_candidates"], "jobs": jobs,
            "counts": {action: sum(j["action"] == action for j in jobs)
                       for action in ("staged", "official", "build")},
            "reviewed_system_build_tools": approved, "status": "pilot-plan-only"}

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--lock", type=Path, required=True)
    p.add_argument("--core-revision", required=True)
    p.add_argument("--metadata-out", type=Path, required=True)
    p.add_argument("--allow-build", action="append", default=[])
    p.add_argument("--allow-host", action="append", default=[])
    p.add_argument("roots", nargs="+")
    args = p.parse_args()
    metadata, graph = collect(args.roots)
    args.metadata_out.write_text(json.dumps(metadata, indent=2))
    print(json.dumps(classify(metadata, graph, json.loads(args.lock.read_text()),
                             args.core_revision, args.allow_build, args.allow_host), indent=2))
