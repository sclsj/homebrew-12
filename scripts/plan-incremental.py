#!/usr/bin/env python3
"""Plan incremental passes over a resolved pilot graph; never builds or installs.

An index hit is useful only when its exact bytes and its current dependency
hashes are known. A miss leaves dependents waiting for that build's output;
the next pass can reuse them if, and only if, the produced bytes still match.
"""
import argparse
import hashlib
import importlib.util
import json
import re
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "bottle_cache", Path(__file__).with_name("bottle-cache.py"))
cache = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cache)

NAME = re.compile(r"[a-z0-9][a-z0-9+_.@-]*\Z")
VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+@-]*\Z")
REVISION = re.compile(r"[0-9a-f]{40}\Z")
PROVENANCE = {"recipe_sha256", "build_policy_sha256", "brew_revision",
              "compiler", "sdk", "host_os", "host_tools", "source_artifacts",
              "toolchain_sha256"}


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON key: {key}")
        result[key] = value
    return result


def read_json(path):
    return json.loads(path.read_text(), object_pairs_hook=unique_object)


def snapshot_inputs(job, provenance):
    name = job["name"]
    if not isinstance(provenance, dict) or set(provenance) != PROVENANCE:
        raise ValueError(f"Incomplete build provenance for {name}")
    for field in ("recipe_sha256", "build_policy_sha256", "toolchain_sha256"):
        cache.digest(provenance[field])
    revision = provenance["brew_revision"]
    if not isinstance(revision, str) or not REVISION.fullmatch(revision):
        raise ValueError(f"Expected pinned Brew revision for {name}")
    artifacts = provenance["source_artifacts"]
    if not isinstance(artifacts, dict) or not artifacts:
        raise ValueError(f"Expected source/resource/patch hashes for {name}")
    for artifact, digest in artifacts.items():
        if not isinstance(artifact, str) or not artifact:
            raise ValueError(f"Invalid source artifact name for {name}")
        cache.digest(digest)
    host_tools = provenance["host_tools"]
    if not isinstance(host_tools, dict) or set(host_tools) != set(job["host_tools"]):
        raise ValueError(f"Host-tool closure differs for {name}")
    # Scope the existing cache-key schema to this stricter provenance profile,
    # so a formerly registered, less specific key cannot be reused by accident.
    policy = hashlib.sha256(cache.canonical({
        "profile": "incremental-pass-v1",
        "policy_sha256": provenance["build_policy_sha256"],
        "toolchain_sha256": provenance["toolchain_sha256"],
        "source_artifacts": artifacts,
    })).hexdigest()
    inputs = {k: provenance[k] for k in ("recipe_sha256", "brew_revision",
              "compiler", "sdk", "host_os", "host_tools")}
    return {**inputs, "formula": name, "version": job["version"],
            "build_policy_sha256": policy, "target": "arm64_monterey",
            "prefix": "/opt/homebrew", "runtime_bottles": {}}


def checked_names(value, what):
    if (not isinstance(value, list) or
        any(not isinstance(n, str) or not NAME.fullmatch(n) for n in value) or
        len(set(value)) != len(value)):
        raise ValueError(f"Invalid names: {what}")
    return value


def regular_blob(blobs, digest, name):
    blob = blobs / f"{cache.digest(digest)}.tar.gz"
    if not blob.is_file() or blob.is_symlink():
        raise ValueError(f"Cached blob missing or not regular: {name}")
    return blob


def next_pass(plan, provenance, index, blobs):
    if (plan.get("schema") != 1 or plan.get("status") != "pilot-plan-only" or
        plan.get("target") != "arm64_monterey" or
        not REVISION.fullmatch(plan.get("core_revision", ""))):
        raise ValueError("Unexpected resolved plan schema, target, or core revision")
    if not isinstance(provenance, dict) or not isinstance(index, dict):
        raise ValueError("Expected provenance and index objects")
    rows, known, actions, templates, closure = [], {}, {}, {}, {}
    jobs = plan["jobs"]
    if not isinstance(jobs, list):
        raise ValueError("Expected ordered jobs")
    for job in jobs:
        name, version, action = job["name"], job["version"], job["action"]
        if not NAME.fullmatch(name) or not VERSION.fullmatch(version) or name in actions:
            raise ValueError(f"Invalid or repeated job: {name}")
        deps = checked_names(job["dependencies"], f"{name} target dependencies")
        checked_names(job["host_tools"], f"{name} host tools")
        if any(dep not in actions for dep in deps):
            raise ValueError(f"Non-topological or missing dependency for {name}")
        if action == "build":
            if name not in provenance:
                raise ValueError(f"No keyed provenance for {name}")
            templates[name] = snapshot_inputs(job, provenance[name])
            # Validate even waiting jobs; a dependency miss cannot hide bad input.
            cache.build_key(templates[name])
        elif action in ("staged", "official"):
            if (action == "official" and deps) or any(actions[d] == "build" for d in deps):
                raise ValueError(f"External pin closure not proven for {name}")
            cache.digest(job["sha256"])
        else:
            raise ValueError(f"Unknown plan action for {name}")
        actions[name] = action
        closure[name] = set(deps).union(*(closure[dep] for dep in deps))
    if set(provenance) != set(templates):
        raise ValueError("Expected provenance for exactly the build jobs")

    for job in jobs:
        name = job["name"]
        row = {"name": name, "version": job["version"]}
        if actions[name] != "build":
            known[name] = job["sha256"]
            row.update(state="external-pin", sha256=known[name])
        else:
            missing = sorted(closure[name] - known.keys())
            if missing:
                row.update(state="awaiting-dependency-digests", waiting_on=missing)
            else:
                inputs = {**templates[name], "runtime_bottles": {
                    d: known[d] for d in sorted(closure[name])}}
                key = cache.build_key(inputs)
                row.update(build_key=key, inputs=inputs)
                if key not in index:
                    row.update(state="build-ready")
                else:
                    # The index cannot redirect callers outside the digest store.
                    entry = index[key]
                    digest = cache.digest(entry["sha256"])
                    blob = regular_blob(blobs, digest, name)
                    if not cache.verify(index, inputs, blob):
                        raise ValueError(f"Unexpected cache miss: {name}")
                    known[name] = digest
                    row.update(state="cache-verified", sha256=digest)
        rows.append(row)
    return {"schema": 1, "core_revision": plan["core_revision"],
            "target": plan["target"], "status": "incremental-plan-only",
            "counts": {state: sum(r["state"] == state for r in rows) for state in
                       ("build-ready", "cache-verified", "awaiting-dependency-digests", "external-pin")},
            "jobs": rows}


def propose_index(plan, provenance, index, blobs, approved):
    """Return an index proposal for independently approved outputs from one pass.

    Neither the approval nor the blob store is created here. This function
    checks identity against a replayed plan, not CI/release/ABI eligibility.
    """
    if (not isinstance(approved, dict) or
        set(approved) != {"schema", "mode", "core_revision", "outputs"} or
        type(approved["schema"]) is not int or approved["schema"] != 1 or
        approved["mode"] != "exact-incremental-cache-outputs-v1" or
        approved["core_revision"] != plan.get("core_revision") or
        not isinstance(approved["outputs"], dict) or not approved["outputs"]):
        raise ValueError("Unexpected or empty incremental cache output approval")

    # Establish readiness from the original index only. An approval within this
    # batch must not create readiness for a dependent in the same pass.
    ready = {row["name"]: row for row in next_pass(plan, provenance, index, blobs)["jobs"]}
    proposal = index.copy()
    for name, approval in sorted(approved["outputs"].items()):
        row = ready.get(name)
        if row is None or row["state"] not in ("build-ready", "cache-verified"):
            raise ValueError(f"Output is not an eligible build row: {name}")
        if not isinstance(approval, dict) or set(approval) != {"build_key", "sha256"}:
            raise ValueError(f"Unexpected output approval fields: {name}")
        key = cache.digest(approval["build_key"])
        if key != row["build_key"]:
            raise ValueError(f"Approved build key differs from current plan: {name}")
        sha = cache.digest(approval["sha256"])
        if row["state"] == "cache-verified" and row["sha256"] != sha:
            raise ValueError(f"Approved output conflicts with existing cache entry: {name}")
        blob = regular_blob(blobs, sha, name)
        cache.register(proposal, row["inputs"], blob, sha)
    return proposal


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plan", type=Path)
    parser.add_argument("provenance", type=Path)
    parser.add_argument("index", type=Path)
    parser.add_argument("blobs", type=Path)
    parser.add_argument("--approved-outputs", type=Path,
                        help="emit only a separate proposed index from reviewed outputs")
    args = parser.parse_args()
    try:
        inputs = (read_json(args.plan), read_json(args.provenance),
                  read_json(args.index), args.blobs)
        result = (propose_index(*inputs, read_json(args.approved_outputs))
                  if args.approved_outputs is not None else next_pass(*inputs))
        print(json.dumps(result, indent=2))
    except (KeyError, OSError, TypeError, ValueError) as exc:
        parser.exit(1, f"Incremental planning failed: {exc}\n")
