#!/usr/bin/env python3
"""Plan an exact, reviewed source-only Monterey cohort, without building."""
import argparse
import hashlib
import importlib.util
import json
import re
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "resolve_batch", Path(__file__).with_name("resolve-batch.py"))
resolver = importlib.util.module_from_spec(spec)
spec.loader.exec_module(resolver)
NAME = re.compile(r"[a-z0-9][a-z0-9+_.@-]*\Z")
VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+@-]*\Z")
SHA256 = re.compile(r"[0-9a-f]{64}\Z")
REV = re.compile(r"[0-9a-f]{40}\Z")
REVIEWED_HOSTS = {"autoconf", "automake", "libtool", "m4", "docbook2x",
                  "cmake", "pkgconf"}


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate lock key: {key}")
        result[key] = value
    return result


def names(value):
    if (not isinstance(value, list) or
        any(not isinstance(n, str) or not NAME.fullmatch(n) for n in value) or
        len(value) != len(set(value))):
        raise ValueError("Expected distinct Homebrew names")
    return set(value)


def verify_lock(lock, core, revision):
    if (set(lock) != {"schema", "target", "core_revision", "sources",
                     "official_dependencies", "reviewed_system_build_tools",
                     "roots", "formulas"} or
        lock["schema"] != 1 or lock["target"] != "arm64_monterey" or
        not REV.fullmatch(revision) or lock["core_revision"] != revision or
        lock["sources"] != [] or lock["official_dependencies"] != {}):
        raise ValueError("Expected a revision-pinned, source-only Monterey cohort lock")
    formulas = lock["formulas"]
    if not isinstance(formulas, dict) or not 1 <= len(formulas) <= 12:
        raise ValueError("Expected one to twelve reviewed formulas")
    approved = names(list(formulas))
    roots = names(lock["roots"])
    if not roots or not roots <= approved:
        raise ValueError("Expected reviewed build roots")
    system = lock["reviewed_system_build_tools"]
    if (not isinstance(system, dict) or not set(system) <= approved or
        any(tools != ["m4"] for tools in system.values())):
        raise ValueError("Unexpected system build-tool review")
    all_hosts = {"m4"} if system else set()
    for name, review in formulas.items():
        if set(review) != {"path", "sha256", "version", "dependencies", "host_tools"}:
            raise ValueError(f"Unexpected review fields for {name}")
        relative = review["path"]
        if relative not in (f"Formula/{name[0]}/{name}.rb",
                            f"Formula/lib/{name}.rb") or not VERSION.fullmatch(review["version"]):
            raise ValueError(f"Invalid expected path or version for {name}")
        path = core / relative
        if (not SHA256.fullmatch(review["sha256"]) or not path.is_file() or
            path.resolve() != core.resolve() / relative or
            hashlib.sha256(path.read_bytes()).hexdigest() != review["sha256"]):
            raise ValueError(f"Reviewed recipe hash or path differs for {name}")
        deps = names(review["dependencies"])
        if name in deps or not deps <= approved:
            raise ValueError(f"Unexpected runtime dependency for {name}")
        all_hosts |= names(review["host_tools"])
    if not all_hosts <= REVIEWED_HOSTS or all_hosts & approved:
        raise ValueError("Unsupported host tool or host/target role collision")
    return approved, all_hosts


def verify_plan(lock, plan):
    reviews = lock["formulas"]
    if (plan["counts"] != {"build": len(reviews), "official": 0, "staged": 0}
        or len(plan["jobs"]) != len(reviews)
        or {job["name"] for job in plan["jobs"]} != set(reviews)):
        raise ValueError("Exact reviewed cohort and resolved build set differ")
    for job in plan["jobs"]:
        review = reviews[job["name"]]
        if (job["action"] != "build" or job["version"] != review["version"] or
            names(job["dependencies"]) != names(review["dependencies"]) or
            names(job["host_tools"]) != names(review["host_tools"])):
            raise ValueError(f"Reviewed and observed build inputs differ for {job['name']}")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--lock", type=Path, required=True)
    p.add_argument("--core", type=Path, required=True)
    p.add_argument("--core-revision", required=True)
    p.add_argument("--metadata-out", type=Path, required=True)
    args = p.parse_args()
    try:
        lock = json.loads(args.lock.read_text(), object_pairs_hook=unique)
        approved, hosts = verify_lock(lock, args.core, args.core_revision)
        metadata, graph = resolver.collect(lock["roots"])
        args.metadata_out.write_text(json.dumps(metadata, indent=2))
        plan = resolver.classify(metadata, graph, lock, args.core_revision, approved, hosts)
        verify_plan(lock, plan)
        print(json.dumps(plan, indent=2))
    except (AttributeError, KeyError, OSError, TypeError, ValueError) as exc:
        p.exit(1, f"Reviewed cohort refused: {exc}\n")


if __name__ == "__main__":
    main()
