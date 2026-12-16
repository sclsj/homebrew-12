#!/usr/bin/env python3
"""Review and verify the bounded MPFR 4.2.2 build using published GMP 6.3.0."""
import argparse
import importlib.util
import json
import os
import sys
from pathlib import Path


def load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


resolver = load("resolve-batch")
strict = load("verified-cohort-staging")
public = strict.public
require = public.require
REVISION = "a3533922a798949706845bbaf0a03f642ef1f7da"
GMP_DIGEST = "675eb70748348df803d3cb2fe7b78be7334ab751c60498f7bdc95c6741029f8a"
GMP_EVIDENCE = {
    "run_id": 49803756297,
    "artifact_id": 17003853431,
    "artifact_sha256": "496bcfef8af2e66ee973a1425b0ad7551fbe6115675fdbb426827f050adaaf36",
    "workflow_head": "ecbc1024dc18509773a4b1504edc5b509267bce7",
    "release_manifest_sha256": "c4c2a44c6153fa0f2df8410dee9ee5e79e8631c436777c312527d3d8fca8d603",
}
RECIPES = {
    "gmp": ("Formula/g/gmp.rb", "43e9e89b184b05a01a54d9782a448ec5555e5bf867a5ecfd4b71a6774e1abdbe"),
    "mpfr": ("Formula/m/mpfr.rb", "3d9d67d57662499354cb8094a1ad1a060573a254eb4e53b9d4ed333353bfb4d8"),
}
MPFR_SOURCE = "b67ba0383ef7e8a8563734e2e889ef5ec3c3b898a01d00fa0a6869ad81c6ce01"
HOST_TOOLS = {"autoconf", "automake", "libtool"}
SYSTEM_REVIEW = {"gmp": ["m4"]}
TARGET_COUNTS = {"staged": 1, "build": 1, "official": 0}


def read(path):
    return public.parse(path.read_bytes())


def review_stage(lock):
    source = strict.validate_lock(lock)
    require(lock["core_revision"] == REVISION and all(source[k] == v for k, v in GMP_EVIDENCE.items()),
            "Wrong revision or exact original GMP artifact")
    pins = source["bottles"]
    require(set(pins) == {"gmp"}, "Expected only the admitted GMP from the foundation cohort")
    p = pins["gmp"]
    require(p["version"] == "6.3.0" and p["sha256"] == GMP_DIGEST and p["dependencies"] == {},
            "Unexpected GMP pin")
    require("reviewed_system_build_tools" not in lock, "System review must not modify the original stage lock")


def review_recipes(core):
    for name, (relative, digest) in RECIPES.items():
        p = core / relative
        require(p.is_file() and not p.is_symlink() and p.resolve() == core.resolve() / relative and
                public.hash_file(p) == digest, f"{name}: reviewed recipe differs")


def verify_plan(plan):
    require(plan["schema"] == 1 and plan["status"] == "pilot-plan-only" and
            plan["target"] == public.TARGET and plan["core_revision"] == REVISION and
            plan["roots"] == ["mpfr"] and plan["counts"] == TARGET_COUNTS and
            plan["reviewed_system_build_tools"] == SYSTEM_REVIEW and
            set(plan["host_tools"]) == HOST_TOOLS, "Unexpected MPFR/GMP resolved cohort")
    jobs = plan["jobs"]
    require(len(jobs) == 2, "Expected exactly two resolved jobs")
    gmp, mpfr = jobs
    require(gmp["name"] == "gmp" and gmp["version"] == "6.3.0" and gmp["action"] == "staged" and
            gmp["run_id"] == GMP_EVIDENCE["run_id"] and gmp["sha256"] == GMP_DIGEST and
            gmp["dependencies"] == [] and set(gmp["host_tools"]) == HOST_TOOLS,
            "GMP must be the same exact staged predecessor")
    require(mpfr["name"] == "mpfr" and mpfr["version"] == "4.2.2" and mpfr["action"] == "build" and
            mpfr["dependencies"] == ["gmp"] and set(mpfr["host_tools"]) == HOST_TOOLS,
            "MPFR version, required build tools or direct dependency changed")
    return plan


def resolve(lock, metadata, graph):
    review_stage(lock)
    require(graph["roots"] == ["mpfr"] and graph["target_dependencies"] == {"gmp": [], "mpfr": ["gmp"]},
            "Unexpected MPFR/GMP resolved cohort")
    # This review is scoped to the real pinned metadata. The generic resolver
    # still checks that it is precisely unbounded build-only system m4.
    require("reviewed_system_build_tools" not in lock, "Unexpected staging review")
    reviewed = {**lock, "reviewed_system_build_tools": SYSTEM_REVIEW}
    return verify_plan(resolver.classify(metadata, graph, reviewed, REVISION, {"mpfr"}, HOST_TOOLS | {"m4"}))


def verify_build(plan, results):
    verify_plan(plan)
    records = read(results / "execution.json")
    require(set(records) == {"gmp", "mpfr"}, "Incomplete execution records")
    gmp, mpfr = records["gmp"], records["mpfr"]
    require(gmp == {"action": "staged", "version": "6.3.0", "sha256": GMP_DIGEST, "dependencies": {}},
            "Executed GMP identity differs")
    require(mpfr["action"] == "build" and mpfr["version"] == "4.2.2" and
            public.HEX.fullmatch(mpfr["sha256"]) and mpfr["dependencies"] == {"gmp": GMP_DIGEST},
            "MPFR execution does not name the exact staged GMP")
    stem = "mpfr--4.2.2.arm64_monterey.bottle"
    archive, meta = results / (stem + ".tar.gz"), results / (stem + ".json")
    require(archive.is_file() and not archive.is_symlink() and meta.is_file() and not meta.is_symlink() and
            public.hash_file(archive) == mpfr["sha256"], "Unexpected MPFR output archive/metadata")
    raw = meta.read_bytes()
    meta_hash = public.digest(raw)
    strict.verify_original_metadata(raw, "mpfr", {**mpfr, "metadata_sha256": meta_hash})
    for name, phase in (("gmp", "poured"), ("mpfr", "source"), ("mpfr", "poured")):
        data = read(results / f"{name}-{phase}-audit.json")
        require(data["formula"] == name and data["files"] and not data["errors"],
                f"Missing successful {name} {phase} Mach-O audit")
    return {"schema": 1, "status": "hosted-build-use-proof-only",
            "target": public.TARGET, "core_revision": REVISION, "mpfr_sha256": mpfr["sha256"],
            "mpfr_original_metadata_sha256": meta_hash, "mpfr_source_sha256": MPFR_SOURCE,
            "runtime_dependency_bottles": {"gmp": GMP_DIGEST},
            "release_admitted": False, "monterey_abi_or_native_admitted": False}


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    sub = cli.add_subparsers(dest="mode", required=True)
    emit = sub.add_parser("resolve")
    emit.add_argument("--staging-lock", required=True, type=Path)
    emit.add_argument("--core", required=True, type=Path)
    emit.add_argument("--metadata-out", required=True, type=Path)
    check = sub.add_parser("verify-build")
    check.add_argument("--plan", required=True, type=Path)
    check.add_argument("--results", required=True, type=Path)
    args = cli.parse_args()
    try:
        if args.mode == "resolve":
            require(os.environ.get("HOMEBREW_FAKE_MACOS") == os.environ.get("MACOSX_DEPLOYMENT_TARGET") == "12.0",
                    "Select the explicit Monterey target before querying Homebrew")
            review_recipes(args.core)
            lock = read(args.staging_lock)
            review_stage(lock)
            metadata, graph = resolver.collect(["mpfr"])
            args.metadata_out.write_text(json.dumps(metadata, indent=2) + "\n")
            result = resolve(lock, metadata, graph)
        else:
            result = verify_build(read(args.plan), args.results)
        print(json.dumps(result, indent=2))
    except (AttributeError, KeyError, OSError, TypeError, ValueError) as exc:
        cli.exit(1, f"Mixed cohort refused: {exc}\n")
