#!/usr/bin/env python3
"""Use the reviewed source-only validator, then narrow to one root per runner."""
import argparse
import importlib.util
import json
from pathlib import Path
import re
import subprocess

s = importlib.util.spec_from_file_location("review", Path(__file__).with_name("review-cohort-matrix.py"))
review = importlib.util.module_from_spec(s)
s.loader.exec_module(review)
MANIFEST = "locks/monterey-discovery-reviewed.json"


def validate(raw, read):
    matrix = review.p.parse(raw)
    groups = review.check(matrix, read)
    selected = {}
    # Inherit the existing four-lane ceiling (stricter than five).
    for lane, row in groups.items():
        lock = review.p.parse(read(row["lock"]))
        name, = row["formulas"]
        recipe = lock["formulas"][name]
        shard = "lib" if name.startswith("lib") else name[0]
        review.require(
            lane == "discover-" + name and re.fullmatch(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*", name) is not None
            and lock["roots"] == [name]
            and lock["reviewed_system_build_tools"] == {}
            and recipe["path"] == f"Formula/{shard}/{name}.rb"
            and recipe["dependencies"] == []
            and recipe["host_tools"] in ([], ["cmake"]),
            "not-reviewed-one-root-discovery",
        )
        selected[lane] = (row["lock"], name, lock["core_revision"])
    return selected


def check_plan(lock, name, plan):
    row = lock["formulas"][name]
    targets = plan["jobs"]
    review.require(
        plan["status"] == "pilot-plan-only" and plan["target"] == lock["target"]
        and plan["core_revision"] == lock["core_revision"]
        and plan["host_tools"] == row["host_tools"]
        and plan["reviewed_system_build_tools"] == {}
        and len(targets) == 1
        and targets[0]["name"] == name and targets[0]["version"] == row["version"]
        and targets[0]["action"] == "build"
        and targets[0]["dependencies"] == [] and targets[0]["host_tools"] == row["host_tools"],
        "not-exact-fresh-source-plan",
    )


def main():
    a = argparse.ArgumentParser(description=__doc__)
    a.add_argument("operation", choices=("matrix", "select", "plan", "verify"))
    a.add_argument("--repo", required=True, type=Path)
    a.add_argument("--lane")
    a.add_argument("--head", required=True)
    a.add_argument("--scratch", type=Path)
    a.add_argument("--run", type=int)
    opt = a.parse_args()
    try:
        review.require(review.p.REV.fullmatch(opt.head) and
                       review.git(opt.repo, "rev-parse", "HEAD").decode().strip() == opt.head,
                       "unexpected-builder-checkout")
        read = lambda p: review.exact_file(opt.repo, p)
        groups = validate(read(MANIFEST), read)
        if opt.operation == "matrix":
            print(json.dumps({"include": [{"id": n} for n in sorted(groups)]}, separators=(",", ":")))
            return
        path, name, core = groups[opt.lane]
        if opt.operation == "select":
            print(path)
            return
        lock = review.p.parse(read(path))
        w = opt.scratch
        check_plan(lock, name, review.p.parse((w / "results/plan.json").read_bytes()))
        if opt.operation == "verify":
            layout = review.p.parse((w / "layout/assets/manifest.json").read_bytes())
            row = layout["bottles"].get(name)
            review.require(layout["target"] == lock["target"] and layout["core_revision"] == core
                           and layout["status"] == "ci-only-candidate-layout" and layout["run_id"] == opt.run
                           and set(layout["bottles"]) == {name} and row["dependencies"] == {}
                           and row["version"] == lock["formulas"][name]["version"],
                           "unmatched-private-layout")
            bottle = w / "results" / f"{name}--{row['version']}.arm64_monterey.bottle.tar.gz"
            review.require(review.p.digest(bottle.read_bytes()) == row["sha256"], "different-private-layout-bytes")
    except (KeyError, AttributeError, TypeError, OSError, ValueError, subprocess.CalledProcessError):
        a.exit(2, "Reviewed discovery refused\n")


if __name__ == "__main__":
    main()
