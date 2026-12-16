#!/usr/bin/env python3
"""Classify one fresh private hosted original. Never render, relocate, or publish."""
import argparse
import hashlib
import importlib.util
import json
import re
import subprocess
import zipfile
from pathlib import Path

s = importlib.util.spec_from_file_location("strict", Path(__file__).with_name("verified-cohort-staging.py"))
strict = importlib.util.module_from_spec(s)
s.loader.exec_module(strict)
p = strict.public
require = p.require
PREFIX = "/opt/homebrew"
CELLAR = "/opt/homebrew/Cellar"
TARGET = "arm64_monterey"
NAME = re.compile(r"[a-z][a-z0-9-]{0,39}\Z")
PROBE = "fixed-cellar-context.json"
RELOCATABLE = (":any", "any", ":any_skip_relocation", "any_skip_relocation")


def bounded(file, size):
    return file.is_file() and not file.is_symlink() and 0 < file.stat().st_size <= size


def record(path):
    require(bounded(path, strict.JSON_LIMIT), "Unsafe or missing review record " + str(path))
    return p.parse(path.read_bytes())


def verify_review(r):
    require(set(r) == {"schema", "mode", "formula", "version", "target", "core_revision", "brew_sha",
                       "recipe_path", "recipe_sha256", "source_url", "source_sha256", "rejected_run_id",
                       "fresh_run_id", "run_attempt", "workflow_head", "artifact_id", "artifact_sha256",
                       "archive_sha256", "metadata_sha256"} and r["schema"] == 1 and
            r["mode"] == "fresh-standard-cellar-diagnosis-only-v1" and r["target"] == TARGET and
            NAME.fullmatch(r["formula"]) and p.VERSION.fullmatch(r["version"]) and
            all(type(r[k]) is int and r[k] > 0 for k in ("rejected_run_id", "fresh_run_id", "run_attempt", "artifact_id")) and
            r["fresh_run_id"] > r["rejected_run_id"] and
            all(p.REV.fullmatch(r[k]) for k in ("core_revision", "brew_sha", "workflow_head")) and
            all(p.HEX.fullmatch(r[k]) for k in ("recipe_sha256", "source_sha256", "artifact_sha256",
                                                "archive_sha256", "metadata_sha256")),
            "Strict diagnosis requires one approved formula and a fresh later exact independent run")
    n = r["formula"]
    require(r["recipe_path"] in {f"Formula/{n[0]}/{n}.rb", f"Formula/lib/{n}.rb"} and
            re.fullmatch(r"https://[^\s\"'<>]+", r["source_url"]), "Invalid exact reviewed recipe or HTTPS source URL")


def origin(r, run, artifact, archive):
    n = r["formula"]
    strict.verified_run(run, artifact, {"run_id": r["fresh_run_id"]}, r["artifact_id"],
                        r["artifact_sha256"], r["workflow_head"])
    require(run["path"] == f".github/workflows/monterey-fixed-{n}-build.yml" and
            run["run_attempt"] == r["run_attempt"] and
            artifact["name"] == f"monterey-fresh-fixed-{n}-originals-NOT-PUBLISHABLE" and artifact["expired"] is False and
            run["head_branch"] in {"dot/monterey-rollback", f"dot/monterey-fixed-{n}-diagnostic"} and
            bounded(archive, strict.ARCHIVE_LIMIT) and p.hash_file(archive) == r["artifact_sha256"],
            "Not a fresh successful named diagnostic artifact; failed/general cohort ZIPs never qualify")


def recipe_and_source(r, core, source):
    def git(*args):
        return subprocess.check_output(["git", "--no-replace-objects", "-C", str(core), *args])
    path = r["recipe_path"]
    entry = git("ls-tree", r["core_revision"], "--", path).decode().strip()
    require(re.fullmatch(r"100644 blob [a-f0-9]{40}\t" + re.escape(path), entry),
            "Pinned core recipe isn't an original regular Git blob")
    raw = git("show", f'{r["core_revision"]}:{path}')
    require(p.digest(raw) == r["recipe_sha256"] and f'  url "{r["source_url"]}"\n'.encode() in raw and
            f'  sha256 "{r["source_sha256"]}"\n'.encode() in raw and bounded(source, p.MAX_BLOB) and
            p.hash_file(source) == r["source_sha256"], "Independently pinned recipe/primary source bytes differ")


def context(r, data):
    expected = {"schema": 1, "scope": "fresh-hosted-cellar-diagnosis-only",
                "run_id": r["fresh_run_id"], "run_attempt": r["run_attempt"], "workflow_head": r["workflow_head"],
                "formula": r["formula"], "target": TARGET, "runner_environment": "github-hosted",
                "host_arch": "arm64", "monterey_fake": "12.0", "brew_sha": r["brew_sha"], "core_revision": r["core_revision"],
                "relocation_override_before": None, "relocation_override_after": None,
                "prefix_before": PREFIX, "prefix_after": PREFIX, "cellar_before": CELLAR, "cellar_after": CELLAR,
                "recipe_sha256": r["recipe_sha256"], "consumed_source_sha256": r["source_sha256"]}
    require(data == expected, "Missing observed exact standard prefix/Cellar, source or no-relocation hosted context")


def metadata_kind(raw, r):
    n, v = r["formula"], r["version"]
    require(p.digest(raw) == r["metadata_sha256"], "Original Brew bottle metadata SHA mismatch")
    parsed = p.parse(raw)
    require(isinstance(parsed, dict) and set(parsed) in ({n}, {f"homebrew/core/{n}"}),
            "Unexpected original bottle metadata formula")
    entry, = parsed.values()
    bottle, formula = entry["bottle"], entry["formula"]
    stem = f"{n}--{v}.{TARGET}.bottle.tar.gz"
    require(formula["name"] == n and formula["pkg_version"] == v and set(bottle["tags"]) == {TARGET} and
            bottle.get("rebuild", 0) == 0, "Wrong reviewed formula/version/target/rebuild")
    tag = bottle["tags"][TARGET]
    require(tag["sha256"] == r["archive_sha256"] and tag["local_filename"] == stem and
            tag["filename"] in {stem, f"{n}-{v}.{TARGET}.bottle.tar.gz"}, "Wrong original bottle digest/name")
    require(all(x["prefix"] == PREFIX for x in (tag, bottle) if "prefix" in x),
            "Original metadata disagrees with the standard prefix")
    cellar = [x["cellar"] for x in (tag, bottle) if "cellar" in x]
    require(cellar and all(x == cellar[0] for x in cellar), "Original cellar missing or contradictory")
    if cellar[0] == CELLAR:
        return "observed-standard-fixed-cellar-needs-dedicated-review", cellar[0]
    require(cellar[0] in RELOCATABLE, "Unknown or nonstandard absolute Cellar; no approval")
    return "observed-relocatable-metadata-keep-existing-normal-lane", cellar[0]


def validate_execution(r, plan, exe, audits):
    n, v = r["formula"], r["version"]
    require(plan["schema"] == 1 and plan["status"] == "pilot-plan-only" and plan["target"] == TARGET and
            plan["core_revision"] == r["core_revision"] and plan["roots"] == [n] and
            plan["counts"] == {"build": 1, "official": 0, "staged": 0} and len(plan["jobs"]) == 1 and
            plan["host_tools"] == [] and plan["reviewed_system_build_tools"] == {} and
            plan["jobs"][0] == {"name": n, "version": v, "action": "build", "dependencies": [], "host_tools": []} and
            exe == {n: {"action": "build", "version": v, "sha256": r["archive_sha256"], "dependencies": {}}},
            "Initial diagnostic scope is one fresh source leaf with no unreviewed host tools")
    for audit in audits:
        require(audit["formula"] == n and audit["files"] and audit["errors"] == [], "Fresh hosted audit is missing/failing")


def diagnose(a):
    r = record(a.review)
    verify_review(r)
    origin(r, record(a.run), record(a.artifact), a.archive)
    recipe_and_source(r, a.core, a.source)
    n, v = r["formula"], r["version"]
    stem = f"{n}--{v}.{TARGET}.bottle"
    with zipfile.ZipFile(a.archive) as z:
        members = strict.checked_members(z)
        require({k for k in members if k.endswith((".bottle.json", ".bottle.tar.gz"))} ==
                {f"results/{stem}.json", f"results/{stem}.tar.gz"} and
                not any(k.startswith(("release-layout/", "assets/")) for k in members),
                "Original artifact scope contained another bottle or a release layout")
        def small(path):
            return strict.read_small(z, members, "results/" + path)
        def data(path):
            return p.parse(small(path))
        context(r, data(PROBE))
        validate_execution(r, data("plan.json"), data("execution.json"),
                           [data(f"{n}-{phase}-audit.json") for phase in ("source", "poured")])
        kind, original_cellar = metadata_kind(small(stem + ".json"), r)
        raw = members["results/" + stem + ".tar.gz"]
        require(not raw.is_dir() and 0 < raw.file_size <= p.MAX_BLOB, "Unsafe original bottle member")
        archive_hash, count = hashlib.sha256(), 0
        with z.open(raw) as f:
            for block in iter(lambda: f.read(1_048_576), b""):
                count += len(block)
                archive_hash.update(block)
        require(count == raw.file_size and archive_hash.hexdigest() == r["archive_sha256"],
                "Fresh original archive SHA differs")
    return {"schema": 1, "status": kind, "formula": n, "version": v, "original_brew_cellar": original_cellar,
            "exact_diagnostic_origin": {k: r[k] for k in ("fresh_run_id", "run_attempt", "workflow_head", "artifact_id",
                                                        "artifact_sha256", "recipe_sha256", "source_sha256",
                                                        "archive_sha256", "metadata_sha256")},
            "rejected_run_used": False, "bottle_relocation_authorized": False, "build_cache_admitted": False,
            "publisher_or_generic_lane_changed": False, "publication_admitted": False,
            "monterey_abi_verified": False, "native_runtime_verified": False}


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    for k in ("review", "run", "artifact", "archive", "source", "core"):
        ap.add_argument("--" + k, type=Path, required=True)
    try:
        print(json.dumps(diagnose(ap.parse_args()), indent=2, sort_keys=True))
    except (AttributeError, KeyError, OSError, TypeError, ValueError, subprocess.CalledProcessError, zipfile.BadZipFile) as e:
        ap.exit(1, f"Fixed-cellar diagnosis refused: {e}\n")
