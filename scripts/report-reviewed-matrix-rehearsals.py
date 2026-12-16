#!/usr/bin/env python3
"""Offline release planning report for exact successful matrix rehearsal ZIPs."""
import argparse
import datetime as dt
import hashlib
import importlib.util
import json
import re
import subprocess
import zipfile
from pathlib import Path
from urllib.parse import urlsplit

s = importlib.util.spec_from_file_location("strict", Path(__file__).with_name("verified-cohort-staging.py"))
strict = importlib.util.module_from_spec(s)
s.loader.exec_module(strict)
p = strict.public
require = p.require
WORKFLOW = ".github/workflows/monterey-matrix-source-rehearsal.yml"
NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._+@-]*\Z")
VERSION = re.compile(r"[0-9][0-9A-Za-z._+-]*\Z")
BASE = {"manifest.json", "SOURCE-PROVENANCE.json", "SHA256SUMS"}
TARGET = "arm64_monterey"
MAX_GROUPS, MAX_FORMULAS, MAX_ARTIFACT_MEMBERS = 8, 24, 128


def read(file):
    require(file.is_file() and not file.is_symlink() and 0 < file.stat().st_size <= p.MAX_MANIFEST,
            "Missing or unsafe independent input JSON: " + str(file))
    return p.parse(file.read_bytes())


def valid_pin(pin):
    require(set(pin) == {"rehearsal_run_id", "run_attempt", "workflow_head", "artifact_id", "artifact_sha256",
                         "candidate_run_id", "manifest_sha256", "checksum_index_sha256", "formulas"} and
            p.REV.fullmatch(pin["workflow_head"]) and
            all(type(pin[k]) is int and pin[k] > 0 for k in ("rehearsal_run_id", "run_attempt",
                                                            "artifact_id", "candidate_run_id")) and
            pin["candidate_run_id"] < pin["rehearsal_run_id"] and all(p.HEX.fullmatch(pin[k]) for k in
                                                                ("artifact_sha256", "manifest_sha256", "checksum_index_sha256")) and
            isinstance(pin["formulas"], list) and 1 <= len(pin["formulas"]) <= 4 and
            len(set(pin["formulas"])) == len(pin["formulas"]) and all(p.NAME.fullmatch(n) for n in pin["formulas"]),
            "Invalid independently approved rehearsal artifact pins")


def instant(raw):
    return dt.datetime.strptime(raw, "%Y-%m-%dT%H:%M:%SZ")


def verified_identity(pin, run, artifact, jobs, zip_path):
    rid, attempt = pin["rehearsal_run_id"], pin["run_attempt"]
    strict.verified_run(run, artifact, {"run_id": rid}, pin["artifact_id"], pin["artifact_sha256"], pin["workflow_head"])
    embedded = artifact["workflow_run"]
    started, created, updated, finished = (instant(v) for v in (run["run_started_at"], artifact["created_at"],
                                                                 artifact["updated_at"], run["updated_at"]))
    require(run["path"] == WORKFLOW and run["run_attempt"] == attempt and
            isinstance(run["head_branch"], str) and (run["head_branch"] == "dot/monterey-rollback" or
              run["head_branch"].startswith("dot/monterey-matrix-rehearsal-")) and
            run["head_branch"] == embedded["head_branch"] and started <= created == updated <= finished and
            artifact["name"] == f"reviewed-matrix-leaf-release-ready-{rid}" and artifact["expired"] is False,
            "Wrong archive name, workflow, or original completed rehearsal attempt")
    plural = jobs["jobs"]
    checkpoint = f'Rehearsal manifest {pin["manifest_sha256"]} checksums {pin["checksum_index_sha256"]}'
    require(isinstance(plural, list) and jobs["total_count"] == len(plural) == 2 and
            {j["name"] for j in plural} == {"rehearse", checkpoint}, "Missing exact independent Jobs API digest checkpoint")
    for job in plural:
        require(job["run_id"] == rid and job["head_sha"] == pin["workflow_head"] and job["run_attempt"] == attempt and
                job["status"] == "completed" and job["conclusion"] == "success",
                "Jobs API checkpoint belongs to another or unsuccessful attempt")
    require(zip_path.is_file() and not zip_path.is_symlink() and
            0 < zip_path.stat().st_size <= strict.ARCHIVE_LIMIT and p.hash_file(zip_path) == pin["artifact_sha256"],
            "Expected exact independently digest-pinned successful rehearsal ZIP")


def checksum_index(data, names):
    expected = data.decode().splitlines()
    require(len(expected) == len(names), "Wrong checksum index coverage")
    shas = {}
    for line in expected:
        key = line.split("  ", 1)
        require(len(key) == 2 and p.HEX.fullmatch(key[0]) and key[1] in names and key[1] not in shas,
                "Unsupported, missing or duplicate checksum index entry")
        shas[key[1]] = key[0]
    require(set(shas) == names, "Checksum index does not exactly cover every release asset")
    return shas


def member_sha(z, item):
    require(0 < item.file_size <= p.MAX_BLOB, "Invalid bounded ZIP asset: " + item.filename)
    checksum = hashlib.sha256()
    count = 0
    with z.open(item) as fd:
        for chunk in iter(lambda: fd.read(1024 * 1024), b""):
            count += len(chunk)
            require(count <= item.file_size, "Expanded asset larger than ZIP metadata")
            checksum.update(chunk)
    require(count == item.file_size, "Truncated release asset")
    return checksum.hexdigest()


def verify_layout(zip_path, pin):
    with zipfile.ZipFile(zip_path) as z:
        members = strict.checked_members(z)
        assets = {n: i for n, i in members.items() if not i.is_dir()}
        if all(n.startswith("release-assets/") for n in assets):
            assets = {n.removeprefix("release-assets/"): i for n, i in assets.items()}
        require(BASE <= assets.keys() and len(assets) <= MAX_ARTIFACT_MEMBERS and
                all(NAME.fullmatch(n) for n in assets) and
                sum(i.file_size for i in assets.values()) <= strict.ARCHIVE_LIMIT,
                "Not a bounded flat source-rehearsal release-assets ZIP")
        def small(name):
            return strict.read_small(z, members, assets[name].filename)
        index, manifest = small("SHA256SUMS"), small("manifest.json")
        require(p.digest(index) == pin["checksum_index_sha256"] and p.digest(manifest) == pin["manifest_sha256"],
                "Exact manifest/checksum index differs from independent reviewed checkpoint")
        sha = checksum_index(index, assets.keys() - {"SHA256SUMS"})
        for n, expected in sha.items():
            require(member_sha(z, assets[n]) == expected, "Indexed candidate asset SHA differs: " + n)
        m, source = p.parse(manifest), p.parse(small("SOURCE-PROVENANCE.json"))
        rid = pin["candidate_run_id"]
        tag = f"monterey-arm64-batch-{rid}"
        require(set(m) == {"schema", "target", "status", "core_revision", "run_id", "release_root_url", "bottles"} and
                m["schema"] == 1 and m["status"] == "ci-only-candidate-layout" and m["target"] == TARGET and
                m["run_id"] == rid and m["release_root_url"] == p.DOWNLOAD + tag and p.REV.fullmatch(m["core_revision"])
                and sorted(m["bottles"]) == sorted(pin["formulas"]), "Candidate layout or exact publication tag/formula scope differs")
        require(source["schema"] == 1 and source["run_id"] == rid and source["core_revision"] == m["core_revision"] and
                source["verification"] == "CI-verified only; not Monterey ABI or native runtime verified" and
                source["packages"].keys() == m["bottles"].keys(), "Source provenance is not scoped to this exact CI candidate")
        expected_assets = set(BASE)
        packages = {}
        for n, b in sorted(m["bottles"].items()):
            v = b["version"]
            bottle = f"{n}-{v}.{TARGET}.bottle.tar.gz"
            q = source["packages"][n]
            src, recipe, notices = (q[k] for k in ("source_asset", "build_recipe_asset", "license_assets"))
            allowed = {bottle, src, recipe}
            require(VERSION.fullmatch(v) and b["filename"] == bottle and b["dependencies"] == {} and
                    p.HEX.fullmatch(b["release_recipe_sha256"]) and sha[bottle] == b["sha256"] and
                    recipe == f"{n}-{v}-build-recipe.rb.txt" and sha[recipe] == b["source_recipe_sha256"] and
                    src in {f"{n}-{v}-source.{ext}" for ext in ("tar.gz", "tar.xz", "tar.bz2")} and
                    sha[src] == q["source_sha256"] and len(allowed) == 3,
                    "Candidate bottle/source/recipe drift or non-leaf input: " + n)
            require(isinstance(notices, list) and 1 <= len(notices) <= 20 and len(set(notices)) == len(notices) and
                    all(k.startswith(n + "-") and k.endswith(".txt") and k in sha for k in notices) and
                    not (allowed & set(notices)), "Missing, unsupported or colliding source notices: " + n)
            url = urlsplit(q["source_url"])
            raw_recipe = small(recipe).decode()
            require(url.scheme == "https" and url.hostname and not url.username and not url.password and
                    not url.query and not url.fragment and f'  url "{q["source_url"]}"\n' in raw_recipe and
                    f'  sha256 "{q["source_sha256"]}"\n' in raw_recipe,
                    "Corresponding source URL/SHA differs from original recipe: " + n)
            allowed.update(notices)
            require(not expected_assets & allowed, "Asset name overlap or unlisted ancillary inputs")
            expected_assets.update(allowed)
            packages[n] = {"version": v, "bottle_sha256": b["sha256"], "release_recipe_sha256": b["release_recipe_sha256"],
                           "source_archive_sha256": q["source_sha256"], "source_recipe_sha256": b["source_recipe_sha256"],
                           "notice_sha256": {k: sha[k] for k in notices}}
        require(expected_assets == set(assets), "Extra asset outside the exact source-attached release set")
        return {"release_tag": tag, "candidate_run_id": rid, "core_revision": m["core_revision"],
                "rehearsal": pin, "packages": packages, "publication_state": "not checked; separate remote preflight required"}


def report(lock, inputs):
    require(inputs.is_dir() and not inputs.is_symlink() and set(lock) == {"schema", "mode", "target", "candidates"}
            and lock["schema"] == 1 and lock["target"] == TARGET and lock["mode"] == "reviewed-matrix-rehearsal-aggregate-v1"
            and isinstance(lock["candidates"], list) and 1 <= len(lock["candidates"]) <= MAX_GROUPS,
            "Unexpected bounded offline matrix rehearsal aggregate lock")
    groups, observed = [], set()
    keys = {"rehearsal_run_id", "artifact_id", "artifact_sha256", "candidate_run_id"}
    seen = {k: set() for k in keys}
    for pin in lock["candidates"]:
        valid_pin(pin)
        require(not observed & set(pin["formulas"]), "Overlapping formulae across independently reviewed candidates")
        observed.update(pin["formulas"])
        require(len(observed) <= MAX_FORMULAS, "Aggregate exact package count exceeds review bound")
        for k, values in seen.items():
            require(pin[k] not in values, f"Duplicate independent release pin: {k}")
            values.add(pin[k])
        folder = inputs / str(pin["rehearsal_run_id"])
        require(folder.is_dir() and not folder.is_symlink(), "Missing safe exact rehearsal input directory")
        archive = folder / "candidate.zip"
        verified_identity(pin, read(folder / "run.json"), read(folder / "artifact.json"), read(folder / "jobs.json"), archive)
        groups.append(verify_layout(archive, pin))
    return {"schema": 1, "status": "verified-candidate-inventory-release-planning-only", "target": TARGET,
            "candidate_count": len(groups), "formula_count": len(observed),
            "independent_candidate_root_groups": sorted(groups, key=lambda x: x["candidate_run_id"]),
            "automatic_merge_or_publication_authorized": False, "monterey_abi_verified": False,
            "native_runtime_verified": False}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--review", type=Path, required=True)
    parser.add_argument("--inputs", type=Path, required=True)
    a = parser.parse_args()
    try:
        print(json.dumps(report(read(a.review), a.inputs), sort_keys=True, indent=2))
    except (AttributeError, KeyError, OSError, TypeError, ValueError, zipfile.BadZipFile, subprocess.CalledProcessError) as e:
        parser.exit(1, f"Rehearsal aggregation refused: {e}\n")
