#!/usr/bin/env python3
"""Cross-check original Brew metadata for a future separate MPC build; install nothing."""
import argparse
import importlib.util
import json
import os
import shutil
import tempfile
import zipfile
from pathlib import Path


def load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


x = load("export-mpfr-cross-release")
c = load("cache-published-closure")
public, strict, mixed = x.public, x.stage, x.mixed
require = public.require
GMP_PATH = ".github/workflows/monterey-closed-cohort.yml"
GMP_ARTIFACT_NAME = "monterey-closed-cohort-evidence"
MPFR_TAG = "monterey-arm64-batch-49819503678"
MPFR_MANIFEST = "52e42c5bf72995182db73f017ba4e14b2a99909857dddc83145249e445f5d8d1"
NAMES = {"gmp", "mpfr"}


def read(path):
    return public.parse(path.read_bytes())


def release_specs(evidence, mpfr_baseline):
    require(mpfr_baseline != x.GMP_BASELINE, "Expected independently published MPFR and GMP baselines")
    anchors = [
        {"baseline": x.GMP_BASELINE, "tag": f"monterey-arm64-batch-{mixed.GMP_EVIDENCE['run_id']}",
         "manifest_sha256": mixed.GMP_EVIDENCE["release_manifest_sha256"]},
        {"baseline": mpfr_baseline, "tag": MPFR_TAG, "manifest_sha256": MPFR_MANIFEST},
    ]
    g, m = (c.anchored_release(evidence, a) for a in anchors)
    # The digest is of the reviewed publication layout, not on its own
    # publication. The CI ledger event and new anonymous bytes are compulsory.
    require(set(m["pins"]) == {"mpfr"} and m["pins"]["mpfr"]["version"] == "4.2.2" and
            m["pins"]["mpfr"]["dependencies"] == {"gmp": mixed.GMP_DIGEST},
            "Recorded MPFR publication and exact GMP edge are required")
    return g, m


def public_closure(evidence, mpfr_baseline, temp_cache, fetch=public.download):
    specs = release_specs(evidence, mpfr_baseline)
    temp_cache.mkdir()
    reads = []
    for s in specs:
        cached = public.verified_cache(temp_cache, "manifests", s["manifest_sha256"], "manifest.json",
            s["root"], public.MAX_MANIFEST, fetch, validator=lambda raw: c.validate_manifest(raw, s))
        manifest = c.validate_manifest(cached.read_bytes(), s)
        require(manifest["core_revision"] == mixed.REVISION, "Not the exact shared upstream recipe revision")
        reads.append((s, manifest))
    rows, origin, order = c.index(reads, {"mpfr": specs[1]["pins"]["mpfr"]["sha256"], "gmp": mixed.GMP_DIGEST})
    require(order == ["gmp", "mpfr"], "Unexpected runtime closure for the future MPC build")
    paths = {}
    for n in order:
        row = rows[n]
        paths[n] = public.verified_cache(temp_cache, "blobs", row["sha256"], row["filename"],
                                         origin[n]["root"], public.MAX_BLOB, fetch)
        require(row["source_recipe_sha256"] == mixed.RECIPES[n][1],
                f"Unexpected original formula source for {n}")
    return rows, origin, paths


def verify_identity(archive, run, artifact, expected, workflow, name):
    require(run["path"] == workflow and artifact["name"] == name and artifact["expired"] is False,
            f"Not the named live original {name} artifact")
    strict.verified_run(run, artifact, {"run_id": expected["run_id"]}, expected["artifact_id"],
                        expected["artifact_sha256"], expected["workflow_head"])
    require(archive.is_file() and not archive.is_symlink() and 0 < archive.stat().st_size <= strict.ARCHIVE_LIMIT
            and public.hash_file(archive) == expected["artifact_sha256"], "Original artifact ZIP hash mismatch")


def exact_binding(rows, original_gmp_lock, used_gmp_lock, mpfr_proof):
    # Check all exact metadata/closure fields from the previously admitted GMP
    # input, not just the bottle bytes named by MPFR's execution record.
    mixed.review_stage(original_gmp_lock)
    mixed.review_stage(used_gmp_lock)
    require(original_gmp_lock == used_gmp_lock,
            "MPFR used a different GMP staging lock or original metadata")
    old = original_gmp_lock["sources"][0]["bottles"]["gmp"]
    require(all(old[k] == rows["gmp"][k] for k in ("version", "sha256", "dependencies")) and
            mpfr_proof["mpfr_sha256"] == rows["mpfr"]["sha256"] and
            mpfr_proof["runtime_dependency_bottles"] == rows["mpfr"]["dependencies"] == {"gmp": old["sha256"]},
            "Original GMP/MPFR execution does not equal the independent public runtime graph")
    return {"gmp": old["metadata_sha256"], "mpfr": mpfr_proof["mpfr_original_metadata_sha256"]}


def preserve(name, original, destination, metadata_pin, public_path, row):
    stem = f"{name}--{row['version']}.{public.TARGET}.bottle"
    original_json, original_tar = original / (stem + ".json"), original / (stem + ".tar.gz")
    require(all(f.is_file() and not f.is_symlink() for f in (original_json, original_tar, public_path)),
            "Expected real original, public and metadata files")
    raw = original_json.read_bytes()
    strict.verify_original_metadata(raw, name, {**row, "metadata_sha256": metadata_pin})
    require(public.hash_file(original_tar) == public.hash_file(public_path) == row["sha256"],
            "Original CI bottle and independent public bytes differ")
    destination.mkdir()
    # Deliberately not a legacy staging layout. Never fabricate Brew JSON.
    shutil.copyfile(original_json, destination / "original-brew-metadata.json")
    shutil.copyfile(original_tar, destination / "original-bottle.tar.gz")
    require(public.hash_file(destination / "original-brew-metadata.json") == metadata_pin and
            public.hash_file(destination / "original-bottle.tar.gz") == row["sha256"], "Staged copy changed")
    return {"original_metadata_sha256": metadata_pin, "original_metadata": f"original/{name}/original-brew-metadata.json",
            "original_bottle": f"original/{name}/original-bottle.tar.gz"}


def review(args, fetch=public.download):
    require(args.output.parent.is_dir() and not args.output.exists() and not args.output.is_symlink(),
            "Use an absent report output under an existing caller-owned directory")
    require(args.gmp_zip.resolve() != args.mpfr_zip.resolve(), "Original artifacts must be independent")
    gmp = mixed.GMP_EVIDENCE
    mpfr = {"run_id": x.PROOF_RUN, "workflow_head": x.PROOF_HEAD, "artifact_id": x.PROOF_ARTIFACT_ID,
            "artifact_sha256": x.PROOF_ARTIFACT_SHA}
    gmp_run, gmp_art = read(args.gmp_run), read(args.gmp_artifact)
    mpfr_run, mpfr_art = read(args.mpfr_run), read(args.mpfr_artifact)
    verify_identity(args.gmp_zip, gmp_run, gmp_art, gmp, GMP_PATH, GMP_ARTIFACT_NAME)
    verify_identity(args.mpfr_zip, mpfr_run, mpfr_art, mpfr, x.PROOF_WORKFLOW, x.PROOF_ARTIFACT_NAME)
    evidence = read(args.evidence)
    with tempfile.TemporaryDirectory(dir=args.output.parent) as d:
        td = Path(d)
        rows, origin, public_paths = public_closure(evidence, args.mpfr_baseline, td / "public", fetch=fetch)
        existing = td / "existing-gmp"
        gmp_lock = strict.materialize(evidence, x.GMP_BASELINE, args.gmp_zip, gmp_run, gmp_art, existing, ["gmp"],
            artifact_id=gmp["artifact_id"], artifact_digest=gmp["artifact_sha256"], workflow_head=gmp["workflow_head"])
        with zipfile.ZipFile(args.mpfr_zip) as z:
            members = strict.checked_members(z)
            results, mpfr_proof, lock_digest = x.verified_records(z, members, td)
            used_gmp_lock = public.parse(strict.read_small(z, members, "admission/staging-lock.json"))
        pins = exact_binding(rows, gmp_lock, used_gmp_lock, mpfr_proof)
        out = td / "output"
        (out / "original").mkdir(parents=True)
        report = {"schema": 1, "status": "raw-cross-release-dependency-review-not-executor-staging",
                 "target": public.TARGET, "core_revision": mixed.REVISION, "future_consumer": "mpc",
                 "exact_mpfr_input_gmp_staging_lock_sha256": lock_digest,
                 "runtime_order": ["gmp", "mpfr"], "bottles": {},
                 "executor_staging_admitted": False, "build_key_admitted": False,
                 "monterey_abi_verified": False, "native_runtime_verified": False}
        for n, src, identity in (("gmp", existing / "original", gmp), ("mpfr", results, mpfr)):
            raw = preserve(n, src, out / "original" / n, pins[n], public_paths[n], rows[n])
            report["bottles"][n] = {**c.exact_external(origin[n], rows[n]), **raw, "original_artifact": identity}
        (out / "report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
        os.rename(out, args.output)
    return report


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("gmp-zip", "gmp-run", "gmp-artifact", "mpfr-zip", "mpfr-run", "mpfr-artifact", "evidence", "output"):
        p.add_argument("--" + name, type=Path, required=True)
    p.add_argument("--mpfr-baseline", required=True)
    try:
        review(p.parse_args())
        print("Reviewed original MPFR/GMP bytes and metadata; not an executor staging lock.")
    except (AttributeError, KeyError, OSError, TypeError, ValueError, zipfile.BadZipFile) as e:
        p.exit(1, f"MPC dependency review refused: {e}\n")
