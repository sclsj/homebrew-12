#!/usr/bin/env python3
"""Render the exact MPFR candidate without making any release-layout artifact."""
import argparse
import hashlib
import importlib.util
import json
import os
import re
import shutil
import tempfile
import zipfile
from pathlib import Path


def load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


mixed = load("resolve-mpfr-staged-cohort")
legacy = load("legacy-formula")
stage, public = mixed.strict, mixed.public
require = public.require
PROOF_RUN = 49819503678
PROOF_HEAD = "6ad7d806fae8f80f91d9d16058a79addc476f461"
PROOF_ARTIFACT_ID = 17010179722
PROOF_ARTIFACT_SHA = "5e60f1d03e79ebd5940e73ad0ce2b62db2efb24fced8f67aa107742a81eda5a8"
PROOF_WORKFLOW = ".github/workflows/monterey-mpfr-staged-proof.yml"
PROOF_ARTIFACT_NAME = "monterey-mpfr-staged-build-evidence-NOT-PUBLISHABLE"
GMP_BASELINE = "closed-cohort-49803756297"
EXPECTED_ROOT = f"https://github.com/sclsj/homebrew-12/releases/download/monterey-arm64-batch-{PROOF_RUN}"
MPFR_STEM = "mpfr--4.2.2.arm64_monterey.bottle"
MPFR_FILENAME = "mpfr-4.2.2.arm64_monterey.bottle.tar.gz"


def verify_public_gmp(evidence, public_manifest, archive):
    spec = public.release_spec(evidence, GMP_BASELINE)
    require(spec["run_id"] == mixed.GMP_EVIDENCE["run_id"] and
            spec["manifest_sha256"] == mixed.GMP_EVIDENCE["release_manifest_sha256"],
            "GMP's public release or manifest differs from the staged build review")
    require(public_manifest.is_file() and not public_manifest.is_symlink() and
            0 < public_manifest.stat().st_size <= public.MAX_MANIFEST, "Invalid released GMP manifest file")
    manifest = public.validate_manifest(public_manifest.read_bytes(), spec)
    require(manifest["core_revision"] == mixed.REVISION and
            public.closure(manifest["bottles"], ["gmp"]) == ["gmp"],
            "Published GMP comes from a different revision or has a different closure")
    gmp = manifest["bottles"]["gmp"]
    require(gmp["version"] == "6.3.0" and gmp["sha256"] == mixed.GMP_DIGEST and
            gmp["dependencies"] == {} and public.HEX.fullmatch(gmp["release_recipe_sha256"]) and
            gmp["source_recipe_sha256"] == mixed.RECIPES["gmp"][1],
            "Published GMP is not the exact staged dependency")
    require(archive.is_file() and not archive.is_symlink() and 0 < archive.stat().st_size <= public.MAX_BLOB and
            public.hash_file(archive) == gmp["sha256"], "Independently downloaded GMP archive has incorrect bytes")
    return {"release_baseline": GMP_BASELINE, "release_tag": spec["tag"],
            "release_manifest_sha256": spec["manifest_sha256"],
            "public_url": spec["root"] + "/" + gmp["filename"],
            "filename": gmp["filename"], "version": gmp["version"], "sha256": gmp["sha256"],
            "dependencies": gmp["dependencies"], "release_recipe_sha256": gmp["release_recipe_sha256"]}


def verified_records(z, members, scratch):
    results = scratch / "results"
    results.mkdir()
    names = ["plan.json", "execution.json", "build-identity.json", "gmp-poured-audit.json",
             "mpfr-source-audit.json", "mpfr-poured-audit.json", "mpfr-direct-dylibs.txt",
             "mpfr-gmp-dyld.txt", "mpfr-gmp-smoke.txt", MPFR_STEM + ".json"]
    for name in names:
        (results / name).write_bytes(stage.read_small(z, members, "results/" + name))
    lock_raw = stage.read_small(z, members, "admission/staging-lock.json")
    mixed.review_stage(public.parse(lock_raw))

    member = members["results/" + MPFR_STEM + ".tar.gz"]
    require(not member.is_dir() and 0 < member.file_size <= public.MAX_BLOB, "Invalid original MPFR bottle")
    with z.open(member) as src, (results / (MPFR_STEM + ".tar.gz")).open("xb") as dst:
        shutil.copyfileobj(src, dst)
    plan = mixed.read(results / "plan.json")
    proof = mixed.verify_build(plan, results)
    require(proof == mixed.read(results / "build-identity.json"),
            "Original mixed-run build identity does not match its reverified outputs")
    gmp_path = r"/opt/homebrew/(?:Cellar/gmp/6\.3\.0|opt/gmp)/lib/libgmp\.10\.dylib(?=\s|$)"
    mpfr_path = r"/opt/homebrew/(?:Cellar/mpfr/4\.2\.2|opt/mpfr)/lib/libmpfr\.6\.dylib(?=\s|$)"
    linked = (results / "mpfr-direct-dylibs.txt").read_text()
    loaded = (results / "mpfr-gmp-dyld.txt").read_text()
    smoke = (results / "mpfr-gmp-smoke.txt").read_text()
    require(re.search(gmp_path, linked) and re.search(gmp_path, loaded) and
            re.search(mpfr_path, loaded) and smoke.strip() == "MPFR 4.2.2; GMP 6.3.0",
            "Missing exact GMP linkage, loader, or mixed-runtime evidence")
    return results, proof, public.digest(lock_raw)


def export(origin_zip, run, artifact, gmp_evidence, gmp_manifest, gmp_archive, recipe, output):
    require(run["path"] == PROOF_WORKFLOW and artifact["name"] == PROOF_ARTIFACT_NAME,
            "Not the named MPFR hosted build proof workflow output")
    stage.verified_run(run, artifact, {"run_id": PROOF_RUN}, PROOF_ARTIFACT_ID,
                       PROOF_ARTIFACT_SHA, PROOF_HEAD)
    require(origin_zip.is_file() and not origin_zip.is_symlink() and
            0 < origin_zip.stat().st_size <= stage.ARCHIVE_LIMIT and
            public.hash_file(origin_zip) == PROOF_ARTIFACT_SHA, "Original MPFR proof ZIP digest mismatch")
    require(recipe.is_file() and not recipe.is_symlink() and
            public.hash_file(recipe) == mixed.RECIPES["mpfr"][1], "Original pinned MPFR recipe differs")
    require(not output.exists() and not output.is_symlink() and output.parent.is_dir(),
            "Use an absent output under an existing caller-owned directory")
    external = verify_public_gmp(gmp_evidence, gmp_manifest, gmp_archive)
    with zipfile.ZipFile(origin_zip) as z, tempfile.TemporaryDirectory(dir=output.parent) as td:
        members = stage.checked_members(z)
        tmp = Path(td)
        results, proof, lock_digest = verified_records(z, members, tmp)
        require(proof["runtime_dependency_bottles"] == {"gmp": external["sha256"]},
                "Exact cross-release edge differs from original MPFR build")
        rendered = legacy.generate(recipe, results / (MPFR_STEM + ".json"), results, EXPECTED_ROOT)
        out = tmp / "candidate"
        (out / "bottles").mkdir(parents=True)
        recipe_output = out / "recipes" / mixed.RECIPES["mpfr"][0]
        recipe_output.parent.mkdir(parents=True)
        recipe_output.write_text(rendered)
        archive_output = out / "bottles" / MPFR_FILENAME
        shutil.copyfile(results / "serve" / MPFR_FILENAME, archive_output)
        require(public.hash_file(archive_output) == proof["mpfr_sha256"], "Export altered the MPFR bytes")
        contract = {
            "schema": 1, "status": "cross-release-review-candidate-not-publishable",
            "target": public.TARGET, "core_revision": mixed.REVISION,
            "proposed_release_root_not_published": EXPECTED_ROOT,
            "proof": {"run_id": PROOF_RUN, "workflow_head": PROOF_HEAD, "artifact_id": PROOF_ARTIFACT_ID,
                      "artifact_sha256": PROOF_ARTIFACT_SHA, "gmp_staging_lock_sha256": lock_digest,
                      "status": proof["status"]},
            "new_bottles": {"mpfr": {
                "version": "4.2.2", "filename": MPFR_FILENAME, "sha256": proof["mpfr_sha256"],
                "original_metadata_sha256": proof["mpfr_original_metadata_sha256"],
                "source_archive_sha256": proof["mpfr_source_sha256"],
                "source_recipe_sha256": mixed.RECIPES["mpfr"][1],
                "rendered_recipe_sha256": hashlib.sha256(rendered.encode()).hexdigest(),
                "dependencies": {"gmp": external["sha256"]},
            }},
            "existing_public_dependencies_not_rebundled": {"gmp": external},
            "pending_gates": ["corresponding-source", "legacy-pour-and-linkage",
                              "ordinary-preview-and-collateral", "authorized-publication-and-HTTPS-readback"],
            "release_admitted": False, "monterey_abi_or_native_admitted": False,
        }
        (out / "candidate.json").write_text(json.dumps(contract, indent=2, sort_keys=True) + "\n")
        os.rename(out, output)
    return contract


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("origin-zip", "run-record", "artifact-record", "evidence", "gmp-manifest",
                  "gmp-archive", "mpfr-recipe", "output"):
        parser.add_argument("--" + field, type=Path, required=True)
    args = parser.parse_args()
    try:
        contract = export(args.origin_zip, mixed.read(args.run_record), mixed.read(args.artifact_record),
                          mixed.read(args.evidence), args.gmp_manifest, args.gmp_archive,
                          args.mpfr_recipe, args.output)
        print(json.dumps(contract, indent=2, sort_keys=True))
    except (AttributeError, KeyError, OSError, TypeError, ValueError, zipfile.BadZipFile) as exc:
        parser.exit(1, f"MPFR export refused: {exc}\n")
