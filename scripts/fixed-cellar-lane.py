#!/usr/bin/env python3
"""Proof-only renderer for independently reviewed ncurses fixed-Cellar artifacts."""
import argparse
import hashlib
import importlib.util
import json
import os
import shutil
import tempfile
import zipfile
from pathlib import Path


def load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


stage = load("verified-cohort-staging")
legacy = load("legacy-formula")
public, require = stage.public, stage.require
PREFIX, CELLAR = "/opt/homebrew", "/opt/homebrew/Cellar"
NAME, VERSION = "ncurses", "6.6"
TARGET = "arm64_monterey"
CORE = "a3533922a798949706845bbaf0a03f642ef1f7da"
RECIPE = "c3d7586f72b7af949e6d0b325a4f71e3fbda057cbfe10fb8ed9175eb4fc23b81"
WORKFLOW = ".github/workflows/monterey-fixed-ncurses-build.yml"
ARTIFACT_NAME = "monterey-fresh-fixed-ncurses-originals-NOT-PUBLISHABLE"
SOURCE_SHA = "355b4cbbed880b0381a04c46617b7656e362585d52e9cf84a67e2009b749ff11"
QUARANTINED = {49818130175, 49819679463}
STEM = f"{NAME}--{VERSION}.{TARGET}.bottle"
CONVENTIONAL = f"{NAME}-{VERSION}.{TARGET}.bottle.tar.gz"


def locations(prefix, cellar, *, relocation=None):
    require(prefix == PREFIX and cellar == CELLAR and not relocation,
            "Fixed ncurses requires exact /opt/homebrew and /opt/homebrew/Cellar, with no relocation override")


def original_metadata(raw, archive_sha):
    item = public.parse(raw)
    require(isinstance(item, dict) and set(item) in ({NAME}, {"homebrew/core/ncurses"}),
            "Unexpected original fixed-cellar JSON object")
    entry, = item.values()
    formula, bottle = entry["formula"], entry["bottle"]
    tags = bottle["tags"]
    require(formula["name"] == NAME and formula["pkg_version"] == VERSION and
            set(tags) == {TARGET} and bottle.get("rebuild", 0) == 0, "Wrong formula, revision or bottle tag")
    tag = tags[TARGET]
    cellar_fields = [x["cellar"] for x in (tag, bottle) if "cellar" in x]
    require(cellar_fields and all(field == CELLAR for field in cellar_fields),
            "Original cellar is not exactly the fixed standard path")
    require(tag["sha256"] == archive_sha and tag["local_filename"] == STEM + ".tar.gz" and
            tag["filename"] in {CONVENTIONAL, STEM + ".tar.gz"}, "Original bottle identity or filename mismatch")


def verified_review(review, run, artifact):
    expected = {"schema", "policy", "formula", "version", "target", "core_revision",
                "prefix", "cellar", "run_id", "workflow_head", "artifact_id", "artifact_sha256",
                "archive_sha256", "metadata_sha256"}
    require(set(review) == expected and review["schema"] == 1 and
            review["policy"] == "ncurses-6.6-fixed-cellar-proof-v1" and review["formula"] == NAME and
            review["version"] == VERSION and review["target"] == TARGET and
            review["core_revision"] == CORE, "Unexpected fixed-cellar review contract")
    locations(review["prefix"], review["cellar"])
    require(type(review["run_id"]) is int and review["run_id"] > 0 and review["run_id"] not in QUARANTINED and
            all(public.HEX.fullmatch(review[k]) for k in ("archive_sha256", "metadata_sha256")) and
            run["path"] == WORKFLOW and artifact["name"] == ARTIFACT_NAME,
            "Requires a fresh specifically reviewed successful ncurses build workflow and named artifact")
    stage.verified_run(run, artifact, {"run_id": review["run_id"]}, review["artifact_id"],
                       review["artifact_sha256"], review["workflow_head"])


def verify_plan_records(plan, execution, audit, archive_sha):
    require(plan["schema"] == 1 and plan["status"] == "pilot-plan-only" and plan["target"] == TARGET and
            plan["core_revision"] == CORE and plan["roots"] == [NAME] and len(plan["jobs"]) == 1 and
            plan["host_tools"] == [] and plan["reviewed_system_build_tools"] == {} and plan["counts"] == {"build": 1, "staged": 0, "official": 0},
            "Not the isolated reviewed source build")
    job, = plan["jobs"]
    require(job["name"] == NAME and job["version"] == VERSION and job["action"] == "build" and
            job["dependencies"] == [] and job["host_tools"] == [] and set(execution) == {NAME} and
            execution[NAME] == {"action": "build", "version": VERSION, "dependencies": {}, "sha256": archive_sha},
            "Incomplete exact fixed-cellar execution")
    for check in audit:
        require(check["formula"] == NAME and bool(check["files"]) and check["errors"] == [],
                "Missing passing ncurses hosted Mach-O audit")


def render(archive, review, run, artifact, recipe, output):
    verified_review(review, run, artifact)
    require(recipe.is_file() and not recipe.is_symlink() and public.hash_file(recipe) == RECIPE,
            "Pinned ncurses recipe does not match")
    require(archive.is_file() and not archive.is_symlink() and archive.stat().st_size <= stage.ARCHIVE_LIMIT and
            public.hash_file(archive) == review["artifact_sha256"], "Original CI artifact ZIP differs")
    require(not output.exists() and not output.is_symlink() and output.parent.is_dir(),
            "Use an absent output under a caller-owned directory")
    with zipfile.ZipFile(archive) as z, tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        files = stage.checked_members(z)
        def small(name):
            return stage.read_small(z, files, f"results/{name}")
        plan, execution = map(public.parse, (small("plan.json"), small("execution.json")))
        audits = [public.parse(small(f"ncurses-{phase}-audit.json")) for phase in ("source", "poured")]
        verify_plan_records(plan, execution, audits, review["archive_sha256"])
        raw = small(STEM + ".json")
        require(public.digest(raw) == review["metadata_sha256"], "Original Brew metadata digest differs")
        original_metadata(raw, review["archive_sha256"])
        scratch = Path(tmp)
        bottle = scratch / (STEM + ".tar.gz")
        item = files["results/" + bottle.name]
        require(not item.is_dir() and 0 < item.file_size <= public.MAX_BLOB, "Unbounded original bottle")
        with z.open(item) as f, bottle.open("xb") as dst:
            shutil.copyfileobj(f, dst)
        require(public.hash_file(bottle) == review["archive_sha256"], "Original bottle SHA differs")
        meta = scratch / (STEM + ".json")
        meta.write_bytes(raw)
        # Proof-only loopback endpoint; never a public release-layout manifest.
        rendered = legacy._generate(recipe, meta, scratch, "http://127.0.0.1:8765",
                                    reviewed_fixed_cellar=CELLAR)
        bundle = scratch / "layout"
        assets = bundle / "assets"
        assets.mkdir(parents=True)
        shutil.copyfile(scratch / "serve" / CONVENTIONAL, assets / CONVENTIONAL)
        require(public.hash_file(assets / CONVENTIONAL) == review["archive_sha256"], "Rendered archive bytes differ")
        (bundle / f"{NAME}.rb").write_text(rendered)
        proof = {"schema": 1, "status": "fixed-cellar-hosted-proof-layout-only", "formula": NAME,
                 "version": VERSION, "prefix": PREFIX, "cellar": CELLAR, "target": TARGET,
                 "core_revision": CORE, "source_recipe_sha256": RECIPE, "source_sha256": SOURCE_SHA,
                 "bottle_sha256": review["archive_sha256"], "original_metadata_sha256": review["metadata_sha256"],
                 "rendered_recipe_sha256": hashlib.sha256(rendered.encode()).hexdigest(),
                 "original_artifact_sha256": review["artifact_sha256"], "build_run_id": review["run_id"],
                 "publication_admitted": False, "monterey_abi_or_native_admitted": False}
        (bundle / "fixed-cellar-proof.json").write_text(json.dumps(proof, indent=2, sort_keys=True) + "\n")
        os.rename(bundle, output)
    return proof


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    sub = cli.add_subparsers(dest="mode", required=True)
    check = sub.add_parser("check-locations")
    check.add_argument("prefix")
    check.add_argument("cellar")
    make = sub.add_parser("render")
    for field in ("archive", "review", "run-record", "artifact-record", "recipe", "output"):
        make.add_argument("--" + field, type=Path, required=True)
    args = cli.parse_args()
    try:
        if args.mode == "check-locations":
            locations(args.prefix, args.cellar, relocation=os.environ.get("HOMEBREW_RELOCATE_BUILD_PREFIX"))
        else:
            read = lambda file: public.parse(file.read_bytes())
            result = render(args.archive, read(args.review), read(args.run_record),
                            read(args.artifact_record), args.recipe, args.output)
            print(json.dumps(result, indent=2))
    except (AttributeError, KeyError, OSError, TypeError, ValueError, zipfile.BadZipFile) as exc:
        cli.exit(1, f"Fixed-cellar lane refused: {exc}\n")
