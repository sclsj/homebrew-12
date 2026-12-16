#!/usr/bin/env python3
"""Validate the exact hosted MPFR handoff and package a CI-only release offline."""
import argparse
import importlib.util
import os
import re
import shutil
import tempfile
import zipfile
from pathlib import Path

s = importlib.util.spec_from_file_location("rehearsal", Path(__file__).with_name("rehearse-mpfr-release.py"))
r = importlib.util.module_from_spec(s)
s.loader.exec_module(r)
public, exporter, stage, mixed = r.public, r.exporter, r.stage, r.mixed
require = public.require
REHEARSAL_RUN = 49824624353
REHEARSAL_HEAD = "10d4cb6f1832acd1eb993511a6bd4aa719972ff1"
REHEARSAL_ARTIFACT = 17012627130
REHEARSAL_SHA = "1c6f10d6a3e07bd80534704bb3f2171027dbaff2b88a83f8ba1b00fe155c934f"
WORKFLOW = ".github/workflows/monterey-mpfr-release-rehearsal.yml"
ARTIFACT_NAME = "MPFR-hosted-rehearsal-passed-review-before-publication"
SOURCE_URL = "https://ftp.gnu.org/gnu/mpfr/mpfr-4.2.2.tar.xz"
SOURCE_RECIPE = "mpfr-4.2.2-build-recipe.rb.txt"
RELEASE_RECIPE = "mpfr-4.2.2-release-recipe.rb.txt"
RECIPES = ("sources/mpfr-original.rb", "sources/mpfr-candidate-rendered.rb", "recipes/mpfr.rb")
NOTICE_ASSETS = {x: "mpfr-4.2.2-" + x + ".txt" for x in r.NOTICE_NAMES}
BOTTLE = "bottles/" + exporter.MPFR_FILENAME
HANDOFF = "reviewed-cross-release.json"
INPUT = {"candidate.json", BOTTLE, *RECIPES, "sources/" + r.SOURCE_NAME, HANDOFF,
         *("sources/notices/" + x for x in r.NOTICE_NAMES)}
ASSETS = {exporter.MPFR_FILENAME, SOURCE_RECIPE, RELEASE_RECIPE, r.SOURCE_NAME, HANDOFF,
          *NOTICE_ASSETS.values(), "manifest.json", "source-manifest.json", "SHA256SUMS"}
EVIDENCE = {"before.json", "metadata.json", "http.log", "otool.log", "dyld.log", "smoke.log",
            "formula-tests.json", "install.log", "formula-tests.log"}


def verify_origin(run, artifact, archive):
    stage.verified_run(run, artifact, {"run_id": REHEARSAL_RUN}, REHEARSAL_ARTIFACT, REHEARSAL_SHA, REHEARSAL_HEAD)
    require(run["path"] == WORKFLOW and run["head_branch"] == "dot/monterey-rollback"
            and run["event"] == "push" and artifact["name"] == ARTIFACT_NAME and artifact["expired"] is False
            and r.digest(archive, stage.ARCHIVE_LIMIT) == REHEARSAL_SHA,
            "Not the exact successful rehearse-approved artifact (stale, changed or proof-only)")


def unpack(archive, output):
    with zipfile.ZipFile(archive) as z:
        members = stage.checked_members(z)
        require({n for n, m in members.items() if not m.is_dir()} == INPUT | {"SHA256SUMS"},
                "Unexpected handoff members; no extra, missing, unsafe, or rebundled GMP files")
        expected = stage.read_small(z, members, "SHA256SUMS").decode()
        lines = expected.splitlines()
        require(len(lines) == len(INPUT), "Unexpected handoff checksum list")
        pins = {}
        for line in lines:
            parts = line.split("  ", 1)
            require(len(parts) == 2 and public.HEX.fullmatch(parts[0]) and parts[1] in INPUT
                    and parts[1] not in pins, "Invalid handoff checksum entry")
            pins[parts[1]] = parts[0]
        for name in sorted(INPUT):
            member = members[name]
            limit = public.MAX_BLOB if name in (BOTTLE, "sources/" + r.SOURCE_NAME) else stage.JSON_LIMIT
            require(0 < member.file_size <= limit, "Invalid handoff file size: " + name)
            dst = output / name
            dst.parent.mkdir(parents=True, exist_ok=True)
            with z.open(member) as fin, dst.open("xb") as fout:
                shutil.copyfileobj(fin, fout)
            require(r.digest(dst) == pins[name], "Handoff checksum mismatch: " + name)


def handoff_check(payload, external, scratch):
    contract = r.read(payload / "candidate.json")
    row = r.candidate_row(contract, external)
    source, candidate, translated = (payload / p for p in RECIPES)
    require(r.digest(source) == row["source_recipe_sha256"] and
            r.digest(candidate) == row["rendered_recipe_sha256"] and
            translated.read_bytes() == r.legacy_test_recipe(source.read_bytes(), candidate.read_bytes()),
            "Release recipe is not the exact reviewed one-line test translation")
    release_bottle = payload / BOTTLE
    require(r.digest(release_bottle) == row["sha256"], "MPFR bottle changed")
    recipe = translated.read_bytes()
    require(recipe.count(f'root_url "{exporter.EXPECTED_ROOT}"'.encode()) == 1 and
            recipe.count(f'{public.TARGET}: "{row["sha256"]}"'.encode()) == 1 and
            not re.search(rb"^  (?:resource|patch)\b", source.read_bytes(), re.M),
            "Release root, bottle digest or corresponding source materials differ")
    r.source_assets(payload / "sources" / r.SOURCE_NAME, scratch)
    notices = {}
    for n in r.NOTICE_NAMES:
        notices[n] = r.digest(scratch / n)
        require(r.digest(payload / "sources/notices" / n) == notices[n], "Corresponding notice altered: " + n)
    proof = r.read(payload / HANDOFF)
    identities = {"schema": 1, "status": "hosted-cross-release-rehearsal-passed-review-before-publication",
                  "candidate_run_id": r.RUN, "candidate_artifact_id": r.ARTIFACT,
                  "candidate_artifact_sha256": r.ARCHIVE,
                  "candidate_contract_sha256": r.digest(payload / "candidate.json"),
                  "core_baseline": r.BASE, "brew_sha": r.BREW, "install_requested": ["mpfr"],
                  "runtime_chain": {"mpfr": {"sha256": row["sha256"], "dependencies": row["dependencies"]},
                                    "gmp": external},
                  "source_archive_sha256": row["source_archive_sha256"],
                  "source_recipe_sha256": row["source_recipe_sha256"],
                  "candidate_rendered_recipe_sha256": row["rendered_recipe_sha256"],
                  "release_recipe_sha256": r.digest(translated), "notice_sha256": notices,
                  "legacy_test_translation": {"original_test_sha256": r.ORIGINAL_TEST,
                      "original_link_argument": r.MODERN_LINK_ARGUMENT.decode(),
                      "release_link_argument": r.LEGACY_LINK_ARGUMENT.decode()}}
    require(all(proof[k] == v for k, v in identities.items()) and proof["ci_verified"] is True and
            proof["monterey_abi_verified"] is False and proof["native_runtime_verified"] is False and
            proof["publication_authorized_by_this_artifact"] is False,
            "Incomplete or incorrect rehearsal handoff (or unsupported verification claim)")
    for key, expected in (("receipt_sha256", {"mpfr", "gmp"}), ("rehearsal_evidence_sha256", EVIDENCE)):
        actual = proof[key]
        require(set(actual) == expected and all(public.HEX.fullmatch(v) for v in actual.values()),
                "Missing rehearsed receipt or test evidence hashes")
    return row, proof


def assets(out, payload, row, proof, external):
    dst = out / "assets"
    dst.mkdir(parents=True)
    origin = {
        exporter.MPFR_FILENAME: BOTTLE,
        SOURCE_RECIPE: RECIPES[0],
        RELEASE_RECIPE: RECIPES[2],
        r.SOURCE_NAME: "sources/" + r.SOURCE_NAME,
        HANDOFF: HANDOFF,
        **{target: "sources/notices/" + n for n, target in NOTICE_ASSETS.items()},
    }
    for name, source in origin.items():
        shutil.copyfile(payload / source, dst / name)
    manifest = {
        "schema": 1, "target": public.TARGET, "core_revision": mixed.REVISION,
        "release_root_url": exporter.EXPECTED_ROOT, "run_id": exporter.PROOF_RUN,
        "status": "ci-only-candidate-layout", "bottles": {"mpfr": {
            **{k: row[k] for k in ("version", "filename", "sha256", "dependencies", "source_recipe_sha256")},
            "release_recipe_sha256": proof["release_recipe_sha256"],
        }},
        "external_dependencies": {"gmp": external},
        "verification": {"ci_verified": True, "monterey_abi_verified": False, "native_runtime_verified": False,
                         "rehearsal_run_id": REHEARSAL_RUN, "rehearsal_workflow_head": REHEARSAL_HEAD,
                         "rehearsal_artifact_id": REHEARSAL_ARTIFACT, "rehearsal_artifact_sha256": REHEARSAL_SHA},
    }
    r.write(dst / "manifest.json", manifest)
    r.write(dst / "source-manifest.json", {
        "schema": 1, "target": public.TARGET, "bottles": {"mpfr": {
            "source_url": SOURCE_URL, "source_asset": r.SOURCE_NAME, "source_sha256": row["source_archive_sha256"],
            "build_recipe_asset": SOURCE_RECIPE, "build_recipe_sha256": row["source_recipe_sha256"],
            "release_recipe_asset": RELEASE_RECIPE, "release_recipe_sha256": proof["release_recipe_sha256"],
            "license_notices": {asset: proof["notice_sha256"][n] for n, asset in NOTICE_ASSETS.items()},
        }}, "external_dependency_source_not_rebundled": {"gmp": external["release_tag"]},
    })
    (dst / "SHA256SUMS").write_text("".join(f"{r.digest(p)}  {p.name}\n" for p in sorted(dst.iterdir())))
    core = out / "core" / r.MPFR_PATH
    core.parent.mkdir(parents=True)
    shutil.copyfile(dst / RELEASE_RECIPE, core)
    require({p.name for p in dst.iterdir()} == ASSETS and
            r.digest(core) == manifest["bottles"]["mpfr"]["release_recipe_sha256"], "Wrong package bytes")
    return manifest


def package(args):
    verify_origin(r.read(args.run), r.read(args.artifact), args.archive)
    external = exporter.verify_public_gmp(r.read(args.evidence), args.gmp_manifest, args.gmp_archive)
    require(args.output.parent.is_dir() and not args.output.exists() and not args.output.is_symlink(),
            "Use an absent output directory")
    with tempfile.TemporaryDirectory(dir=args.output.parent) as td:
        tmp = Path(td)
        payload = tmp / "validated"
        unpack(args.archive, payload)
        row, proof = handoff_check(payload, external, tmp / "notices")
        output = tmp / "package"
        manifest = assets(output, payload, row, proof, external)
        os.rename(output, args.output)
        return manifest


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for k in ("archive", "run", "artifact", "evidence", "gmp-manifest", "gmp-archive", "output"):
        p.add_argument("--" + k, type=Path, required=True)
    a = p.parse_args()
    try:
        package(a)
        print("Validated MPFR package (one new CI-only bottle); no publication")
    except (AttributeError, KeyError, OSError, TypeError, ValueError, zipfile.BadZipFile) as exc:
        p.exit(1, f"MPFR release package refused: {exc}\n")
