#!/usr/bin/env python3
"""Promote only an exact hosted MPFR rehearsal to a manually reviewed handoff."""
import argparse
import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import zipfile
from pathlib import Path

s = importlib.util.spec_from_file_location("export_mpfr", Path(__file__).with_name("export-mpfr-cross-release.py"))
exporter = importlib.util.module_from_spec(s)
s.loader.exec_module(exporter)
public, stage, mixed = exporter.public, exporter.stage, exporter.mixed
require = public.require
RUN = 49821633325
ARTIFACT = 17011876417
ARCHIVE = "037225b479c106addc4aaa72c678ec88cf4b42a2cda7fe0a98048cf6d6d5b648"
HEAD = "4101576fbfc3e76254e9a2cde39028c4846d3ef4"
WORKFLOW = ".github/workflows/monterey-mpfr-cross-release-candidate.yml"
ARTIFACT_NAME = "monterey-mpfr-cross-release-review-NOT-PUBLISHABLE"
BASE = "90ef0dc3d608c29183d6d2b764e5f58f3d45290e"
BASE_MPFR = "93ec072f525f2e5cccb2dacc71461f8cb947e8fec2929ab40cb0520c6ae820c9"
BASE_GMP = "41c857c4dbdd58b04fd47ecc7ef0414ecc486e1c0b8c04f37b55fd3bc2732fc7"
BREW = "55f399c10dc7e6cc07497bdfccdecc96329e3b57"
LOCAL = "http://127.0.0.1:8765"
MPFR_PATH = mixed.RECIPES["mpfr"][0]
GMP_PATH = mixed.RECIPES["gmp"][0]
PROOF_PATH = "evidence-check/gmp-public-proof.json"
SOURCE_NAME = "mpfr-4.2.2-source.tar.xz"
NOTICE_NAMES = ("COPYING", "COPYING.LESSER")
ORIGINAL_TEST = "514f6cdbed0c41b2414616e65112c0ba3cdbbefc2ab9c5e0eda309ad12815a78"
MODERN_LINK_ARGUMENT = b'"-L#{formula_opt_lib("gmp")}"'
LEGACY_LINK_ARGUMENT = b'"-L#{Formula["gmp"].opt_lib}"'


def read(path):
    return public.parse(path.read_bytes())


def write(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def git(core, *args):
    return subprocess.check_output(["git", "--no-replace-objects", "-C", str(core), *args])


def digest(path, size=public.MAX_BLOB):
    require(path.is_file() and not path.is_symlink() and 0 < path.stat().st_size <= size,
            f"Not a bounded regular file: {path}")
    return public.hash_file(path)


def verify_core(core, external, expected_mpfr, unmodified):
    require(git(core, "rev-parse", "HEAD").decode().strip() == BASE, "Wrong core preview baseline")
    for rel, expected in ((MPFR_PATH, BASE_MPFR), (GMP_PATH, BASE_GMP)):
        require(public.digest(git(core, "show", f"{BASE}:{rel}")) == expected,
                f"Unexpected core baseline file: {rel}")
    require(external["release_recipe_sha256"] == BASE_GMP and digest(core / GMP_PATH) == BASE_GMP,
            "Installed core's public GMP recipe differs")
    require(digest(core / MPFR_PATH) == expected_mpfr, "MPFR rehearsal recipe drift")
    status = git(core, "status", "--short", "--untracked-files=all")
    require(status == (b"" if unmodified else f" M {MPFR_PATH}\n".encode()),
            "Additional core recipe or tap changes")


def source_assets(source, notices):
    require(digest(source) == mixed.MPFR_SOURCE, "Wrong original MPFR source bytes")
    notices.mkdir()
    with tarfile.open(source, "r:xz") as tf:
        for name in NOTICE_NAMES:
            matches = [m for m in tf.getmembers() if m.name == "mpfr-4.2.2/" + name]
            require(len(matches) == 1 and matches[0].isfile() and 0 < matches[0].size <= 100000,
                    "Missing, duplicated, or special source notice: " + name)
            (notices / name).write_bytes(tf.extractfile(matches[0]).read())


def legacy_test_recipe(origin, candidate):
    delimiter = b"\n  test do\n"
    require(origin.count(delimiter) == candidate.count(delimiter) == 1,
            "Expected exactly one pinned original and candidate test block")
    test = b"  test do\n" + origin.split(delimiter, 1)[1]
    require(public.digest(test) == ORIGINAL_TEST and
            candidate.endswith(test) and origin.count(MODERN_LINK_ARGUMENT) == 1 and
            candidate.count(MODERN_LINK_ARGUMENT) == 1 and test.count(MODERN_LINK_ARGUMENT) == 1 and
            LEGACY_LINK_ARGUMENT not in candidate,
            "Original test, candidate test, or reviewed GMP link helper differs")
    return candidate.replace(MODERN_LINK_ARGUMENT, LEGACY_LINK_ARGUMENT, 1)


def prepare(args):
    run, artifact = read(args.run), read(args.artifact)
    stage.verified_run(run, artifact, {"run_id": RUN}, ARTIFACT, ARCHIVE, HEAD)
    require(run["path"] == WORKFLOW and artifact["name"] == ARTIFACT_NAME and artifact["expired"] is False,
            "Wrong candidate-only workflow or artifact")
    require(digest(args.zip, stage.ARCHIVE_LIMIT) == ARCHIVE, "Candidate ZIP digest mismatch")
    require(not args.payload.exists() and not args.payload.is_symlink(), "Use an absent rehearsal directory")
    require(digest(args.recipe) == mixed.RECIPES["mpfr"][1], "Original MPFR recipe drift")
    external = exporter.verify_public_gmp(read(args.evidence), args.gmp_manifest, args.gmp_archive)
    verify_core(args.core, external, BASE_MPFR, True)
    with zipfile.ZipFile(args.zip) as z, tempfile.TemporaryDirectory(dir=args.payload.parent) as td:
        members = stage.checked_members(z)
        regular = {n for n, m in members.items() if not m.is_dir()}
        p = "candidate-review/"
        file_key, recipe_key = p + "bottles/" + exporter.MPFR_FILENAME, p + "recipes/" + MPFR_PATH
        require(regular == {p + "candidate.json", file_key, recipe_key, PROOF_PATH},
                "Unexpected candidate members (may not rebundle GMP)")
        contract_raw = stage.read_small(z, members, p + "candidate.json")
        contract = public.parse(contract_raw)
        row = candidate_row(contract, external)
        original = stage.read_small(z, members, recipe_key)
        root = f'root_url "{exporter.EXPECTED_ROOT}"'.encode()
        require(public.digest(original) == row["rendered_recipe_sha256"] and original.count(root) == 1,
                "Wrong candidate release recipe")
        reviewed = legacy_test_recipe(args.recipe.read_bytes(), original)
        local = reviewed.replace(root, f'root_url "{LOCAL}"'.encode())
        tmp = Path(td) / "ready"
        for d in ("bottles", "recipes", "sources"):
            (tmp / d).mkdir(parents=True)
        bottle = tmp / "bottles" / exporter.MPFR_FILENAME
        member = members[file_key]
        require(0 < member.file_size <= public.MAX_BLOB, "Invalid candidate bottle size")
        with z.open(member) as src, bottle.open("xb") as dst:
            shutil.copyfileobj(src, dst)
        require(digest(bottle) == row["sha256"], "Wrong candidate bottle")
        (tmp / "candidate.json").write_bytes(contract_raw)
        (tmp / "recipes/mpfr.rb").write_bytes(reviewed)
        (tmp / "sources/mpfr-candidate-rendered.rb").write_bytes(original)
        shutil.copyfile(args.recipe, tmp / "sources/mpfr-original.rb")
        shutil.copyfile(args.source, tmp / "sources" / SOURCE_NAME)
        source_assets(tmp / "sources" / SOURCE_NAME, tmp / "sources/notices")
        os.rename(tmp, args.payload)
        (args.core / MPFR_PATH).write_bytes(local)
        verify_core(args.core, external, public.digest(local), False)


def candidate_row(contract, external):
    require(contract["schema"] == 1 and contract["target"] == public.TARGET and
            contract["core_revision"] == mixed.REVISION and
            contract["status"] == "cross-release-review-candidate-not-publishable" and
            contract["proposed_release_root_not_published"] == exporter.EXPECTED_ROOT and
            contract["release_admitted"] is False and contract["monterey_abi_or_native_admitted"] is False and
            contract["existing_public_dependencies_not_rebundled"] == {"gmp": external} and
            external["release_recipe_sha256"] == BASE_GMP and external["dependencies"] == {},
            "Candidate contract or public GMP dependency differs")
    proof = contract["proof"]
    require(proof["run_id"] == exporter.PROOF_RUN and proof["workflow_head"] == exporter.PROOF_HEAD and
            proof["artifact_id"] == exporter.PROOF_ARTIFACT_ID and
            proof["artifact_sha256"] == exporter.PROOF_ARTIFACT_SHA, "Original mixed proof identity differs")
    row, = contract["new_bottles"].values()
    require(set(contract["new_bottles"]) == {"mpfr"} and row["version"] == "4.2.2" and
            row["filename"] == exporter.MPFR_FILENAME and row["source_archive_sha256"] == mixed.MPFR_SOURCE and
            row["source_recipe_sha256"] == mixed.RECIPES["mpfr"][1] and
            row["dependencies"] == {"gmp": external["sha256"]} and
            all(public.HEX.fullmatch(row[k]) for k in ("sha256", "rendered_recipe_sha256", "original_metadata_sha256")),
            "Unexpected candidate MPFR identity or edge")
    return row


def snapshot(cellar):
    return {f.name: {v.name: (digest(v / "INSTALL_RECEIPT.json") if (v / "INSTALL_RECEIPT.json").exists()
                             else None) for v in sorted(f.iterdir()) if v.is_dir() and not v.is_symlink()}
            for f in sorted(cellar.iterdir()) if f.is_dir() and not f.is_symlink()}


def verify_metadata(data, rows):
    fs = data["formulae"]
    require(len(fs) == 2 and {f["name"] for f in fs} == {"gmp", "mpfr"}, "Wrong Brew formula selection")
    for f in fs:
        name = f["name"]
        row, url = rows[name]
        b = f["bottle"]["stable"]
        require(f.get("loaded_from_api") in (None, False) and
                f["versions"]["stable"] == row["version"] and f["revision"] == 0 and
                b["root_url"] == url.rsplit("/", 1)[0] and
                set(b["files"]) == {public.TARGET} and b["files"][public.TARGET]["sha256"] == row["sha256"] and
                b["files"][public.TARGET]["url"] == url and
                set(f["dependencies"] + f["recommended_dependencies"]) == set(row["dependencies"]),
                f"Wrong Brew metadata or URL: {name}")


def verify_pours(rows, cellar, cache, before, http):
    require(not set(rows) & before.keys(), "Selected keg present before installation")
    after = snapshot(cellar)
    require({k: v for k, v in after.items() if k not in rows} == before,
            "Collateral Homebrew keg or receipt changes")
    require(f'GET /{exporter.MPFR_FILENAME} HTTP/1.1" 200' in http and
            not any("gmp" in line.lower() for line in http.splitlines() if 'GET /' in line),
            "Loopback did not serve exactly the local MPFR side of the dependency edge")
    receipt_hashes = {}
    for n, (row, url) in rows.items():
        version = row["version"]
        require(set(after[n]) == {version}, f"Unexpected keg versions: {n}")
        receipt = read(cellar / n / version / "INSTALL_RECEIPT.json")
        require(receipt["poured_from_bottle"] is True and receipt["loaded_from_api"] is False and
                receipt["installed_as_dependency"] is (n == "gmp") and
                receipt["installed_on_request"] is (n == "mpfr"), f"Unexpected install/pour origin: {n}")
        deps = receipt["runtime_dependencies"]
        require(isinstance(deps, list) and (not deps if n == "gmp" else len(deps) == 1 and
                deps[0]["full_name"] == "gmp" and deps[0]["pkg_version"] == rows["gmp"][0]["version"] and
                deps[0]["declared_directly"] is True), f"Unexpected runtime dependency receipt: {n}")
        cached = cache / "downloads" / (public.digest(url.encode()) + "--" + row["filename"])
        matching = list((cache / "downloads").glob("*--" + row["filename"]))
        require(matching == [cached] and digest(cached) == row["sha256"],
                f"Wrong/missing cached bytes keyed by exact Brew download URL: {n}")
        receipt_hashes[n] = after[n][version]
        print(f"Verified ordinary {n} pour from {url}")
    return receipt_hashes


def environment(args, row, external):
    original = args.payload / "sources/mpfr-candidate-rendered.rb"
    source_recipe = args.payload / "sources/mpfr-original.rb"
    reviewed = args.payload / "recipes/mpfr.rb"
    require(digest(original) == row["rendered_recipe_sha256"] and
            digest(source_recipe) == row["source_recipe_sha256"] and
            reviewed.read_bytes() == legacy_test_recipe(source_recipe.read_bytes(), original.read_bytes()),
            "Candidate, original source, or tested release recipe drift")
    local = reviewed.read_bytes().replace(f'root_url "{exporter.EXPECTED_ROOT}"'.encode(),
                                      f'root_url "{LOCAL}"'.encode())
    verify_core(args.core, external, public.digest(local), False)
    require(git(args.brew, "rev-parse", "HEAD").decode().strip() == BREW and
            not git(args.brew, "status", "--porcelain", "--untracked-files=no"), "Wrong or dirty Brew 4.4.17")
    return {"gmp": (external, external["public_url"]), "mpfr": (row, LOCAL + "/" + row["filename"])}


def finalize(args):
    require(args.output.parent.is_dir() and not args.output.exists() and not args.output.is_symlink(),
            "Use an absent reviewed output directory")
    contract = read(args.payload / "candidate.json")
    external = contract["existing_public_dependencies_not_rebundled"]["gmp"]
    row = candidate_row(contract, external)
    rows = environment(args, row, external)
    verify_metadata(read(args.logs / "metadata.json"), rows)
    receipts = verify_pours(rows, args.cellar, args.cache, read(args.logs / "before.json"),
                            (args.logs / "http.log").read_text())
    require(read(args.logs / "formula-tests.json") == {"gmp": "passed", "mpfr": "passed"},
            "Formula tests not successful")
    gmp_rx = r"/opt/homebrew/(?:Cellar/gmp/6\.3\.0|opt/gmp)/lib/libgmp\.10\.dylib(?=\s|$)"
    mpfr_rx = r"/opt/homebrew/(?:Cellar/mpfr/4\.2\.2|opt/mpfr)/lib/libmpfr\.6\.dylib(?=\s|$)"
    dyld = (args.logs / "dyld.log").read_text()
    require(re.search(gmp_rx, (args.logs / "otool.log").read_text()) and re.search(gmp_rx, dyld)
            and re.search(mpfr_rx, dyld) and (args.logs / "smoke.log").read_text() == "MPFR 4.2.2; GMP 6.3.0\n",
            "Missing exact linkage/loader/value proof")
    require(digest(args.payload / "bottles" / row["filename"]) == row["sha256"] and
            digest(args.payload / "sources/mpfr-original.rb") == row["source_recipe_sha256"],
            "Release handoff's original archive/recipe changed")
    with tempfile.TemporaryDirectory(dir=args.output.parent) as td:
        tmp = Path(td)
        src = args.payload / "sources" / SOURCE_NAME
        source_assets(src, tmp / "notices")
        require(all((tmp / "notices" / n).read_bytes() ==
                    (args.payload / "sources/notices" / n).read_bytes() for n in NOTICE_NAMES),
                "Release source notice drift")
        out = tmp / "handoff"
        shutil.copytree(args.payload, out)
        write(out / "reviewed-cross-release.json", {
            "schema": 1, "status": "hosted-cross-release-rehearsal-passed-review-before-publication",
            "candidate_run_id": RUN, "candidate_artifact_id": ARTIFACT, "candidate_artifact_sha256": ARCHIVE,
            "candidate_contract_sha256": digest(out / "candidate.json"),
            "core_baseline": BASE, "brew_sha": BREW, "install_requested": ["mpfr"],
            "runtime_chain": {"mpfr": {"sha256": row["sha256"], "dependencies": row["dependencies"]},
                              "gmp": external},
            "receipt_sha256": receipts,
            "source_archive_sha256": row["source_archive_sha256"],
            "source_recipe_sha256": row["source_recipe_sha256"],
            "candidate_rendered_recipe_sha256": row["rendered_recipe_sha256"],
            "release_recipe_sha256": digest(out / "recipes/mpfr.rb"),
            "legacy_test_translation": {
                "original_test_sha256": ORIGINAL_TEST,
                "original_link_argument": MODERN_LINK_ARGUMENT.decode(),
                "release_link_argument": LEGACY_LINK_ARGUMENT.decode(),
            },
            "notice_sha256": {n: digest(out / "sources/notices" / n) for n in NOTICE_NAMES},
            "rehearsal_evidence_sha256": {n: digest(args.logs / n) for n in
                 ("before.json", "metadata.json", "http.log", "otool.log", "dyld.log",
                  "smoke.log", "formula-tests.json", "install.log", "formula-tests.log")},
            "ci_verified": True, "monterey_abi_verified": False, "native_runtime_verified": False,
            "publication_authorized_by_this_artifact": False,
            "remaining": ["dedicated explicitly reviewed publication", "independent HTTPS/core-preview readback"],
        })
        entries = sorted(p for p in out.rglob("*") if p.is_file())
        (out / "SHA256SUMS").write_text("".join(f"{digest(p)}  {p.relative_to(out)}\n" for p in entries))
        os.rename(out, args.output)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("phase", choices=("prepare", "snapshot", "metadata", "pours", "finalize"))
    for k in ("core", "brew", "payload", "run", "artifact", "zip", "recipe", "source", "evidence",
              "gmp-manifest", "gmp-archive", "cellar", "cache", "logs", "output"):
        p.add_argument("--" + k, type=Path)
    a = p.parse_args()
    try:
        if a.phase == "prepare":
            prepare(a)
        elif a.phase == "snapshot":
            before = snapshot(a.cellar)
            require(not ({"mpfr", "gmp"} & before.keys()), "Deselected dependency already exists")
            write(a.logs / "before.json", before)
        elif a.phase in ("metadata", "pours"):
            contract = read(a.payload / "candidate.json")
            external = contract["existing_public_dependencies_not_rebundled"]["gmp"]
            rows = environment(a, candidate_row(contract, external), external)
            if a.phase == "metadata":
                verify_metadata(read(a.logs / "metadata.json"), rows)
            else:
                verify_pours(rows, a.cellar, a.cache, read(a.logs / "before.json"),
                             (a.logs / "http.log").read_text())
        else:
            finalize(a)
    except (AttributeError, KeyError, OSError, TypeError, ValueError, tarfile.TarError,
            zipfile.BadZipFile, subprocess.CalledProcessError) as exc:
        p.exit(1, f"Cross-release rehearsal refused: {exc}\n")
