#!/usr/bin/env python3
"""Package one exact hosted fixed-Cellar ncurses proof, never publish it."""
import argparse
import hashlib
import importlib.util
import json
import os
import re
import shutil
import tarfile
import tempfile
import zipfile
from pathlib import Path

s = importlib.util.spec_from_file_location("fixed", Path(__file__).with_name("fixed-cellar-lane.py"))
fixed = importlib.util.module_from_spec(s)
s.loader.exec_module(fixed)
stage, public, require = fixed.stage, fixed.public, fixed.require

BUILD = dict(run=49821129554, head="f297c3905d4fcf01b1802bbbcb87a51cd3d4484f", id=17010229813,
             sha="3c7c2fec30e8f9d296311ecb57978cd2755565ba92d016607b56d943c9c47b27", size=2743224,
             workflow=fixed.WORKFLOW, name=fixed.ARTIFACT_NAME)
PROOF = dict(run=49825920215, head="9d59ad02d1d9a015316b900973c411c746b2dd7e", id=17012418723,
             sha="4369074db6ded9f1728515a6dd3c235d041ea219bdc34273f583a136cf563353", size=31566,
             workflow=".github/workflows/monterey-fixed-ncurses-proof.yml",
             name="fixed-ncurses-hosted-legacy-proof-NOT-PUBLISHABLE")
ROOT = "https://github.com/sclsj/homebrew-12/releases/download/monterey-arm64-batch-" + str(BUILD["run"])
LOOP = "http://127.0.0.1:8765"
BREW = "55f399c10dc7e6cc07497bdfccdecc96329e3b57"
SOURCE_URL = "https://invisible-mirror.net/archives/ncurses/ncurses-6.6.tar.gz"
SOURCE = "ncurses-6.6.tar.gz"
COPYING = {"member": "ncurses-6.6/COPYING", "bytes": 1447,
           "sha256": "708999f95527e1ffa670c6fce288c6c600cb477dd04afcc1171422b3dd4ee226"}
LICENSE = "ncurses-6.6-COPYING.txt"
ORIGINAL_RECIPE = "ncurses-6.6-build-recipe.rb.txt"
TESTED_RECIPE = "ncurses-6.6-hosted-tested-recipe.rb.txt"
RELEASE_RECIPE = "ncurses-6.6-release-recipe.rb.txt"
PROOF_IDENTITY = "ncurses-6.6-hosted-proof.json"
FIXED = {"mode": "fixed-cellar", "prefix": fixed.PREFIX, "cellar": fixed.CELLAR, "relocation_allowed": False}
FILES = ("render.json", "copying-identity.json", "source.txt", "info.json", "http.log", "receipt.json",
         "macho.json", "tput.txt", "dyld.log", "result.json", "formula-test.log", "brew-config.txt")


def read(path):
    require(path.is_file() and not path.is_symlink() and 0 < path.stat().st_size <= stage.JSON_LIMIT,
            "Expected a bounded regular JSON input")
    return public.parse(path.read_bytes())


def write(path, document):
    path.write_text(json.dumps(document, sort_keys=True, indent=2) + "\n", encoding="utf-8")


def check_origin(pin, run, artifact, archive):
    stage.verified_run(run, artifact, {"run_id": pin["run"]}, pin["id"], pin["sha"], pin["head"])
    require(run["path"] == pin["workflow"] and run["head_branch"] == "dot/monterey-rollback"
            and run["event"] == "push" and artifact["name"] == pin["name"] and artifact["expired"] is False
            and artifact["size_in_bytes"] == pin["size"] and archive.is_file() and not archive.is_symlink()
            and archive.stat().st_size == pin["size"] and public.hash_file(archive) == pin["sha"],
            "Not an exact freshly reviewed successful proof or original ZIP")


def proof_evidence(proof_zip):
    with zipfile.ZipFile(proof_zip) as z:
        files = stage.checked_members(z)
        docs = {n: stage.read_small(z, files, n) for n in FILES}
    result = public.parse(docs["result.json"])
    sha, meta = result["bottle_sha256"], result["original_metadata_sha256"]
    require(public.HEX.fullmatch(sha) and public.HEX.fullmatch(meta) and result == {
        "status": "hosted-fixed-cellar-legacy-pour", "bottle_sha256": sha,
        "original_metadata_sha256": meta, "publication_admitted": False,
        "monterey_abi_or_native_admitted": False}, "Unexpected hosted proof result")
    require(public.parse(docs["copying-identity.json"]) == COPYING and
            docs["source.txt"].strip().endswith(b": OK"), "Missing exact reviewed source/COPYING evidence")
    receipt = public.parse(docs["receipt.json"])
    audit = public.parse(docs["macho.json"])
    http = ('"GET /' + fixed.CONVENTIONAL + ' HTTP/1.1" 200').encode()
    require(receipt["poured_from_bottle"] is True and receipt["runtime_dependencies"] == [] and
            audit["formula"] == fixed.NAME and bool(audit["files"]) and audit["errors"] == [] and
            http in docs["http.log"] and re.fullmatch(rb"\d+", docs["tput.txt"].strip()) and
            re.search(rb"/opt/homebrew/(?:Cellar/ncurses/6\.6|opt/ncurses)/lib/libncursesw\.6", docs["dyld.log"]),
            "Missing normal exact prior pass evidence")
    metadata_row(sha, LOOP, public.parse(docs["info.json"]))
    return sha, meta, docs


def metadata_row(sha, root, data):
    f, = data["formulae"]
    stable = f["bottle"]["stable"]
    tag = stable["files"][fixed.TARGET]
    require(f["name"] == fixed.NAME and f["versions"]["stable"] == fixed.VERSION and
            f["revision"] == 0 and not (f.get("dependencies", []) + f.get("recommended_dependencies", [])) and
            stable["root_url"] == root and tag["sha256"] == sha and tag["cellar"] == fixed.CELLAR,
            "Unexpected fixed-Cellar legacy recipe selection")


def license_bytes(src):
    require(src.is_file() and not src.is_symlink() and src.stat().st_size == 3791150 and
            public.hash_file(src) == fixed.SOURCE_SHA, "Original source bytes differ")
    with tarfile.open(src, "r:gz") as tar:
        matches = [m for m in tar.getmembers() if m.name == COPYING["member"]]
        require(len(matches) == 1 and matches[0].isfile() and matches[0].size == COPYING["bytes"],
                "Expected exactly one bounded regular COPYING member")
        with tar.extractfile(matches[0]) as stream:
            content = stream.read(COPYING["bytes"] + 1)
    require(len(content) == COPYING["bytes"] and public.digest(content) == COPYING["sha256"] and
            b"Permission is hereby granted" in content, "Exact corresponding COPYING notice differs")
    return content


def recipe_change(tested, sha):
    old = ('    root_url "' + LOOP + '"\n').encode()
    new = ('    root_url "' + ROOT + '"\n').encode()
    cellar = (f'    sha256 cellar: "{fixed.CELLAR}", {fixed.TARGET}: "{sha}"\n').encode()
    require(public.HEX.fullmatch(sha) and tested.count(old) == 1 and new not in tested and
            tested.count(cellar) == 1 and tested.count(b"\n  bottle do\n") == 1 and
            not re.search(rb"(?m)^ +sha256 cellar: :any(?:_skip_relocation)?\b", tested),
            "Only the tested recipe with its exact fixed Cellar can be promoted to a preview")
    candidate = tested.replace(old, new, 1)
    require(candidate.replace(new, old, 1) == tested, "Non-transport recipe drift")
    return candidate


def test_environment(prefix, cellar, relocation=None):
    fixed.locations(prefix, cellar, relocation=relocation)


def preview(manifest, recipe, prefix, cellar, *, relocation=None, metadata=None):
    test_environment(prefix, cellar, relocation)
    f = manifest["bottles"][fixed.NAME]
    require(manifest["schema"] == 1 and manifest["status"] == "ci-only-candidate-layout" and
            manifest["target"] == fixed.TARGET and manifest["core_revision"] == fixed.CORE and
            manifest["run_id"] == BUILD["run"] and manifest["release_root_url"] == ROOT and
            manifest.get("external_dependencies", {}) == {} and set(manifest["bottles"]) == {fixed.NAME} and
            f["version"] == fixed.VERSION and f["filename"] == fixed.CONVENTIONAL and
            f["dependencies"] == {} and f["bottle_constraints"] == FIXED and
            f["source_recipe_sha256"] == fixed.RECIPE and public.HEX.fullmatch(f["sha256"]),
            "Unexpected fixed-Cellar preview contract")
    v = manifest["verification"]
    require(v == verification(), "Nonmatching fixed-Cellar verification scope")
    require(recipe.is_file() and not recipe.is_symlink(), "Missing regular preview recipe")
    raw = recipe.read_bytes()
    original = raw.replace(('    root_url "' + ROOT + '"\n').encode(),
                           ('    root_url "' + LOOP + '"\n').encode(), 1)
    require(public.digest(raw) == f["release_recipe_sha256"] and
            public.digest(original) == f["hosted_tested_recipe_sha256"] and recipe_change(original, f["sha256"]) == raw,
            "Release recipe is not the hosted fixture with an exact route-only substitution")
    if metadata is not None:
        metadata_row(f["sha256"], ROOT, metadata)


def verification():
    return dict(ci_verified=True, monterey_abi_verified=False, native_runtime_verified=False,
                publication_authorized_by_this_artifact=False, install_dependency_closure={},
                legacy_brew_sha=BREW, hosted_proof_run_id=PROOF["run"], hosted_proof_workflow_head=PROOF["head"],
                hosted_proof_artifact_id=PROOF["id"], hosted_proof_artifact_sha256=PROOF["sha"])


def put_assets(out, layout, source, recipe, docs, orig_notice):
    dst = out / "assets"
    dst.mkdir(parents=True)
    hosted = layout / "ncurses.rb"
    tested = hosted.read_bytes()
    rendered = public.parse(docs["render.json"])
    sha = rendered["bottle_sha256"]
    candidate = recipe_change(tested, sha)
    shutil.copyfile(layout / "assets" / fixed.CONVENTIONAL, dst / fixed.CONVENTIONAL)
    require(public.hash_file(dst / fixed.CONVENTIONAL) == sha, "Candidate changed the bottle")
    shutil.copyfile(recipe, dst / ORIGINAL_RECIPE)
    shutil.copyfile(hosted, dst / TESTED_RECIPE)
    shutil.copyfile(source, dst / SOURCE)
    (dst / RELEASE_RECIPE).write_bytes(candidate)
    (dst / LICENSE).write_bytes(orig_notice)
    core = out / "core" / "Formula/n/ncurses.rb"
    core.parent.mkdir(parents=True)
    core.write_bytes(candidate)
    row = {"version": fixed.VERSION, "filename": fixed.CONVENTIONAL, "sha256": sha,
           "dependencies": {}, "source_recipe_sha256": fixed.RECIPE,
           "hosted_tested_recipe_sha256": public.digest(tested),
           "release_recipe_sha256": public.digest(candidate), "bottle_constraints": dict(FIXED)}
    manifest = dict(schema=1, target=fixed.TARGET, core_revision=fixed.CORE, release_root_url=ROOT,
                    run_id=BUILD["run"], status="ci-only-candidate-layout",
                    bottles={fixed.NAME: row}, external_dependencies={}, verification=verification())
    write(dst / "manifest.json", manifest)
    write(dst / "source-manifest.json", {
        "schema": 1, "target": fixed.TARGET, "bottles": {fixed.NAME: {
            "source_url": SOURCE_URL, "source_asset": SOURCE, "source_sha256": fixed.SOURCE_SHA,
            "build_recipe_asset": ORIGINAL_RECIPE, "build_recipe_sha256": fixed.RECIPE,
            "hosted_tested_recipe_asset": TESTED_RECIPE, "hosted_tested_recipe_sha256": public.digest(tested),
            "release_recipe_asset": RELEASE_RECIPE, "release_recipe_sha256": row["release_recipe_sha256"],
            "license_notices": {LICENSE: COPYING["sha256"]}}}})
    write(dst / PROOF_IDENTITY, {
        "schema": 1, "build": BUILD, "hosted_proof": PROOF, "verification": verification(),
        "bottle_sha256": sha, "original_brew_metadata_sha256": rendered["original_metadata_sha256"],
        "bottle_constraints": FIXED, "evidence_sha256": {n: public.digest(data) for n, data in sorted(docs.items())},
        "hosted_tested_recipe_sha256": public.digest(tested), "release_recipe_sha256": row["release_recipe_sha256"],
        "source_sha256": fixed.SOURCE_SHA, "copying": COPYING})
    (dst / "SHA256SUMS").write_text("".join(f"{public.hash_file(p)}  {p.name}\n" for p in sorted(dst.iterdir())))
    preview(manifest, core, fixed.PREFIX, fixed.CELLAR)
    return manifest


def package(a):
    br, ba = read(a.build_run), read(a.build_artifact)
    check_origin(BUILD, br, ba, a.build_zip)
    check_origin(PROOF, read(a.proof_run), read(a.proof_artifact), a.proof_zip)
    original_license = license_bytes(a.source)
    sha, meta, docs = proof_evidence(a.proof_zip)
    review = dict(schema=1, policy="ncurses-6.6-fixed-cellar-proof-v1", formula=fixed.NAME, version=fixed.VERSION,
                  target=fixed.TARGET, core_revision=fixed.CORE, prefix=fixed.PREFIX, cellar=fixed.CELLAR,
                  run_id=BUILD["run"], workflow_head=BUILD["head"], artifact_id=BUILD["id"],
                  artifact_sha256=BUILD["sha"], archive_sha256=sha, metadata_sha256=meta)
    require(a.output.parent.is_dir() and not a.output.exists() and not a.output.is_symlink(),
            "Use an absent output directory")
    with tempfile.TemporaryDirectory(dir=a.output.parent) as td:
        tmp = Path(td)
        render = fixed.render(a.build_zip, review, br, ba, a.recipe, tmp / "layout")
        require(render == public.parse(docs["render.json"]),
                "Independently rendered recipe/constraint proof does not equal the exact hosted test")
        payload = tmp / "package"
        result = put_assets(payload, tmp / "layout", a.source, a.recipe, docs, original_license)
        os.rename(payload, a.output)
    return result


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="mode", required=True)
    pack = sub.add_parser("package")
    for arg in ("build-run", "build-artifact", "build-zip", "proof-run", "proof-artifact", "proof-zip",
                "source", "recipe", "output"):
        pack.add_argument("--" + arg, required=True, type=Path)
    pre = sub.add_parser("verify-preview")
    for arg in ("manifest", "recipe"):
        pre.add_argument("--" + arg, required=True, type=Path)
    pre.add_argument("--manifest-sha256", required=True)
    pre.add_argument("--metadata", type=Path)
    pre.add_argument("--prefix", required=True)
    pre.add_argument("--cellar", required=True)
    args = p.parse_args()
    try:
        if args.mode == "package":
            print(json.dumps(package(args), sort_keys=True))
        else:
            require(public.HEX.fullmatch(args.manifest_sha256) and args.manifest.is_file() and
                    not args.manifest.is_symlink() and 0 < args.manifest.stat().st_size <= stage.JSON_LIMIT and
                    public.hash_file(args.manifest) == args.manifest_sha256, "Preview manifest does not match its external pin")
            preview(read(args.manifest), args.recipe, args.prefix, args.cellar,
                    relocation=os.environ.get("HOMEBREW_RELOCATE_BUILD_PREFIX"),
                    metadata=read(args.metadata) if args.metadata else None)
    except (AttributeError, KeyError, OSError, TypeError, ValueError, tarfile.TarError, zipfile.BadZipFile) as e:
        p.exit(1, f"Fixed ncurses package refused: {e}\n")
