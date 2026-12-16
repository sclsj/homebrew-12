#!/usr/bin/env python3
"""Chibi Scheme 0.12 fixed Cellar candidate layout only. No publication."""
import argparse
import importlib.util
import json
import os
import re
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path
from types import SimpleNamespace


def load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


proof = load("prove-fixed-chibi-legacy")
d, c, p, req = proof.d, proof.c, proof.p, proof.require
REPO = "sclsj/homebrew-12"
REPO_ID = 1496035881
BOTTLE = proof.FILENAME
CONSTRAINTS = {"mode": "fixed-cellar", "prefix": d.PREFIX, "cellar": d.CELLAR, "relocation_allowed": False}
RUNS = {
    "build": {
        "id": 49847607135, "attempt": 1, "head": "69a73719c12289ebcb377e41f20e5a1c428e16a6",
        "branch": "dot/monterey-fixed-chibi-scheme-diagnostic", "workflow_id": 456790124,
        "workflow": ".github/workflows/monterey-fixed-chibi-scheme-build.yml",
        "artifact": 17023566601, "artifact_name": "monterey-fresh-fixed-chibi-scheme-originals-NOT-PUBLISHABLE",
        "size": 5137796, "sha256": "7395e71d7012d2535c709fd781b5608d95f43ac130c9f4f64c5777498193c0e6",
        "jobs": {
            "153597762013": ["diagnostic", "Test producer and pin exact hosted standard prefix and core",
                             "Resolve and compile the existing exact source leaf, then test and repour", "Run actions/upload-artifact@v4"],
            "153599150789": [f'chibi-scheme 0.12 fixed-standard archive {proof.APPROVED["archive_sha256"]} metadata {proof.APPROVED["metadata_sha256"]}',
                             "Expose only the verified label and exact SHA pins in Jobs API metadata"],
        },
    },
    "legacy_proof": {
        "id": 49855399751, "attempt": 1, "head": "6a4dc55074650361419aed85e32f629330fe60e7",
        "branch": "dot/monterey-fixed-chibi-scheme-proof", "workflow_id": 456802413,
        "workflow": ".github/workflows/monterey-fixed-chibi-scheme-proof.yml",
        "artifact": 17027961146, "artifact_name": "fixed-chibi-hosted-legacy-proof-NOT-PUBLISHABLE",
        "size": 1289020, "sha256": "e0668f7751453e54e89a9b728abbebdbf31b87f7c4b2f3156b3ffdf34041dd38",
        "jobs": {
            "153625638483": ["proof", "Read the exact fresh successful original and corresponding open source",
                             "Real legacy Brew selectors independently reject wrong prefix and Cellar",
                             "Pour exact named bottle at the standard location and run unchanged formula tests", "Run actions/upload-artifact@v4"],
            "153630388523": [f'Chibi fixed standard legacy pour + wrong locations refused SHA {proof.APPROVED["archive_sha256"]}',
                             "Check exact Jobs API proof identity"],
        },
    },
}
RELEASE_TAG = "monterey-arm64-batch-49847607135"
ROOT = f"https://github.com/{REPO}/releases/download/{RELEASE_TAG}"
SOURCE = "chibi-scheme-0.12-source.tar.gz"
NOTICE = "chibi-scheme-0.12-COPYING.txt"
ORIGINAL_RECIPE = "chibi-scheme-0.12-build-recipe.rb.txt"
TESTED_RECIPE = "chibi-scheme-0.12-hosted-tested-recipe.rb.txt"
RELEASE_RECIPE = "chibi-scheme-0.12-release-recipe.rb.txt"
PROOF_DIGESTS = "chibi-scheme-0.12-hosted-proof.json"
META = "original-homebrew-bottle.json"
COPYING = {"member": c.COPYING, "bytes": c.COPYING_SIZE, "sha256": c.COPYING_SHA}
CONTROLS = {"standard": True, "wrong-prefix": False, "wrong-cellar": False, "wrong-both": False}
PROOF_INPUTS = ("render.json", "result.json", "selection-results.json", "info.json", "receipt.json",
                "http.log", "install.log", "macho.json", "runtime.txt", "dyld.log", "formula-test.log",
                "before.txt", "after.txt", "hosted-tested-chibi-scheme.rb", *[role+".json" for role in CONTROLS],
                "original-materials/original-chibi-scheme.rb", "original-materials/" + SOURCE,
                "original-materials/" + META, "original-materials/COPYING.txt")
PUBLISHABLE_CANDIDATE_FILENAMES_ONLY = {BOTTLE, SOURCE, NOTICE, ORIGINAL_RECIPE, TESTED_RECIPE, RELEASE_RECIPE,
                                        PROOF_DIGESTS, "manifest.json", "source-manifest.json", "SHA256SUMS"}


def reviewed_lock():
    return {"schema": 1, "mode": "exact-chibi-scheme-0.12-fixed-cellar-layout-no-publication",
            "source_review": proof.APPROVED, "prior_legacy_brew_sha": proof.BREW,
            "prior_location_controls": CONTROLS, "notice": COPYING,
            "candidate_release_tag": RELEASE_TAG, "anchors": RUNS}


def dump(path, obj):
    path.write_text(json.dumps(obj, sort_keys=True, indent=2) + "\n", encoding="utf-8")


def verify_origin(pin, run, artifact, jobs, source_zip):
    d.strict.verified_run(run, artifact, {"run_id": pin["id"]}, pin["artifact"], pin["sha256"], pin["head"])
    req(run["path"] == pin["workflow"] and run["workflow_id"] == pin["workflow_id"] and
        run["run_attempt"] == pin["attempt"] and run["event"] == "push" and run["head_branch"] == pin["branch"] and
        run["repository"]["id"] == run["head_repository"]["id"] == REPO_ID,
        "Run is not the exact successful reviewed workflow/attempt/branch")
    arun = artifact["workflow_run"]
    req(artifact["name"] == pin["artifact_name"] and artifact["expired"] is False and
        artifact["size_in_bytes"] == pin["size"] and arun["head_branch"] == pin["branch"] and
        arun["repository_id"] == arun["head_repository_id"] == REPO_ID and
        d.bounded(source_zip, d.strict.ARCHIVE_LIMIT) and source_zip.stat().st_size == pin["size"] and
        p.hash_file(source_zip) == pin["sha256"], "Registry or exact successful evidence ZIP differs")
    seen = {str(job["id"]): job for job in jobs["jobs"]}
    req(jobs["total_count"] == len(jobs["jobs"]) == len(pin["jobs"]) and set(seen) == set(pin["jobs"]),
        "Missing exact independently successful job set")
    for ident, expected in pin["jobs"].items():
        job = seen[ident]
        req(job["run_id"] == pin["id"] and job["run_attempt"] == pin["attempt"] and job["head_sha"] == pin["head"] and
            job["name"] == expected[0] and job["status"] == "completed" and job["conclusion"] == "success",
            "Unexpected reviewed job, attempt or completion")
        steps = {x["name"]: (x["status"], x["conclusion"]) for x in job["steps"]}
        req(len(steps) == len(job["steps"]) and all(steps.get(n) == ("completed", "success") for n in expected[1:]),
            "Missing exact review/POSIX pour/test/evidence checkpoint step")


def recipe_route(original, tested):
    pin = proof.APPROVED["archive_sha256"]
    proof.safe_render(original, tested, pin)
    before = f'    root_url "{proof.ROOT}"\n'.encode()
    after = f'    root_url "{ROOT}"\n'.encode()
    req(tested.count(before) == 1 and after not in tested, "Expected only the exact hosted-tested loopback root")
    output = tested.replace(before, after, 1)
    req(output.count(after) == 1 and output.replace(after, before, 1) == tested,
        "Expected exact reversible root-only byte transform")
    return output


def verify_evidence(archive, recreated, td):
    with zipfile.ZipFile(archive) as z:
        rows = d.strict.checked_members(z)
        docs = {k: d.strict.read_small(z, rows, k) for k in PROOF_INPUTS}
    read = lambda k: p.parse(docs[k])
    r = proof.APPROVED
    req(read("render.json") == d.record(recreated / "layout-proof.json"),
        "Independently rendered original and exact hosted loopback proof differ")
    for k in ("original-chibi-scheme.rb", SOURCE, META, "COPYING.txt"):
        req(docs["original-materials/"+k] == (recreated/"original-materials"/k).read_bytes(),
            "Hosted materials diverged from independently verified original")
    req(docs["hosted-tested-chibi-scheme.rb"] == (recreated/"chibi-scheme.rb").read_bytes(),
        "Independently reconstructed recipe differs from actually tested recipe")
    req(read("result.json") == {"status": "hosted-fixed-chibi-legacy-pour-and-negative-selection-proof-only",
                                "bottle_sha256": r["archive_sha256"], "original_metadata_sha256": r["metadata_sha256"],
                                "publication_admitted": False, "monterey_abi_verified": False, "native_runtime_verified": False},
        "Missing exact proof scope or bottle hash")
    for role in CONTROLS:
        (td/(role+".json")).write_bytes(docs[role+".json"])
    checks = proof.validate_selectors(td)
    req(read("selection-results.json") == checks, "The independent selector records and final hosted summary differ")
    req(checks["wrong-prefix"]["prefix"] != checks["wrong-both"]["prefix"] and
        checks["wrong-cellar"]["cellar"] == checks["wrong-both"]["cellar"] and
        checks["wrong-both"]["cellar"] == checks["wrong-both"]["prefix"].rstrip("/") + "/Cellar",
        "Wrong-prefix and wrong-Cellar controls not tied to the same real alternate Brew checkout")
    proof.metadata(read("info.json"))
    receipt, audit = read("receipt.json"), read("macho.json")
    req(receipt["poured_from_bottle"] is True and receipt["runtime_dependencies"] == [] and
        receipt.get("loaded_from_api") is False and receipt.get("installed_on_request") is True and
        receipt.get("installed_as_dependency") is False and
        audit["formula"] == c.FORMULA and audit["files"] and audit["errors"] == [] and
        ('"GET /' + BOTTLE + ' HTTP/1.1" 200').encode() in docs["http.log"] and
        docs["runtime.txt"].strip() == b"0123456789" and
        re.search(rb"/opt/homebrew/(?:Cellar/chibi-scheme/0\.12|opt/chibi-scheme)/lib/libchibi-scheme\.0\.12\.0\.dylib(?:[\s]|$)",docs["dyld.log"]),
        "Missing real ordinary fixed standard named pour, audit or original runtime evidence")
    before, after = docs["before.txt"].splitlines(), docs["after.txt"].splitlines()
    fixed_row = b"chibi-scheme 0.12"
    req(not any(row.split()[:1] == [b"chibi-scheme"] for row in before) and after.count(fixed_row) == 1 and
        [row for row in after if row != fixed_row] == before and b"Testing chibi-scheme" in docs["formula-test.log"],
        "Installed inventory or executed original formula test differs")
    return {k: p.digest(v) for k,v in sorted(docs.items())}


def verification():
    r = RUNS["legacy_proof"]
    return {"ci_verified": True, "monterey_abi_verified": False, "native_runtime_verified": False,
            "publication_authorized_by_this_artifact": False, "install_dependency_closure": {},
            "legacy_brew_sha": proof.BREW, "hosted_proof_run_id": r["id"], "hosted_proof_workflow_head": r["head"],
            "hosted_proof_artifact_id": r["artifact"], "hosted_proof_artifact_sha256": r["sha256"]}


def assemble(out, recreated, digests):
    assets = out / "assets"
    assets.mkdir(parents=True)
    original = recreated/"original-materials"
    for name, src in ((BOTTLE,recreated/"serve"/BOTTLE), (ORIGINAL_RECIPE,original/"original-chibi-scheme.rb"),
                      (TESTED_RECIPE,recreated/"chibi-scheme.rb"), (SOURCE,original/SOURCE), (NOTICE,original/"COPYING.txt")):
        shutil.copyfile(src, assets/name)
    r = proof.APPROVED
    for name, expected in {BOTTLE:r["archive_sha256"], ORIGINAL_RECIPE:c.RECIPE_SHA, SOURCE:c.SOURCE_SHA, NOTICE:c.COPYING_SHA}.items():
        proof.plain(assets/name, expected)
    tested = (assets/TESTED_RECIPE).read_bytes()
    cooked = recipe_route((assets/ORIGINAL_RECIPE).read_bytes(), tested)
    (assets/RELEASE_RECIPE).write_bytes(cooked)
    published_formula = out/"core"/c.RECIPE
    published_formula.parent.mkdir(parents=True)
    published_formula.write_bytes(cooked)
    # Original raw metadata intentionally resides outside redistributable asset paths.
    private_meta = out/"private"/META
    private_meta.parent.mkdir(mode=0o700)
    private_meta.write_bytes((original/META).read_bytes())
    proof.plain(private_meta, r["metadata_sha256"])
    row = {"version":c.VERSION, "filename":BOTTLE, "sha256":r["archive_sha256"],
           "dependencies":{}, "source_recipe_sha256":c.RECIPE_SHA,
           "hosted_tested_recipe_sha256":p.digest(tested), "release_recipe_sha256":p.digest(cooked),
           "bottle_constraints":CONSTRAINTS}
    manifest = {"schema":1, "status":"ci-only-candidate-layout", "target":d.TARGET, "core_revision":c.CORE,
                "run_id":RUNS["build"]["id"], "release_root_url":ROOT, "verification":verification(),
                "external_dependencies":{}, "bottles":{c.FORMULA:row}}
    dump(assets/"manifest.json", manifest)
    dump(assets/"source-manifest.json", {"schema":1, "target":d.TARGET, "bottles":{c.FORMULA:{
        "source_url":c.URL, "source_asset":SOURCE, "source_sha256":c.SOURCE_SHA,
        "build_recipe_asset":ORIGINAL_RECIPE, "build_recipe_sha256":c.RECIPE_SHA,
        "hosted_tested_recipe_asset":TESTED_RECIPE, "hosted_tested_recipe_sha256":row["hosted_tested_recipe_sha256"],
        "release_recipe_asset":RELEASE_RECIPE, "release_recipe_sha256":row["release_recipe_sha256"],
        "license_notices":{NOTICE:c.COPYING_SHA}}}})
    dump(assets/PROOF_DIGESTS, {"schema":1, "anchors":RUNS, "verification":verification(), "bottle_constraints":CONSTRAINTS,
         "legacy_location_eligibility":CONTROLS, "original_brew_metadata_sha256":r["metadata_sha256"],
         "bottle_sha256":r["archive_sha256"], "hosted_tested_recipe_sha256":row["hosted_tested_recipe_sha256"],
         "release_recipe_sha256":row["release_recipe_sha256"], "source_sha256":c.SOURCE_SHA, "copying":COPYING,
         "private_proof_record_sha256":digests})
    (assets/"SHA256SUMS").write_text("".join(f"{p.hash_file(path)}  {path.name}\n" for path in sorted(assets.iterdir())))
    req({p.name for p in assets.iterdir()} == PUBLISHABLE_CANDIDATE_FILENAMES_ONLY,
        "Unexpected candidate public asset list")
    req((assets/RELEASE_RECIPE).read_bytes() == published_formula.read_bytes(), "Preview formula bytes changed")
    return manifest


def package(x):
    req(d.record(x.lock) == reviewed_lock(), "Not the exact Chibi package review lock")
    req(x.output.parent.is_dir() and not x.output.exists() and not x.output.is_symlink(), "Use an absent layout output path")
    verify_origin(RUNS["build"],d.record(x.build_run),d.record(x.build_artifact),d.record(x.build_jobs),x.build_zip)
    verify_origin(RUNS["legacy_proof"],d.record(x.proof_run),d.record(x.proof_artifact),d.record(x.proof_jobs),x.proof_zip)
    with tempfile.TemporaryDirectory(dir=x.output.parent) as td:
        temp = Path(td)
        recreated = temp/"recreated"
        proof.prepare(SimpleNamespace(review=x.source_review,run=x.build_run,artifact=x.build_artifact,
                                      archive=x.build_zip,source=x.source,core=x.core,output=recreated))
        digests = verify_evidence(x.proof_zip,recreated,temp)
        candidate = temp/"candidate"
        result = assemble(candidate,recreated,digests)
        os.rename(candidate, x.output)
    return result


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for field in ("lock", "source-review", "build-run", "build-artifact", "build-jobs", "build-zip",
                  "proof-run", "proof-artifact", "proof-jobs", "proof-zip", "source", "core", "output"):
        ap.add_argument("--"+field, type=Path, required=True)
    try:
        print(json.dumps(package(ap.parse_args()), sort_keys=True))
    except (AttributeError, KeyError, OSError, TypeError, ValueError, zipfile.BadZipFile, subprocess.CalledProcessError) as e:
        ap.exit(1, f"Fixed Chibi package refused: {e}\n")


if __name__ == "__main__":
    main()
