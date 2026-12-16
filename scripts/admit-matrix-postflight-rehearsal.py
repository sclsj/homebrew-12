#!/usr/bin/env python3
"""Admit only an exact successful matrix postflight artifact for legacy source rehearsal."""
import argparse
import importlib.util
import json
import os
import re
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path, PurePosixPath
from urllib.parse import urlsplit

s = importlib.util.spec_from_file_location("postflight", Path(__file__).with_name("export-matrix-group.py"))
post = importlib.util.module_from_spec(s)
s.loader.exec_module(post)
s = importlib.util.spec_from_file_location("gpatch_inline", Path(__file__).with_name("gpatch-inline-source-proof.py"))
gpatch = importlib.util.module_from_spec(s)
s.loader.exec_module(gpatch)
matrix, strict, p = post.matrix, post.strict, post.p
require = p.require
POST = ".github/workflows/monterey-matrix-group-postflight.yml"
LOCK = "locks/monterey-matrix-postflight-reviewed.json"
PROVENANCE = "matrix-postflight-provenance.json"
MANIFEST = "release-layout/assets/manifest.json"
SUMS = "release-layout/assets/SHA256SUMS"
SAFE = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+_@-]*\Z")
EXTENSIONS = {"tar.gz", "tar.xz", "tar.bz2"}


def read(path):
    return p.parse(path.read_bytes())


def review(pin):
    require(set(pin) == {"schema", "mode", "core_revision", "postflight", "upstream", "sources"} and
            pin["schema"] == 1 and pin["mode"] in {"exact-matrix-postflight-source-rehearsal-v1", gpatch.ADMISSION_MODE} and
            pin["core_revision"] == matrix.CORE, "Unexpected separate matrix source-rehearsal lock")
    f = pin["postflight"]
    require(set(f) == {"run_id", "run_attempt", "workflow_head", "artifact_id", "artifact_sha256",
                      "review_lock_sha256", "candidate_manifest_sha256"} and
            all(type(f[k]) is int and f[k] > 0 for k in ("run_id", "run_attempt", "artifact_id")) and
            p.REV.fullmatch(f["workflow_head"]) and
            all(p.HEX.fullmatch(f[k]) for k in ("artifact_sha256", "review_lock_sha256", "candidate_manifest_sha256")),
            "Invalid exact postflight run / manifest pins")
    post.verify_review(pin["upstream"])
    require(f["run_id"] > pin["upstream"]["matrix_run_id"], "Raw matrix origin is not a postflight run")


def identities(a, pin):
    f, u = pin["postflight"], pin["upstream"]
    run, artifact = read(a.postflight_run), read(a.postflight_artifact)
    mr, ma = read(a.matrix_run), read(a.matrix_artifact)
    strict.verified_run(run, artifact, {"run_id": f["run_id"]}, f["artifact_id"], f["artifact_sha256"], f["workflow_head"])
    strict.verified_run(mr, ma, {"run_id": u["matrix_run_id"]}, u["artifact_id"], u["artifact_sha256"], u["workflow_head"])
    require(run["path"] == POST and run["run_attempt"] == f["run_attempt"] and
            isinstance(run["head_branch"], str) and (run["head_branch"] == "dot/monterey-rollback" or
              run["head_branch"].startswith("dot/monterey-postflight-")) and artifact["expired"] is False and
            artifact["name"] == f'monterey-matrix-postflight-candidate-NOT-PUBLISHED-{f["run_id"]}',
            "Wrong postflight workflow path, attempt, or named candidate artifact")
    require(mr["path"] == post.WORKFLOW and mr["run_attempt"] == u["run_attempt"] and
            isinstance(mr["head_branch"], str) and (mr["head_branch"] == "dot/monterey-rollback" or
              mr["head_branch"].startswith("dot/monterey-cohort-")) and ma["expired"] is False and
            ma["name"] == (f'monterey-matrix-source-evidence-NOT-PUBLISHABLE-{u["group"]}-'
                           f'{u["matrix_run_id"]}-{u["run_attempt"]}'),
            "Wrong original matrix run, attempt, or named group evidence")
    require(a.archive.is_file() and not a.archive.is_symlink() and
            0 < a.archive.stat().st_size <= strict.ARCHIVE_LIMIT and p.hash_file(a.archive) == f["artifact_sha256"],
            "Exact postflight ZIP SHA mismatch")


def original_locks(pin, post_checkout, matrix_checkout, core):
    f, u = pin["postflight"], pin["upstream"]
    require(matrix.git(post_checkout, "rev-parse", "HEAD").decode().strip() == f["workflow_head"],
            "Wrong tracked postflight workflow checkout")
    raw = matrix.exact_file(post_checkout, LOCK)
    require(p.digest(raw) == f["review_lock_sha256"] and p.parse(raw) == u,
            "Exact postflight review lock differs from independent matrix pins")
    expected, lock = post.review_group(u, matrix_checkout, core)
    require(expected["group"]["id"] == u["group"] and
            all(not r["dependencies"] for r in lock["formulas"].values()),
            "Initial matrix source rehearsal supports only exact pre-reviewed leaf groups")
    return lock


def page(url):
    parsed = urlsplit(url)
    require(parsed.scheme == "https" and bool(parsed.hostname) and not parsed.username and not parsed.password and
            parsed.port is None and not parsed.query and not parsed.fragment and
            re.fullmatch(r"/[A-Za-z0-9._+@/~-]+", parsed.path), "Unsafe or unsupported HTTPS source URL")


def source_rows(pin, lock):
    rows = pin["sources"]
    formulas = lock["formulas"]
    require(isinstance(rows, dict) and rows.keys() == formulas.keys(), "Reviewed source scope differs from exact group")
    names = set()
    for n, r in rows.items():
        require(set(r) == {"version", "url", "sha256", "recipe", "source_extension", "notices"} and
                r["version"] == formulas[n]["version"] and re.fullmatch(r"[0-9][0-9A-Za-z._+-]*", r["version"]) and
                r["recipe"] == formulas[n]["path"] and r["source_extension"] in EXTENSIONS and
                p.HEX.fullmatch(r["sha256"]), "Wrong source version, archive, or linked core recipe: " + n)
        page(r["url"])
        notices = r["notices"]
        require(isinstance(notices, dict) and 1 <= len(notices) <= 20 and len(set(notices.values())) == len(notices),
                "Need exact distinct notice members: " + n)
        for k, member in notices.items():
            rel = PurePosixPath(member)
            require(k not in names and k.startswith(n + "-") and k.endswith(".txt") and not k.endswith(".rb.txt")
                    and SAFE.fullmatch(k) and len(rel.parts) >= 2 and str(rel) == member and not rel.is_absolute() and
                    all(SAFE.fullmatch(part) for part in rel.parts), "Invalid/overlapping exact notice path")
            names.add(k)
    return rows


def checked_source_recipe(core, n, row):
    raw = matrix.git(core, "show", f'{matrix.CORE}:{row["recipe"]}').decode()
    require(f'  url "{row["url"]}"\n' in raw and f'  sha256 "{row["sha256"]}"\n' in raw and
            not re.search(r"^\s*(?:resource|patch)\b", raw, re.M),
            f"Reviewed primary source URL/hash doesn't match the pinned core or extra source needs review: {n}")


def materialize(a, pin, lock, output):
    f, u = pin["postflight"], pin["upstream"]
    rows = source_rows(pin, lock)
    inline_review = pin["mode"] == gpatch.ADMISSION_MODE
    if inline_review:
        require(set(rows) == {"gpatch", "scdoc"}, "Exact original text-tools group required for inline gpatch review")
    for n, row in rows.items():
        if inline_review and n == "gpatch":
            raw = matrix.git(a.core, "show", f'{matrix.CORE}:{row["recipe"]}')
            gpatch.recipe_proof(n, pin["core_revision"], row, raw)
        else:
            checked_source_recipe(a.core, n, row)
    with zipfile.ZipFile(a.archive) as z:
        members = strict.checked_members(z)
        candidate = strict.read_small(z, members, MANIFEST)
        proof = p.parse(strict.read_small(z, members, PROVENANCE))
        require(p.digest(candidate) == f["candidate_manifest_sha256"], "Reviewed postflight candidate manifest SHA differs")
        expect = {"schema": 1, "status": "matrix-postflight-ci-candidate-only", "upstream": u,
                  "postflight_run_id": f["run_id"], "candidate_manifest_sha256": f["candidate_manifest_sha256"],
                  "release_admitted": False, "monterey_abi_verified": False, "native_runtime_verified": False}
        require({k: v for k, v in proof.items() if k != "group_seal_sha256"} == expect and
                p.HEX.fullmatch(proof["group_seal_sha256"]), "Postflight provenance changed or references another group")
        m = p.parse(candidate)
        root = f"https://github.com/sclsj/homebrew-12/releases/download/monterey-arm64-batch-{f['run_id']}"
        require(set(m) == {"schema","target","status","core_revision","run_id","release_root_url","bottles"} and
                m["schema"] == 1 and m["target"] == p.TARGET and m["status"] == "ci-only-candidate-layout" and
                m["core_revision"] == matrix.CORE and m["run_id"] == f["run_id"] and m["release_root_url"] == root and
                set(m["bottles"]) == set(rows), "Wrong standard matrix postflight layout or group formula set")
        allow = {MANIFEST, SUMS, PROVENANCE}
        large = set()
        index = ""
        for n, row in sorted(m["bottles"].items()):
            ref = lock["formulas"][n]
            version = ref["version"]
            filename = f"{n}-{version}.{p.TARGET}.bottle.tar.gz"
            require(set(row) == {"version", "filename", "source_recipe_sha256", "release_recipe_sha256",
                                "sha256", "dependencies"} and
                    row["version"] == version and row["filename"] == filename and row["dependencies"] == {} and
                    row["source_recipe_sha256"] == ref["sha256"] and p.HEX.fullmatch(row["release_recipe_sha256"]) and
                    p.HEX.fullmatch(row["sha256"]), "Candidate archive, recipe or internal runtime scope differs: " + n)
            data = f"release-layout/assets/{filename}"
            recipe = f'release-layout/core/{ref["path"]}'
            allow.update({data, recipe})
            large.add(data)
            body = strict.read_small(z, members, recipe)
            require(p.digest(body) == row["release_recipe_sha256"] and
                    body.count(f'root_url "{root}"'.encode()) == 1 and
                    body.count(f'{p.TARGET}: "{row["sha256"]}"'.encode()) == 1,
                    "Wrong tested release recipe or baked exact URL: " + n)
            index += f'{row["sha256"]}  {filename}\n'
        require({n for n, item in members.items() if not item.is_dir()} == allow and
                strict.read_small(z, members, SUMS) == index.encode(),
                "Extra files, raw group bytes, or wrong release candidate checksum index")
        output.mkdir()
        for fname in sorted(allow):
            dst = output / fname
            dst.parent.mkdir(parents=True, exist_ok=True)
            if fname in large:
                member = members[fname]
                require(0 < member.file_size <= p.MAX_BLOB, "Invalid bounded candidate bottle: " + fname)
                with z.open(member) as src, dst.open("xb") as out:
                    shutil.copyfileobj(src, out)
                n, = (n for n, row in m["bottles"].items() if row["filename"] == dst.name)
                require(dst.stat().st_size == member.file_size and p.hash_file(dst) == m["bottles"][n]["sha256"],
                        "Candidate bottle checksum mismatch: " + n)
            else:
                dst.write_bytes(strict.read_small(z, members, fname))
    # Emit only the conventional source lock fields to the unchanged
    # source-attachment and ordinary Brew installation rehearsal gate.
    sources = {"schema": 1, "run_id": f["run_id"], "core_revision": matrix.CORE, "sources": rows,
               "ci_artifact": {"id": f["artifact_id"], "sha256": f["artifact_sha256"], "workflow": POST,
                               "name": f'monterey-matrix-postflight-candidate-NOT-PUBLISHED-{f["run_id"]}'}}
    if inline_review:
        sources["inline_gpatch_source_review"] = gpatch.POLICY
    (output / "admitted-source-lock.json").write_text(json.dumps(sources, sort_keys=True, indent=2) + "\n")


def admit(a):
    pin = read(a.review)
    review(pin)
    identities(a, pin)
    lock = original_locks(pin, a.postflight_checkout, a.matrix_checkout, a.core)
    require(not a.output.exists() and not a.output.is_symlink() and a.output.parent.is_dir(),
            "Use an absent candidate extraction destination")
    with tempfile.TemporaryDirectory(dir=a.output.parent) as d:
        temp = Path(d) / "candidate"
        materialize(a, pin, lock, temp)
        os.rename(temp, a.output)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for k in ("review", "archive", "postflight-run", "postflight-artifact", "matrix-run", "matrix-artifact",
              "postflight-checkout", "matrix-checkout", "core", "output"):
        cli.add_argument("--" + k, type=Path, required=True)
    try:
        admit(cli.parse_args())
        print("Exact matrix postflight candidate admitted for source/legacy-pour rehearsal only.")
    except (AttributeError, KeyError, OSError, TypeError, ValueError, zipfile.BadZipFile, subprocess.CalledProcessError) as e:
        cli.exit(1, f"Matrix source rehearsal refused: {e}\n")
