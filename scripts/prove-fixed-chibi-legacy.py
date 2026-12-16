#!/usr/bin/env python3
"""Read-only exact Chibi fixed-Cellar legacy proof; never produces release assets."""
import argparse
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
from types import SimpleNamespace


def load(name):
    s = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + ".py"))
    m = importlib.util.module_from_spec(s)
    s.loader.exec_module(m)
    return m


c = load("record-chibi-scheme-cellar")
legacy = load("legacy-formula")
d, p, require = c.d, c.p, c.require
BREW = "55f399c10dc7e6cc07497bdfccdecc96329e3b57"
ROOT = "http://127.0.0.1:8765"
FILENAME = "chibi-scheme-0.12.arm64_monterey.bottle.tar.gz"
URL = ROOT + "/" + FILENAME
ORIGINAL_ZIP_SIZE = 5_137_796
APPROVED = {
    "schema": 1, "mode": "fresh-standard-cellar-diagnosis-only-v1",
    "formula": c.FORMULA, "version": c.VERSION, "target": d.TARGET,
    "core_revision": c.CORE, "brew_sha": c.BREW, "recipe_path": c.RECIPE,
    "recipe_sha256": c.RECIPE_SHA, "source_url": c.URL, "source_sha256": c.SOURCE_SHA,
    "rejected_run_id": c.REJECTED, "fresh_run_id": 49847607135, "run_attempt": 1,
    "workflow_head": "69a73719c12289ebcb377e41f20e5a1c428e16a6", "artifact_id": 17023566601,
    "artifact_sha256": "7395e71d7012d2535c709fd781b5608d95f43ac130c9f4f64c5777498193c0e6",
    "archive_sha256": "58c3ea8a8cf373fae135f508818053151fbac97dc15bee852c749ad6130836c7",
    "metadata_sha256": "5325a8050387431874ecee133097299e3d074615d3c027e69dd103899a2c0b80",
}


def plain(path, expected, limit=p.MAX_BLOB):
    require(d.bounded(path, limit) and p.hash_file(path) == expected, "Exact local file SHA differs: " + str(path))


def safe_render(raw, cooked, sha):
    """Bottle stanza substitution only; no upstream source/function/test edits."""
    base, removed = re.subn(rb"\n  bottle do\n.*?\n  end\n", b"\n", raw, count=1, flags=re.S)
    stop = b"  deny_network_access!"
    require(removed == 1 and base.count(stop) == 1 and b"  bottle do\n" not in base and
            raw.count(b"  bottle do\n") == 1 and p.HEX.fullmatch(sha), "Unexpected source recipe bottle layout")
    stanza = (f'  bottle do\n    root_url "{ROOT}"\n'
              f'    sha256 cellar: "{d.CELLAR}", {d.TARGET}: "{sha}"\n'
              '  end\n\n').encode()
    require(cooked == base.replace(stop, stanza + stop, 1),
            "Legacy rendering changed more than the bottle stanza (or relabelled the Cellar)")


def prepare(a):
    r = d.record(a.review)
    require(r == APPROVED and d.bounded(a.archive, d.strict.ARCHIVE_LIMIT) and
            a.archive.stat().st_size == ORIGINAL_ZIP_SIZE, "Not the independently approved exact Chibi diagnostic ZIP")
    api = d.record(a.artifact)
    run = d.record(a.run)
    require(api["size_in_bytes"] == ORIGINAL_ZIP_SIZE and
            run["head_branch"] == "dot/monterey-fixed-chibi-scheme-diagnostic" and run["event"] == "push",
            "Wrong original reviewed Chibi artifact size or branch")
    # Verify the original independent context, metadata, audits, raw archive,
    # checked-in source recipe and source bytes before even rendering.
    record = d.diagnose(SimpleNamespace(review=a.review, run=a.run, artifact=a.artifact, archive=a.archive,
                                         source=a.source, core=a.core))
    require(record["status"] == "observed-standard-fixed-cellar-needs-dedicated-review" and
            record["original_brew_cellar"] == d.CELLAR, "Relocatable or nonstandard metadata cannot use this proof")
    notice = c.source_notice(a.source)
    require(a.output.parent.is_dir() and not a.output.exists() and not a.output.is_symlink(),
            "Use an absent proof layout destination")
    recipe = a.core / c.RECIPE
    actual_core = subprocess.check_output(["git", "--no-replace-objects", "-C", str(a.core), "rev-parse", "HEAD"]).decode().strip()
    require(actual_core == c.CORE and recipe.resolve() == a.core.resolve() / c.RECIPE,
            "Wrong working original core recipe")
    plain(recipe, c.RECIPE_SHA, 2_000_000)
    with tempfile.TemporaryDirectory(dir=a.output.parent) as td:
        work = Path(td)
        meta = work / (c.STEM + ".json")
        archive = work / (c.STEM + ".tar.gz")
        with zipfile.ZipFile(a.archive) as z:
            members = d.strict.checked_members(z)
            meta.write_bytes(d.strict.read_small(z, members, "results/" + meta.name))
            with z.open(members["results/" + archive.name]) as src, archive.open("xb") as out:
                shutil.copyfileobj(src, out)
        plain(meta, r["metadata_sha256"], d.strict.JSON_LIMIT)
        plain(archive, r["archive_sha256"])
        rendered = legacy._generate(recipe, meta, work, ROOT, reviewed_fixed_cellar=d.CELLAR).encode()
        safe_render(recipe.read_bytes(), rendered, r["archive_sha256"])
        out = work / "proof"
        (out / "serve").mkdir(parents=True)
        (out / "original-materials").mkdir()
        shutil.copyfile(work / "serve" / FILENAME, out / "serve" / FILENAME)
        plain(out / "serve" / FILENAME, r["archive_sha256"])
        ingredients = out / "original-materials"
        shutil.copyfile(recipe, ingredients / "original-chibi-scheme.rb")
        shutil.copyfile(a.source, ingredients / "chibi-scheme-0.12-source.tar.gz")
        shutil.copyfile(meta, ingredients / "original-homebrew-bottle.json")
        with tarfile.open(a.source, "r:gz") as t:
            source_license = t.getmember(c.COPYING)
            (ingredients / "COPYING.txt").write_bytes(t.extractfile(source_license).read(c.COPYING_SIZE + 1))
        plain(ingredients / "COPYING.txt", c.COPYING_SHA, 100_000)
        plain(ingredients / "original-chibi-scheme.rb", c.RECIPE_SHA, 2_000_000)
        plain(ingredients / "chibi-scheme-0.12-source.tar.gz", c.SOURCE_SHA)
        plain(ingredients / "original-homebrew-bottle.json", r["metadata_sha256"], d.strict.JSON_LIMIT)
        (out / "chibi-scheme.rb").write_bytes(rendered)
        proof = {"schema": 1, "status": "chibi-fixed-cellar-loopback-layout-only", "brew_sha": BREW,
                 "original": r, "source_notice": notice, "rendered_recipe_sha256": p.digest(rendered),
                 "prefix": d.PREFIX, "cellar": d.CELLAR, "loopback_url": URL,
                 "release_admitted": False, "monterey_abi_verified": False, "native_runtime_verified": False}
        (out / "layout-proof.json").write_text(json.dumps(proof, sort_keys=True, indent=2) + "\n")
        os.rename(out, a.output)
    return proof


def metadata(data):
    f, = data["formulae"]
    b = f["bottle"]["stable"]
    item = b["files"][d.TARGET]
    require(f["name"] == c.FORMULA and f["versions"]["stable"] == c.VERSION and f["revision"] == 0 and
            not (f["dependencies"] + f["recommended_dependencies"]) and b["root_url"] == ROOT and
            set(b["files"]) == {d.TARGET} and item["url"] == URL and item["cellar"] == d.CELLAR and
            item["sha256"] == APPROVED["archive_sha256"],
            "Resolved ordinary legacy metadata, digest, or exact fixed location differs")


def verify_pour(cache, receipt, http):
    require(receipt["poured_from_bottle"] is True and receipt["runtime_dependencies"] == [] and
            receipt.get("loaded_from_api") is False and receipt.get("installed_on_request") is True and
            receipt.get("installed_as_dependency") is False, "Not the exact ordinary named bottle receipt")
    require(f'GET /{FILENAME} HTTP/1.1" 200' in http, "No successful exact loopback bottle request")
    file = cache / "downloads" / (p.digest(URL.encode()) + "--" + FILENAME)
    require(list((cache / "downloads").glob("*--" + FILENAME)) == [file],
            "Wrong exact URL-keyed cached bottle location")
    plain(file, APPROVED["archive_sha256"])


def validate_selectors(root):
    checks = {}
    for key, approve in (("standard", True), ("wrong-prefix", False), ("wrong-cellar", False),
                         ("wrong-both", False)):
        f = d.record(root / (key + ".json"))
        require(set(f) == {"formula", "version", "prefix", "cellar", "archive_sha256",
                           "url", "metadata_cellar", "bottle_eligible"} and
                f["formula"] == c.FORMULA and f["version"] == c.VERSION and f["archive_sha256"] == APPROVED["archive_sha256"]
                and f["url"] == URL and f["metadata_cellar"] == d.CELLAR and f["bottle_eligible"] is approve,
                "Selector did not measure the exact Chibi bottle or decision: " + key)
        same_prefix = f["prefix"] == d.PREFIX
        same_cellar = f["cellar"] == d.CELLAR
        require((same_prefix, same_cellar) == {
            "standard": (True, True), "wrong-prefix": (False, True), "wrong-cellar": (True, False),
            "wrong-both": (False, False)}[key],
            "Did not independently exercise the real requested prefix/Cellar combination: " + key)
        checks[key] = f
    return checks


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)
    render = sub.add_parser("prepare")
    for k in ("review", "run", "artifact", "archive", "source", "core", "output"):
        render.add_argument("--" + k, type=Path, required=True)
    meta = sub.add_parser("metadata")
    meta.add_argument("--info", type=Path, required=True)
    guards = sub.add_parser("selectors")
    guards.add_argument("--evidence", type=Path, required=True)
    poured = sub.add_parser("poured")
    for k in ("cache", "receipt", "http"):
        poured.add_argument("--" + k, type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.mode == "prepare":
            print(json.dumps(prepare(args), sort_keys=True))
        elif args.mode == "metadata":
            metadata(d.record(args.info))
        elif args.mode == "selectors":
            print(json.dumps(validate_selectors(args.evidence), sort_keys=True))
        else:
            verify_pour(args.cache, d.record(args.receipt), args.http.read_text())
    except (AttributeError, KeyError, TypeError, ValueError, OSError, tarfile.TarError, zipfile.BadZipFile,
            subprocess.CalledProcessError) as ex:
        parser.exit(1, f"Chibi fixed legacy proof refused: {ex}\n")
