#!/usr/bin/env python3
"""Fail-closed release metadata, recipe, and bottle proof for a CI-only overlay."""
import argparse
import hashlib
import importlib.util
import json
import re
import subprocess
from pathlib import Path

SHA = re.compile(r"[a-f0-9]{64}\Z")
NAME = re.compile(r"[a-z0-9][a-z0-9+_.@-]*\Z")
VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]*\Z")
TAG = re.compile(r"monterey-arm64-batch-[1-9][0-9]*\Z")
ROOT = "https://github.com/sclsj/homebrew-12/releases/download/"


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def sha(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def read_json(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, f"Duplicate preview JSON key: {key}")
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=unique)


def add_bottles(live, paths, bottles, recipes, root, *, external=False):
    for n, b in sorted(bottles.items()):
        require("bottle_constraints" not in b, f"{n}: explicit cellar constraint needs separate proof")
        version, path = b["version"], recipes[n]
        require(NAME.fullmatch(n) and VERSION.fullmatch(version), f"Invalid formula identity: {n}")
        filename = f"{n}-{version}.arm64_monterey.bottle.tar.gz"
        require(n not in live and path not in paths and
                re.fullmatch(r"Formula/[a-z0-9]+/" + re.escape(n) + r"\.rb", path),
                f"Invalid or repeated recipe: {n}")
        require(b["filename"] == filename and
                SHA.fullmatch(b["sha256"]) and SHA.fullmatch(b["release_recipe_sha256"]),
                f"Invalid artifact identity: {n}")
        require(isinstance(b["dependencies"], dict), f"Invalid runtime dependencies: {n}")
        paths.add(path)
        # The role comes from the reviewed section, never from incoming manifest fields.
        live[n] = {**b, "release_root": root, "path": path, "external": external}


def add_external(lock, manifests, evidence, live, paths, tags):
    sections = lock["external_releases"]
    require(isinstance(sections, list) and bool(sections) and evidence is not None,
            "Opt-in external releases require a nonempty list and published CI evidence")
    spec = importlib.util.spec_from_file_location(
        "public_cache", Path(__file__).with_name("cache-public-bottles.py"))
    public = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(public)
    roots = set()
    earliest_new = min(int(tag.rsplit("-", 1)[1]) for tag in tags)
    for r in sections:
        require(set(r) == {"baseline", "tag", "manifest_sha256", "roots", "recipes"},
                "Invalid external release lock")
        tag = r["tag"]
        require(isinstance(tag, str) and TAG.fullmatch(tag) and tag not in tags,
                "Unexpected or repeated external release tag")
        spec = public.release_spec(evidence, r["baseline"])
        require(spec["tag"] == tag and spec["manifest_sha256"] == r["manifest_sha256"] and
                spec["run_id"] < earliest_new, f"External release is not the independently recorded prior release: {tag}")
        tags.add(tag)
        file = manifests / f"{tag}.json"
        require(file.is_file() and not file.is_symlink() and 0 < file.stat().st_size <= public.MAX_MANIFEST,
                f"Invalid external manifest input: {tag}")
        manifest = public.validate_manifest(file.read_bytes(), spec)
        requested = r["roots"]
        require(isinstance(requested, dict) and bool(requested), f"Expected pinned external roots: {tag}")
        for n, digest in requested.items():
            require(NAME.fullmatch(n) and n in manifest["bottles"] and SHA.fullmatch(digest) and
                    digest == manifest["bottles"][n]["sha256"], f"External root digest mismatch: {n}")
        closure = public.closure(manifest["bottles"], list(requested))
        require(set(closure) == r["recipes"].keys(), f"External recipe selection must be exactly the recursive closure: {tag}")
        add_bottles(live, paths, {n: manifest["bottles"][n] for n in closure}, r["recipes"],
                    spec["root"], external=True)
        roots.update(requested)
    return roots


def records(lock, manifests, evidence=None):
    require(lock["schema"] == 1 and lock["target"] == "arm64_monterey", "Unsupported preview lock")
    live, paths, tags = {}, set(), set()
    for r in lock["releases"]:
        tag = r["tag"]
        require(isinstance(tag, str) and TAG.fullmatch(tag), "Unexpected release tag")
        tags.add(tag)
        file = manifests / f"{tag}.json"
        require(sha(file) == r["manifest_sha256"], f"Manifest digest mismatch for {tag}")
        m = read_json(file.read_bytes())
        root = ROOT + tag
        require(m["schema"] == 1 and m["target"] == lock["target"] and
                m["status"] == "ci-only-candidate-layout" and m["release_root_url"] == root,
                f"Unexpected manifest identity: {tag}")
        require(m["bottles"].keys() == r["recipes"].keys(), f"Recipe/bottle scope mismatch: {tag}")
        add_bottles(live, paths, m["bottles"], r["recipes"], root)
    require(bool(live), "No selected formulae")
    external_roots = add_external(lock, manifests, evidence, live, paths, tags) if "external_releases" in lock else set()
    crossed = set()
    for n, b in live.items():
        for dep, digest in b["dependencies"].items():
            require(dep in live and dep != n and live[dep]["sha256"] == digest,
                    f"Unpinned or incorrect runtime dependency: {n} -> {dep}")
            if not b["external"] and live[dep]["external"]:
                crossed.add(dep)
            require(not b["external"] or live[dep]["external"],
                    f"Already-published dependency cannot depend on a changed candidate: {n} -> {dep}")
    require(crossed == external_roots, "External roots must be exactly the dependencies used by changed recipes")
    visiting, done = set(), set()
    def check(n):
        require(n not in visiting, f"Runtime dependency cycle: {n}")
        if n in done:
            return
        visiting.add(n)
        for dep in live[n]["dependencies"]:
            check(dep)
        visiting.remove(n)
        done.add(n)
    for n in live:
        check(n)
    return live


def verify_recipes(lock, rows, core):
    def git(*args):
        return subprocess.check_output(["git", "--no-replace-objects", "-C", str(core), *args])
    require(git("rev-parse", "HEAD").decode().strip() == lock["core_sha"] and
            git("rev-parse", "HEAD^").decode().strip() == lock["baseline"], "Unexpected preview commit or parent")
    actual = set(git("diff", "--name-only", "HEAD^", "HEAD").decode().splitlines())
    require(actual == {b["path"] for b in rows.values() if not b.get("external")},
            "Unexpected preview branch changes (external recipes must be unchanged)")
    for n, b in rows.items():
        path = core / b["path"]
        require(not path.is_symlink() and sha(path) == b["release_recipe_sha256"], f"Changed recipe: {n}")
        if b.get("external"):
            for ref, commit in (("baseline", lock["baseline"]), ("HEAD", lock["core_sha"])):
                entry = git("ls-tree", commit, "--", b["path"]).decode().strip()
                require(re.fullmatch(r"100644 blob [a-f0-9]{40}\t" + re.escape(b["path"]), entry),
                        f"Invalid external {ref} recipe entry: {n}")
                blob = git("show", f'{commit}:{b["path"]}')
                require(hashlib.sha256(blob).hexdigest() == b["release_recipe_sha256"],
                        f"External {ref} recipe bytes differ: {n}")


def verify_metadata(rows, data):
    formulae = data["formulae"]
    require(len(formulae) == len(rows) and {f["name"] for f in formulae} == rows.keys(),
            "Unexpected selected formulae")
    for f in formulae:
        n = f["name"]
        r = rows[n]
        bottle = f["bottle"]["stable"]
        version = f["versions"]["stable"] + ("_" + str(f["revision"]) if f["revision"] else "")
        tag = bottle["files"]["arm64_monterey"]
        deps = set(f.get("dependencies", []) + f.get("recommended_dependencies", []))
        require(version == r["version"] and bottle["root_url"] == r["release_root"]
                and tag["sha256"] == r["sha256"] and deps == r["dependencies"].keys(),
                f"Unexpected resolved metadata: {n}")


def verify_pours(rows, cellar, cache):
    for n, r in rows.items():
        receipt = cellar / n / r["version"] / "INSTALL_RECEIPT.json"
        require(json.loads(receipt.read_text()).get("poured_from_bottle") is True,
                f"{n} was not poured from a bottle")
        require({p.name for p in receipt.parent.parent.iterdir() if p.is_dir()} == {r["version"]},
                f"Unplanned additional kegs: {n}")
        matches = [p for p in (cache / "downloads").glob("*--" + r["filename"])
                   if p.is_file() and not p.is_symlink()]
        require(bool(matches) and all(sha(p) == r["sha256"] for p in matches),
                f"Missing or conflicting downloaded bytes: {n}")
        print(f"Verified public HTTPS bottle: {n} {r['version']}")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("phase", choices=["recipes", "metadata", "pours", "names", "new-names"])
    p.add_argument("--lock", required=True, type=Path)
    p.add_argument("--manifests", required=True, type=Path)
    p.add_argument("--evidence", type=Path, help="required only for explicitly selected published dependencies")
    p.add_argument("--core", type=Path)
    p.add_argument("--metadata", type=Path)
    p.add_argument("--cellar", type=Path)
    p.add_argument("--cache", type=Path)
    a = p.parse_args()
    try:
        lock = read_json(a.lock.read_bytes())
        rows = records(lock, a.manifests, evidence=read_json(a.evidence.read_bytes()) if a.evidence else None)
        if a.phase == "recipes":
            verify_recipes(lock, rows, a.core)
        elif a.phase == "metadata":
            verify_metadata(rows, json.loads(a.metadata.read_text()))
        elif a.phase == "pours":
            verify_pours(rows, a.cellar, a.cache)
        elif a.phase == "new-names":
            print("\n".join(sorted(n for n, b in rows.items() if not b["external"])))
        else:
            print("\n".join(sorted(rows)))
    except (KeyError, TypeError, OSError, ValueError, subprocess.CalledProcessError) as exc:
        p.exit(1, f"Public preview check failed: {exc}\n")
