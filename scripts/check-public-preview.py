#!/usr/bin/env python3
"""Fail-closed release metadata, recipe, and bottle proof for a CI-only overlay."""
import argparse
import hashlib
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


def records(lock, manifests):
    require(lock["schema"] == 1 and lock["target"] == "arm64_monterey", "Unsupported preview lock")
    live, paths = {}, set()
    for r in lock["releases"]:
        tag = r["tag"]
        require(isinstance(tag, str) and TAG.fullmatch(tag), "Unexpected release tag")
        file = manifests / f"{tag}.json"
        require(sha(file) == r["manifest_sha256"], f"Manifest digest mismatch for {tag}")
        m = json.loads(file.read_text())
        root = ROOT + tag
        require(m["schema"] == 1 and m["target"] == lock["target"] and
                m["status"] == "ci-only-candidate-layout" and m["release_root_url"] == root,
                f"Unexpected manifest identity: {tag}")
        require(m["bottles"].keys() == r["recipes"].keys(), f"Recipe/bottle scope mismatch: {tag}")
        for n, b in sorted(m["bottles"].items()):
            version, path = b["version"], r["recipes"][n]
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
            live[n] = {**b, "release_root": root, "path": path}
    require(bool(live), "No selected formulae")
    for n, b in live.items():
        for dep, digest in b["dependencies"].items():
            require(dep in live and dep != n and live[dep]["sha256"] == digest,
                    f"Unpinned or incorrect runtime dependency: {n} -> {dep}")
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
        return subprocess.check_output(["git", "-C", str(core), *args], text=True).strip()
    require(git("rev-parse", "HEAD") == lock["core_sha"] and
            git("rev-parse", "HEAD^") == lock["baseline"], "Unexpected preview commit or parent")
    actual = set(git("diff", "--name-only", "HEAD^", "HEAD").splitlines())
    require(actual == {b["path"] for b in rows.values()}, "Unexpected preview branch changes")
    for n, b in rows.items():
        path = core / b["path"]
        require(not path.is_symlink() and sha(path) == b["release_recipe_sha256"], f"Changed recipe: {n}")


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
    p.add_argument("phase", choices=["recipes", "metadata", "pours", "names"])
    p.add_argument("--lock", required=True, type=Path)
    p.add_argument("--manifests", required=True, type=Path)
    p.add_argument("--core", type=Path)
    p.add_argument("--metadata", type=Path)
    p.add_argument("--cellar", type=Path)
    p.add_argument("--cache", type=Path)
    a = p.parse_args()
    try:
        lock = json.loads(a.lock.read_text())
        rows = records(lock, a.manifests)
        if a.phase == "recipes":
            verify_recipes(lock, rows, a.core)
        elif a.phase == "metadata":
            verify_metadata(rows, json.loads(a.metadata.read_text()))
        elif a.phase == "pours":
            verify_pours(rows, a.cellar, a.cache)
        else:
            print("\n".join(sorted(rows)))
    except (KeyError, TypeError, OSError, ValueError, subprocess.CalledProcessError) as exc:
        p.exit(1, f"Public preview check failed: {exc}\n")
