#!/usr/bin/env python3
"""Pin a single fixed-Cellar ncurses preview; never deploy anything."""
import argparse
import importlib.util
import json
import os
import re
import subprocess
from pathlib import Path

spec = importlib.util.spec_from_file_location("pkg", Path(__file__).with_name("package-fixed-ncurses.py"))
pkg = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pkg)
require, public = pkg.require, pkg.public
PATH = "Formula/n/ncurses.rb"
REPO = "https://github.com/sclsj/homebrew-core.git"
TAG = "monterey-arm64-batch-49821129554"
REF = "monterey-arm64-fixed-ncurses-preview"
MANIFEST = "c131646a1721652f33d8a1abc1341fd6a9017d27aac1861cc108db0382ce5ccb"
FIELDS = {"schema", "policy", "state", "core_repo", "core_ref", "core_sha", "core_parent",
          "recipe_path", "recipe_sha256", "release_tag", "manifest_sha256", "brew_sha",
          "bottle_constraints", "allowed_formulas"}
UNFILLED = ("core_sha", "core_parent", "recipe_sha256")


def lock_check(lock, *, allow_pending=False):
    require(set(lock) == FIELDS and lock["schema"] == 1 and
            lock["policy"] == "ncurses-6.6-fixed-cellar-public-preview-v1" and
            lock["core_repo"] == REPO and lock["core_ref"] == REF and lock["release_tag"] == TAG and
            lock["recipe_path"] == PATH and lock["manifest_sha256"] == MANIFEST and
            lock["brew_sha"] == pkg.BREW and lock["bottle_constraints"] == pkg.FIXED and
            lock["allowed_formulas"] == ["ncurses"], "Unexpected fixed-only public preview lock")
    if allow_pending and lock["state"] == "pending":
        require(all(lock[k] is None for k in UNFILLED), "Pending lock should have no partial pins")
        return "pending"
    require(lock["state"] == "ready" and all(isinstance(lock[k], str) for k in UNFILLED) and
            all(re.fullmatch(r"[0-9a-f]{40}", lock[k]) and lock[k] != "0"*40
                for k in ("core_sha", "core_parent")) and
            public.HEX.fullmatch(lock["recipe_sha256"]) and lock["recipe_sha256"] != "0"*64 and
            lock["core_sha"] != lock["core_parent"], "No independently pinned public preview commit/parent/recipe")
    return "ready"


def strict_manifest(lock, file):
    require(file.is_file() and not file.is_symlink() and 0 < file.stat().st_size <= pkg.stage.JSON_LIMIT and
            public.hash_file(file) == lock["manifest_sha256"], "Public manifest bytes differ")
    m = pkg.read(file)
    require(m["bottles"]["ncurses"]["release_recipe_sha256"] == lock["recipe_sha256"],
            "Public manifest recipe hash must match independent lock pin")
    return m


def verify_core(lock, core):
    def git(*args):
        return subprocess.check_output(["git", "--no-replace-objects", "-C", str(core), *args])
    require(git("rev-list", "--parents", "-n", "1", "HEAD").decode().split() ==
            [lock["core_sha"], lock["core_parent"]], "Unexpected candidate commit, merge, or exact parent")
    require(git("diff", "--no-renames", "--name-status", "HEAD^", "HEAD").decode().splitlines() ==
            ["M\t" + PATH], "Public preview must modify only the existing ncurses formula")
    require(re.fullmatch(rb"100644 blob [0-9a-f]{40}\t" + PATH.encode() + rb"\n",
                         git("ls-tree", "HEAD", "--", PATH)),
            "Pinned ncurses recipe is not a regular git blob")
    original = git("show", "HEAD:" + PATH)
    disk = core / PATH
    require(disk.is_file() and not disk.is_symlink() and disk.read_bytes() == original and
            public.digest(original) == lock["recipe_sha256"], "Unexpected working tree or candidate recipe bytes")
    return disk


def selected_url(row, metadata):
    f, = metadata["formulae"]
    tag = f["bottle"]["stable"]["files"][pkg.fixed.TARGET]
    require(tag["url"] == pkg.ROOT + "/" + row["filename"], "Brew selected a different download URL or namespace")
    return tag["url"]


def verify_pour(row, cellar, cache, installer_log):
    keg = cellar / "ncurses/6.6"
    receipt_path = keg / "INSTALL_RECEIPT.json"
    receipt = pkg.read(receipt_path)
    require(receipt["poured_from_bottle"] is True and receipt["runtime_dependencies"] == [] and
            {p.name for p in keg.parent.iterdir() if p.is_dir()} == {"6.6"},
            "Expected only the exact pinned ncurses bottle and no added dependencies")
    downloads = cache / "downloads"
    require(downloads.is_dir() and not downloads.is_symlink(), "Invalid fresh cache")
    matches = [p for p in downloads.iterdir() if p.name.endswith("--" + row["filename"])]
    require(matches and all(p.is_file() and not p.is_symlink() and
            public.hash_file(p) == row["sha256"] for p in matches), "Missing or different exact cached HTTPS bottle")
    require(installer_log.is_file() and not installer_log.is_symlink() and
            0 < installer_log.stat().st_size <= pkg.stage.JSON_LIMIT, "Missing bounded ordinary install log")
    log = installer_log.read_text(errors="strict")
    require(pkg.ROOT + "/" + row["filename"] in log and "Pouring " in log and
            not re.search(r"(?m)^==> .*Building .*from source", log), "Missing normal HTTPS pour in install log")
    return {"ci_verified": True, "monterey_abi_verified": False, "native_runtime_verified": False,
            "bottle_sha256": row["sha256"], "receipt_sha256": public.hash_file(receipt_path),
            "download_url": pkg.ROOT + "/" + row["filename"], "bottle_constraints": pkg.FIXED}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["preflight", "recipes", "metadata", "pours"])
    parser.add_argument("--lock", required=True, type=Path)
    for arg in ("manifest", "core", "metadata", "cache", "install-log"):
        parser.add_argument("--" + arg, type=Path)
    parser.add_argument("--prefix")
    parser.add_argument("--cellar")
    a = parser.parse_args()
    try:
        lock = pkg.read(a.lock)
        if a.mode == "preflight":
            print(lock_check(lock, allow_pending=True))
        else:
            lock_check(lock)
            m = strict_manifest(lock, a.manifest)
            recipe = verify_core(lock, a.core)
            metadata = pkg.read(a.metadata) if a.metadata else None
            pkg.preview(m, recipe, a.prefix, a.cellar,
                        relocation=os.environ.get("HOMEBREW_RELOCATE_BUILD_PREFIX"), metadata=metadata)
            if a.mode in ("metadata", "pours"):
                row = m["bottles"]["ncurses"]
                selected_url(row, metadata)
                if a.mode == "pours":
                    print(json.dumps(verify_pour(row, Path(a.cellar), a.cache, a.install_log), sort_keys=True))
    except (AttributeError, KeyError, OSError, TypeError, ValueError, subprocess.CalledProcessError) as e:
        parser.exit(1, f"Fixed ncurses public preview refused: {e}\n")
