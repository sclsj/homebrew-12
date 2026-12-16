#!/usr/bin/env python3
"""Prepare or verify the exact candidate bytes in a staging release.

This is an artifact store, not a build-input cache or public package index.
The checked-in lock is the trust root; metadata in downloaded artifacts is
checked against it. Only the named bottles enter the release.
"""
import argparse
import hashlib
import importlib.util
import json
import shutil
from pathlib import Path

def reuse_guard(lock):
    if "reuse_policy" not in lock:
        if (lock.get("stage") == "reviewed-published-ci-reuse" or
            any("artifact_sha256" in item for item in lock["sources"])):
            raise ValueError("An exact published CI lock cannot be downgraded to legacy staging")
        return None
    spec = importlib.util.spec_from_file_location(
        "verified_reuse", Path(__file__).with_name("verified-cohort-staging.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.validate_lock(lock)  # Reject unknown or weakened explicit reuse policies.
    return mod


def sha(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()

def prepare(lock_path, source_root, output):
    lock = json.loads(lock_path.read_text())
    reuse = reuse_guard(lock)
    assert lock["schema"] == 1 and lock["target"] == "arm64_monterey"
    output.mkdir(parents=True, exist_ok=False)
    entries = {}
    for source in lock["sources"]:
        directory = source_root / source["directory"]
        for name, spec in source["bottles"].items():
            assert name not in entries
            stem = f"{name}--{spec['version']}.{lock['target']}.bottle"
            archive = directory / (stem + ".tar.gz")
            meta = directory / (stem + ".json")
            if reuse:
                reuse.require(directory.is_dir() and not directory.is_symlink() and
                              all(p.is_file() and not p.is_symlink() for p in (archive, meta)),
                              f"{name}: unexpected original input path")
                reuse.require(sha(archive) == spec["sha256"], f"{name}: original archive hash mismatch")
                reuse.verify_original_metadata(meta.read_bytes(), name, spec)
            entry, = json.loads(meta.read_text()).values()
            assert entry["formula"]["name"] == name
            assert entry["formula"]["pkg_version"] == spec["version"]
            assert entry["bottle"]["tags"][lock["target"]]["sha256"] == spec["sha256"]
            assert sha(archive) == spec["sha256"], name
            # Use an immutable blob name; conventional Brew filenames are
            # generated separately by the eventual package distribution layer.
            blob = spec["sha256"] + ".tar.gz"
            shutil.copyfile(archive, output / blob)
            shutil.copyfile(meta, output / (spec["sha256"] + ".json"))
            entries[name] = {**spec, "blob": blob, "bytes": archive.stat().st_size,
                             "metadata_sha256": sha(meta), "run_id": source["run_id"]}
    manifest = {"schema": 1, "status": "experimental-ci-validated-not-production",
                "lock_sha256": sha(lock_path), "core_revision": lock["core_revision"],
                "target": lock["target"], "bottles": entries,
                "official_dependencies": lock["official_dependencies"]}
    (output / "manifest.json").write_text(json.dumps(manifest, sort_keys=True, indent=2) + "\n")
    verify(lock_path, output)

def verify(lock_path, output):
    lock = json.loads(lock_path.read_text())
    reuse = reuse_guard(lock)
    if reuse:
        reuse.register_stage_files(lock, output)
    manifest = json.loads((output / "manifest.json").read_text())
    if reuse:
        reuse.require(manifest["schema"] == 1 and
                      manifest["status"] == "experimental-ci-validated-not-production" and
                      manifest["lock_sha256"] == sha(lock_path) and
                      manifest["core_revision"] == lock["core_revision"] and
                      manifest["target"] == lock["target"] and
                      manifest["official_dependencies"] == {}, "Strict stage manifest identity mismatch")
    assert manifest["schema"] == 1 and manifest["status"] == "experimental-ci-validated-not-production"
    assert manifest["lock_sha256"] == sha(lock_path)
    assert manifest["core_revision"] == lock["core_revision"]
    assert manifest["target"] == lock["target"]
    assert manifest["official_dependencies"] == lock["official_dependencies"]
    expected = {name: (spec, source["run_id"]) for source in lock["sources"]
                for name, spec in source["bottles"].items()}
    assert set(manifest["bottles"]) == set(expected)
    files = {"manifest.json"}
    for name, (spec, run) in expected.items():
        entry = manifest["bottles"][name]
        assert entry["version"] == spec["version"] and entry["sha256"] == spec["sha256"]
        assert entry["run_id"] == run
        blob = spec["sha256"] + ".tar.gz"
        meta = spec["sha256"] + ".json"
        assert entry["blob"] == blob
        assert sha(output / blob) == spec["sha256"]
        assert (output / blob).stat().st_size == entry["bytes"]
        assert sha(output / meta) == entry["metadata_sha256"]
        data, = json.loads((output / meta).read_text()).values()
        assert data["formula"]["name"] == name
        assert data["formula"]["pkg_version"] == spec["version"]
        assert data["bottle"]["tags"][lock["target"]]["sha256"] == spec["sha256"]
        files.update((blob, meta))
    assert {p.name for p in output.iterdir()} == files
    print("Verified", len(expected), "candidate bottles and exact staging inventory")

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["prepare", "verify"])
    parser.add_argument("lock", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--sources", type=Path)
    args = parser.parse_args()
    if args.mode == "prepare":
        if args.sources is None:
            parser.error("--sources is required for prepare")
        prepare(args.lock, args.sources, args.output)
    else:
        verify(args.lock, args.output)
