#!/usr/bin/env python3
"""Prepare or verify the exact candidate bytes in a staging release.

This is an artifact store, not a build-input cache or public package index.
The checked-in lock is the trust root; metadata in downloaded artifacts is
checked against it. Only the named bottles enter the release.
"""
import argparse
import hashlib
import json
import shutil
from pathlib import Path

def sha(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()

def prepare(lock_path, source_root, output):
    lock = json.loads(lock_path.read_text())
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
    manifest = json.loads((output / "manifest.json").read_text())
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
