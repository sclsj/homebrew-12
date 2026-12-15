#!/usr/bin/env python3
"""Fingerprint every regular file and the symlink targets in the reused kegs."""
import hashlib
import json
from pathlib import Path

lock = json.loads(Path("locks/compression-poc.json").read_text())
versions = {k: v["version"] for k, v in lock["bottles"].items()}
versions["lzo"] = "2.10"
records = {}
for name, version in versions.items():
    keg = Path("/opt/homebrew/Cellar") / name / version
    receipt = keg / "INSTALL_RECEIPT.json"
    assert json.loads(receipt.read_text())["poured_from_bottle"], name
    files = {}
    for p in sorted(keg.rglob("*")):
        if p.is_symlink():
            files[str(p.relative_to(keg))] = {"symlink": str(p.readlink())}
        elif p.is_file():
            files[str(p.relative_to(keg))] = {"sha256": hashlib.sha256(p.read_bytes()).hexdigest()}
    records[name] = files
print(json.dumps(records, sort_keys=True, indent=2))
