#!/usr/bin/env python3
"""Check historical and new keg retention in the disposable upgrade experiment."""
import argparse
import hashlib
import json
import os
from pathlib import Path


def require(condition, message):
    if not condition:
        raise ValueError(message)


def snapshot(keg):
    receipt = json.loads((keg / "INSTALL_RECEIPT.json").read_text())
    require(receipt["poured_from_bottle"] is True, f"Not poured from a bottle: {keg}")
    # Brew may legitimately update receipt bookkeeping. Verify the payload.
    return {str(p.relative_to(keg)): ("symlink", os.readlink(p)) if p.is_symlink()
            else ("sha256", hashlib.sha256(p.read_bytes()).hexdigest())
            for p in sorted(keg.rglob("*"))
            if (p.is_symlink() or p.is_file()) and p.name != "INSTALL_RECEIPT.json"}

def keg_for(name, version):
    return prefix / "Cellar" / name / version

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("phase", choices=("before", "partial", "observed-auto-dependents",
                                     "after", "rollback", "restore"))
parser.add_argument("--prefix", type=Path, default=Path("/opt/homebrew"),
                    help="Brew prefix to inspect; does not run or modify Brew")
parser.add_argument("--baseline", type=Path, default=Path("baseline/expected.json"))
parser.add_argument("--candidate", type=Path, default=Path("overlay/expected.json"))
parser.add_argument("--evidence", type=Path, default=Path("overlay"))
args = parser.parse_args()
prefix = args.prefix.resolve(strict=True)
phase = args.phase
old = json.loads(args.baseline.read_text())
data = json.loads(args.candidate.read_text())
new = data["bottles"] if data.get("schema") == 1 else data
require(old.keys() == new.keys(), "Baseline and candidate package sets differ")
args.evidence.mkdir(exist_ok=True)
records = {}
new_records = {}
first = {"xz", "lz4", "oniguruma"}
for name, pin in old.items():
    keg = keg_for(name, pin["version"])
    records[name] = snapshot(keg)
    changed = pin["version"] != new[name]["version"]
    upgraded = changed and (
        phase in {"after", "restore"} or
        (phase == "partial" and name in first) or
        (phase == "observed-auto-dependents" and name != "brotli")
    )
    selected = new[name]["version"] if upgraded else pin["version"]
    active = prefix / "opt" / name
    target = keg_for(name, selected)
    require(target.is_dir(), f"{name}: expected keg {selected} is missing")
    require(active.is_symlink() and active.resolve() == target.resolve(),
            f"{name}: active link resolves to {active.resolve()}, expected {selected}")
    versions = {pin["version"], selected}
    if phase == "rollback" and changed:
        versions.add(new[name]["version"])
    require({p.name for p in keg.parent.iterdir() if p.is_dir()} == versions,
            f"{name}: unexpected retained kegs")
    if changed and phase in {"after", "rollback", "restore"}:
        new_records[name] = snapshot(keg_for(name, new[name]["version"]))
    elif upgraded:
        snapshot(keg_for(name, selected))
    print(phase, name, sorted(versions), "active:", selected)
# Compare all payloads against exact initial state.
path = args.evidence / "historical-kegs.json"
if phase == "before":
    path.write_text(json.dumps(records, sort_keys=True, indent=2))
else:
    expected = json.loads(path.read_text())
    require(json.loads(json.dumps(records)) == expected, "Historical payload changed")

# Confirm newer kegs are also preserved across the round trip.
new_path = args.evidence / "current-kegs.json"
if phase == "after":
    new_path.write_text(json.dumps(new_records, sort_keys=True, indent=2))
elif phase in {"rollback", "restore"}:
    require(json.loads(json.dumps(new_records)) == json.loads(new_path.read_text()),
            "New payload changed")
