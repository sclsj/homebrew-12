#!/usr/bin/env python3
"""Check historical and new keg retention in the disposable upgrade experiment."""
import hashlib
import json
import sys
from pathlib import Path

def snapshot(keg):
    receipt = json.loads((keg / "INSTALL_RECEIPT.json").read_text())
    assert receipt["poured_from_bottle"], str(keg)
    # Brew may legitimately update receipt bookkeeping. Verify the payload.
    return {str(p.relative_to(keg)): ("symlink", str(p.readlink())) if p.is_symlink()
            else ("sha256", hashlib.sha256(p.read_bytes()).hexdigest())
            for p in sorted(keg.rglob("*"))
            if (p.is_symlink() or p.is_file()) and p.name != "INSTALL_RECEIPT.json"}

def keg_for(name, version):
    return Path("/opt/homebrew/Cellar") / name / version

old = json.loads(Path("baseline/expected.json").read_text())
new = json.loads(Path("overlay/expected.json").read_text())
phase = sys.argv[1]
assert phase in {"before", "partial", "after", "rollback", "restore"}
records = {}
new_records = {}
first = {"xz", "lz4", "oniguruma"}
for name, pin in old.items():
    keg = keg_for(name, pin["version"])
    records[name] = snapshot(keg)
    changed = pin["version"] != new[name]["version"]
    upgraded = changed and (phase in {"after", "restore"} or phase == "partial" and name in first)
    selected = new[name]["version"] if upgraded else pin["version"]
    active = Path("/opt/homebrew/opt") / name
    assert active.resolve() == keg_for(name, selected).resolve(), (name, active.resolve(), selected)
    versions = {pin["version"], selected}
    if phase == "rollback" and changed:
        versions.add(new[name]["version"])
    assert {p.name for p in keg.parent.iterdir() if p.is_dir()} == versions, name
    if changed and phase in {"after", "rollback", "restore"}:
        new_records[name] = snapshot(keg_for(name, new[name]["version"]))
    elif upgraded:
        snapshot(keg_for(name, selected))
    print(phase, name, sorted(versions), "active:", selected)
# Compare all payloads against exact initial state.
path = Path("overlay/historical-kegs.json")
if phase == "before":
    path.write_text(json.dumps(records, sort_keys=True, indent=2))
else:
    expected = json.loads(path.read_text())
    assert json.loads(json.dumps(records)) == expected, "Historical payload changed"

# Confirm newer kegs are also preserved across the round trip.
new_path = Path("overlay/current-kegs.json")
if phase == "after":
    new_path.write_text(json.dumps(new_records, sort_keys=True, indent=2))
elif phase in {"rollback", "restore"}:
    assert json.loads(json.dumps(new_records)) == json.loads(new_path.read_text()), "New payload changed"
