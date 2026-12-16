#!/usr/bin/env python3
"""Count reviewed Monterey manifests against the same pinned core inventory."""
import argparse
import importlib.util
import json
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "evidence", Path(__file__).with_name("classify-monterey-evidence.py"))
evidence = importlib.util.module_from_spec(spec)
spec.loader.exec_module(evidence)


def report(inventory, manifests, catalog):
    if inventory.get("schema") != 1:
        raise ValueError("Unknown inventory schema")
    names = [row["formula"] for row in inventory["formulae"]]
    allowed = set(names)
    if len(allowed) != len(names) or len(names) != inventory["formula_count"]:
        raise ValueError("Invalid inventory count or duplicates")
    matches = {}
    for manifest in manifests:
        if manifest.get("core_revision") != inventory["core_revision"]:
            raise ValueError("Manifest and inventory use different core revisions")
        labels = evidence.classify(manifest, catalog)
        full_graph = evidence.manifest_graph(manifest, catalog)
        for name in labels:
            if name not in allowed:
                raise ValueError(f"Package missing from inventory: {name}")
            row = manifest["bottles"][name]
            scope = evidence.closure(full_graph, name)
            entry = {"formula": name, "version": row["version"],
                     "sha256": row["sha256"], "closure": scope,
                     "labels": sorted({x["label"] for x in labels[name]})}
            if name in matches and matches[name] != entry:
                raise ValueError(f"Conflicting selected manifests for {name}")
            matches[name] = entry
    return {"core_revision": inventory["core_revision"], "target": evidence.TARGET,
            "inventory_count": len(allowed), "listed_in_manifests": len(matches),
            "no_selected_manifest": len(allowed - matches.keys()),
            "listed_but_without_matching_evidence": sum(not q["labels"] for q in matches.values()),
            "label_counts": {label: sum(label in r["labels"] for r in matches.values())
                             for label in sorted(evidence.LABELS)},
            "packages": [matches[k] for k in sorted(matches)],
            "scope": "Only supplied, reviewed manifests. Evidence labels are non-exclusive; "
                     "unlisted names are not proof of incompatibility. Counts do not prove publication."}


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--inventory", required=True, type=Path)
    p.add_argument("--catalog", type=Path, default=Path(__file__).resolve().parents[1]
                   / "evidence/monterey-compatibility.json")
    p.add_argument("manifest", type=Path, nargs="+")
    a = p.parse_args()
    try:
        def load(path):
            return json.loads(path.read_text())
        print(json.dumps(report(load(a.inventory), [load(x) for x in a.manifest], load(a.catalog)),
                         indent=2, sort_keys=True))
    except (ValueError, KeyError, TypeError, OSError) as exc:
        p.exit(1, f"Coverage input rejected: {exc}\n")
