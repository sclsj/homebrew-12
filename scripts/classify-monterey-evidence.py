#!/usr/bin/env python3
"""Match trusted compatibility evidence to the exact recursive bottle closure."""
import argparse
import json
import re
from pathlib import Path

SHA = re.compile(r"[0-9a-f]{64}")
TARGET = "arm64_monterey"
LABELS = {"ci-verified", "monterey-abi-verified", "native-runtime-verified"}
ABI_FIELDS = {"mandatory-imports", "weak-imports", "library-ordinals", "reexports",
              "chained-fixups", "static-archives", "transitive-deps", "search-paths"}


def closure(graph, root):
    found, visiting = {}, set()

    def visit(name):
        if name in visiting or name not in graph:
            raise ValueError(f"Incomplete or cyclic bottle closure at {name}")
        if name in found:
            return
        visiting.add(name)
        row = graph[name]
        digest, deps = row["sha256"], row["dependencies"]
        if not isinstance(digest, str) or not SHA.fullmatch(digest) or not isinstance(deps, dict):
            raise ValueError(f"Malformed bottle identity for {name}")
        for dep, pin in deps.items():
            visit(dep)
            if found[dep]["sha256"] != pin:
                raise ValueError(f"Dependency pin mismatch: {name} -> {dep}")
        found[name] = {"sha256": digest, "dependencies": dict(sorted(deps.items()))}
        visiting.remove(name)

    visit(root)
    return found


def qualifies(event):
    label = event["label"]
    if label not in LABELS or event["target"] != TARGET or not event.get("source") or not event.get("scope"):
        raise ValueError("Invalid compatibility evidence")
    if label in {"monterey-abi-verified", "native-runtime-verified"} and not event.get("os_build"):
        raise ValueError(f"{label} needs the exact Monterey OS build")
    if label == "monterey-abi-verified":
        values = [event.get(p, "") for p in ("sdk_sha256", "export_database_sha256", "report_sha256")]
        return all(isinstance(v, str) and SHA.fullmatch(v) for v in values) and (
            set(event.get("coverage", [])) >= ABI_FIELDS and event.get("unresolved") == 0)
    return True


def classify(manifest, catalog):
    if manifest.get("target") != TARGET or catalog.get("schema") != 1:
        raise ValueError("Wrong target or unknown catalog schema")
    graph = manifest["bottles"]
    matches = {name: [] for name in sorted(graph)}
    actual = {name: closure(graph, name) for name in matches}
    for event in catalog["events"]:
        if not qualifies(event):
            continue  # Incomplete checker coverage cannot grant an ABI label.
        baseline = catalog["baselines"][event["baseline"]]
        for name in event["packages"]:
            bound = closure(baseline, name)
            if name in actual and actual[name] == bound:
                matches[name].append({k: event[k] for k in
                                      ("label", "environment", "source", "scope", "os_build")
                                      if k in event})
    return matches


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("manifest", type=Path)
    cli.add_argument("--catalog", type=Path, default=Path(__file__).resolve().parents[1]
                     / "evidence/monterey-compatibility.json")
    args = cli.parse_args()
    try:
        print(json.dumps(classify(json.loads(args.manifest.read_text()),
                                  json.loads(args.catalog.read_text())), indent=2, sort_keys=True))
    except (ValueError, OSError, KeyError, TypeError) as exc:
        cli.exit(1, f"Invalid evidence input: {exc}\n")


if __name__ == "__main__":
    main()
