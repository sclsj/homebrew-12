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


def crossing_edges(graph):
    return {dep for b in graph.values() for dep in b["dependencies"] if dep not in graph}


def merge_exact(graph, name, row):
    if name in graph and graph[name] != row:
        raise ValueError(f"Conflicting exact dependency rows: {name}")
    graph[name] = row


def prior_public_event(catalog, baseline):
    events = [x for x in catalog["events"] if x["baseline"] == baseline and
              x["label"] == "ci-verified" and x.get("public_release")]
    if len(events) != 1 or not qualifies(events[0]):
        raise ValueError(f"Missing independently recorded public dependency baseline: {baseline}")
    return events[0]


def evidence_graph(event, catalog, ancestors=()):
    key = event["baseline"]
    if key in ancestors or len(ancestors) >= 64:
        raise ValueError(f"Cyclic or excessive external evidence closure: {key}")
    primary = catalog["baselines"][key]
    pins = event.get("dependency_baselines", {})
    if not isinstance(pins, dict) or set(pins) != crossing_edges(primary):
        raise ValueError(f"Incomplete or extra external evidence pins: {key}")
    graph = dict(primary)
    for name, baseline in pins.items():
        earlier = prior_public_event(catalog, baseline)
        if name not in earlier["packages"]:
            raise ValueError(f"External dependency not released under that baseline: {name}")
        imported = evidence_graph(earlier, catalog, (*ancestors, key))
        for n in closure(imported, name):
            merge_exact(graph, n, imported[n])
    return graph


def manifest_graph(manifest, catalog):
    primary = manifest["bottles"]
    pins = manifest.get("external_dependencies", {})
    if not isinstance(pins, dict) or set(pins) != crossing_edges(primary):
        raise ValueError("Incomplete or extra external manifest pins")
    graph = dict(primary)
    for name, pin in pins.items():
        event = prior_public_event(catalog, pin["release_baseline"])
        tag = pin["release_tag"]
        prefix = "https://github.com/sclsj/homebrew-12/releases/"
        if (name not in event["packages"] or
            not re.fullmatch(r"monterey-arm64-batch-[1-9][0-9]*", tag) or
            event["public_release"] != prefix + "tag/" + tag or
            not SHA.fullmatch(pin["release_manifest_sha256"]) or
            pin["release_manifest_sha256"] != event.get("release_manifest_sha256")):
            raise ValueError(f"Unpinned prior public manifest for {name}")
        imported = evidence_graph(event, catalog)
        row = imported[name]
        filename = f"{name}-{row['version']}.{TARGET}.bottle.tar.gz"
        if (any(pin[k] != row[k] for k in ("version", "sha256", "dependencies")) or
            pin["filename"] != filename or not SHA.fullmatch(pin["release_recipe_sha256"]) or
            pin["public_url"] != prefix + "download/" + tag + "/" + filename):
            raise ValueError(f"Prior public artifact pin differs: {name}")
        for n in closure(imported, name):
            merge_exact(graph, n, imported[n])
    return graph


def classify(manifest, catalog):
    if manifest.get("target") != TARGET or catalog.get("schema") != 1:
        raise ValueError("Wrong target or unknown catalog schema")
    graph = manifest_graph(manifest, catalog)
    matches = {name: [] for name in sorted(manifest["bottles"])}
    actual = {name: closure(graph, name) for name in matches}
    for event in catalog["events"]:
        if not qualifies(event):
            continue  # Incomplete checker coverage cannot grant an ABI label.
        baseline = evidence_graph(event, catalog)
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
