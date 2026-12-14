#!/usr/bin/env python3
"""Plan target runtime builds from a pinned brew info --json=v2 snapshot.

Build-only tools are listed as host candidates, not treated as verified host
tools. Requirements, optional deps and role collisions need explicit review.
Unknown runtime formulas are blockers, never silently dropped.
"""
import argparse
import json
from collections import defaultdict
from pathlib import Path

def plan(data, roots):
    formulas = {}
    aliases = {}
    for f in data["formulae"]:
        name = f["full_name"]
        if name.startswith("homebrew/core/"):
            name = name.removeprefix("homebrew/core/")
        if name in formulas:
            raise ValueError(f"Duplicate formula {name}")
        formulas[name] = f
        for alias in [f["name"], *f.get("aliases", [])]:
            aliases.setdefault(alias, set()).add(name)

    def canonical(name):
        name = name.removeprefix("homebrew/core/")
        if name in formulas:
            return name
        matches = aliases.get(name, set())
        return next(iter(matches)) if len(matches) == 1 else name

    graph = {}
    missing = set()
    hosts = {}
    review = {}
    todo = list(map(canonical, roots))
    while todo:
        name = todo.pop()
        if name in graph or name in missing:
            continue
        f = formulas.get(name)
        if f is None:
            missing.add(name)
            continue
        deps = {canonical(d) for d in f.get("dependencies", []) + f.get("recommended_dependencies", [])}
        graph[name] = deps
        hosts[name] = sorted({canonical(d) for d in f.get("build_dependencies", [])})
        special = {key: f[key] for key in ("requirements", "optional_dependencies", "uses_from_macos") if f.get(key)}
        if special:
            review[name] = special
        todo.extend(deps)

    # Iterative dependency-first Kahn scheduling. Remaining nodes include
    # actual cycles and their downstream dependents, which must be resolved.
    pending = {name: set(deps) for name, deps in graph.items()}
    reverse = defaultdict(set)
    for name, deps in pending.items():
        for d in deps:
            reverse[d].add(name)
    layers = []
    ready = sorted(n for n, deps in pending.items() if not deps)
    while ready:
        layers.append(ready)
        next_ready = set()
        for name in ready:
            del pending[name]
            for dependent in reverse[name]:
                if dependent in pending:
                    pending[dependent].discard(name)
                    if not pending[dependent]:
                        next_ready.add(dependent)
        ready = sorted(next_ready)

    host_tools = set(d for deps in hosts.values() for d in deps)
    return {
        "roots": sorted(set(map(canonical, roots))),
        "target_count": len(graph),
        "target_dependencies": {n: sorted(d) for n, d in sorted(graph.items())},
        "layers": layers,
        "host_tool_candidates": sorted(host_tools),
        "host_tools_by_target": hosts,
        "dual_role_candidates": sorted(host_tools & graph.keys()),
        "missing_runtime_metadata": sorted(missing),
        "blocked_by_cycles_or_missing_metadata": {n: sorted(d) for n, d in sorted(pending.items())},
        "manual_review": review,
        "note": "Planning only. Metadata is conditional on the brew invocation OS and architecture; verify requirements, SDK, actual linkage, recipe compatibility and artifacts before scheduling builds.",
    }

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("metadata", type=Path)
    p.add_argument("roots", nargs="+")
    args = p.parse_args()
    result = plan(json.loads(args.metadata.read_text()), args.roots)
    print(json.dumps(result, indent=2, sort_keys=True))
    if result["missing_runtime_metadata"] or result["blocked_by_cycles_or_missing_metadata"]:
        raise SystemExit(2)
