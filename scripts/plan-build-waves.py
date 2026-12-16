#!/usr/bin/env python3
"""Offline draft waves from exact reviewed inputs and measured Brew metadata."""
import argparse
import importlib.util
import json
import re
from collections import defaultdict
from pathlib import Path

s = importlib.util.spec_from_file_location("public", Path(__file__).with_name("cache-public-bottles.py"))
p = importlib.util.module_from_spec(s)
s.loader.exec_module(p)
require = p.require
PREFIX = "homebrew/core/"
META_FIELDS = ("dependencies", "recommended_dependencies", "build_dependencies", "optional_dependencies",
               "requirements", "uses_from_macos", "test_dependencies", "conflicts_with", "link_overwrite")


def name(value):
    n = value.removeprefix(PREFIX)
    require(p.NAME.fullmatch(n), f"Non-core or invalid formula reference: {value}")
    return n


def contents(files, lock):
    result = {}
    require(set(lock["input_sha256"]) == set(files), "Every input must be independently SHA-256 pinned")
    for k, file in files.items():
        raw = file.read_bytes()
        require(p.HEX.fullmatch(lock["input_sha256"][k]) and p.digest(raw) == lock["input_sha256"][k],
                f"Stale or different {k} bytes")
        result[k] = p.parse(raw)
    return result


def measured(inv, catalog, lock):
    rev = lock["core_revision"]
    require(p.REV.fullmatch(rev) and inv["schema"] == 1 and inv["core_revision"] == rev,
            "Unexpected pinned core inventory revision")
    items = inv["formulae"]
    paths = {x["formula"]: x["path"] for x in items}
    require(len(paths) == len(items) == inv["formula_count"] and all(p.NAME.fullmatch(n) and
            re.fullmatch(r"Formula/(?:[a-z0-9]+/)+" + re.escape(n) + r"\.rb", f)
            for n, f in paths.items()), "Malformed core inventory")
    require(catalog["schema"] == 1 and catalog["status"] == "measured-brew-info-catalog" and
            catalog["core_revision"] == rev and catalog["brew_sha"] == lock["brew_sha"] and
            p.REV.fullmatch(catalog["brew_sha"]) and catalog["measurement_run_id"] == lock["catalog_run_id"] and
            type(lock["catalog_run_id"]) is int and lock["catalog_run_id"] > 0 and
            catalog["invocation"] == {"command": "brew info --json=v2", "host_os": "macOS",
                "host_arch": "arm64", "fake_macos": "12.0", "deploy_target": "12.0",
                "no_install_from_api": True, "clean_pinned_checkouts": True},
            "Stale, static or wrong-target metadata catalog")
    full = {}
    aliases = defaultdict(set)
    for f in catalog["formulae"]:
        n = name(f["full_name"])
        require(n in paths and n not in full and n == f["name"] and f["tap"] == "homebrew/core" and
                f["tap_git_head"] == rev and f["ruby_source_path"] == paths[n] and
                isinstance(f["ruby_source_checksum"], dict) and
                p.HEX.fullmatch(f["ruby_source_checksum"]["sha256"]) and
                all(isinstance(f[k], list) for k in META_FIELDS) and
                type(f["revision"]) is int and f["revision"] >= 0 and
                type(f["disabled"]) is bool and type(f["deprecated"]) is bool,
                f"Invalid or duplicate measured formula row: {n}")
        full[n] = f
        for a in f["aliases"]:
            aliases[name(a)].add(n)
    def canonical(raw):
        n = name(raw)
        return n if n in paths or len(aliases[n]) != 1 else next(iter(aliases[n]))
    graph = {}
    for n, f in full.items():
        v = f["versions"]["stable"]
        version = (v + (f'_{f["revision"]}' if f["revision"] else "")) if isinstance(v, str) and p.VERSION.fullmatch(v) else None
        special = sorted(k for k in ("optional_dependencies", "requirements", "uses_from_macos",
            "test_dependencies", "conflicts_with", "link_overwrite") if f[k])
        if f.get("uses_from_macos_bounds") and any(f["uses_from_macos_bounds"]) and "uses_from_macos" not in special:
            special.append("uses_from_macos_bounds")
        if f["disabled"] or f["deprecated"]:
            special.append("disabled-or-deprecated")
        graph[n] = {"version": version, "recipe_sha256": f["ruby_source_checksum"]["sha256"], "target_dependencies": sorted(
            {canonical(x) for x in f["dependencies"] + f["recommended_dependencies"]}),
            "host_tools": sorted({canonical(x) for x in f["build_dependencies"]}), "manual_flags": special}
    return paths, graph


def state(evidence, quarantine):
    require(evidence["schema"] == quarantine["schema"] == 1 and isinstance(evidence["events"], list) and
            isinstance(quarantine["observations"], list), "Invalid release or quarantine evidence")
    refs = defaultdict(list)
    for event in evidence["events"]:
        if event["target"] != p.TARGET or event["label"] != "ci-verified" or not event.get("public_release"):
            continue
        baseline = event["baseline"]
        tag = event["public_release"].removeprefix(p.PAGE)
        pins = evidence["baselines"][baseline]
        require(event["public_release"] == p.PAGE + tag and p.TAG.fullmatch(tag) and
                p.HEX.fullmatch(event["release_manifest_sha256"]) and
                isinstance(pins, dict) and pins and set(event["packages"]) == set(pins) and
                len(event["packages"]) == len(pins), f"Invalid exact public release record: {baseline}")
        external = event.get("dependency_baselines", {})
        require(isinstance(external, dict) and all(d not in pins and p.NAME.fullmatch(d) and
                isinstance(b, str) and b in evidence["baselines"] for d, b in external.items()),
                f"Invalid external publication evidence reference: {baseline}")
        for n, q in pins.items():
            require(p.NAME.fullmatch(n) and p.VERSION.fullmatch(q["version"]) and p.HEX.fullmatch(q["sha256"]) and
                    isinstance(q["dependencies"], dict) and all(dep != n and p.NAME.fullmatch(dep) and
                    p.HEX.fullmatch(d) for dep, d in q["dependencies"].items()), f"Invalid release state: {n}")
            refs[n].append({"baseline": baseline, "tag": tag, "manifest_sha256": event["release_manifest_sha256"],
                            "version": q["version"], "sha256": q["sha256"], "dependencies": q["dependencies"],
                            "external_baselines": {d: external[d] for d in q["dependencies"] if d in external}})
    blocked = defaultdict(list)
    for q in quarantine["observations"]:
        if q["target"] != p.TARGET:
            continue
        require(p.NAME.fullmatch(q["formula"]) and p.VERSION.fullmatch(q["version"]) and
                q["state"].startswith("quarantined-") and p.REV.fullmatch(q["core_revision"]) and
                p.HEX.fullmatch(q["source_sha256"]), "Invalid exact quarantine observation")
        # Retain earlier quarantine observations for explicit re-review, never
        # silently carry success or cancel a quarantine because versions moved.
        blocked[q["formula"]].append({k: q[k] for k in ("version", "state", "core_revision", "source_sha256")})
    legacy = set(evidence["baselines"].get("public-pilot", {}))
    return refs, blocked, legacy


def topo(nodes, deps):
    active = {n: set(deps[n]) & nodes for n in nodes}
    reverse = defaultdict(set)
    for n, needs in active.items():
        for d in needs:
            reverse[d].add(n)
    ready = sorted(n for n, needs in active.items() if not needs)
    layers = []
    while ready:
        layers.append(ready)
        next_ready = set()
        for n in ready:
            del active[n]
            for follower in reverse[n]:
                active[follower].remove(n)
                if not active[follower]:
                    next_ready.add(follower)
        ready = sorted(next_ready)
    return layers, set(active)


def release_inputs(draft):
    # Planning references only. Original artifact and stage admissibility remain unproven.
    refs = draft["requires_independent_release_and_original_stage_validation"].values()
    return ({(r["baseline"], r["tag"], r["manifest_sha256"]) for r in refs},
            {r["sha256"] for r in refs})


def pack_ready(order, drafts, group_size, *, affinity=False):
    groups = []
    for n in order:
        row = drafts[n]
        targets, tooling = set(row["target_closure"]), set(row["host_closure"])
        manifests, blobs = release_inputs(row)
        eligible = [g for g in groups if len(g["jobs"]) < group_size and
                    not (targets & g["host"] or tooling & g["target"])]
        if eligible:
            g = max(eligible, key=lambda v: (len(manifests & v["manifests"]),
                                             len(blobs & v["blobs"]))) if affinity else eligible[0]
        else:
            g = {"jobs": [], "target": set(), "host": set(), "manifests": set(), "blobs": set()}
            groups.append(g)
        g["jobs"].append(n)
        g["target"].update(targets)
        g["host"].update(tooling)
        g["manifests"].update(manifests)
        g["blobs"].update(blobs)
    return groups


def grouping_cost(groups):
    return (len(groups), sum(len(g["manifests"]) for g in groups), sum(len(g["blobs"]) for g in groups))


def preferred_groups(order, drafts, group_size, enabled):
    baseline = pack_ready(order, drafts, group_size)
    before = grouping_cost(baseline)
    if not enabled or len(baseline) < 2:
        return baseline, before, before
    priority = {n: k for k, n in enumerate(order)}
    signatures = {n: tuple(tuple(sorted(items)) for items in release_inputs(drafts[n])) for n in order}
    counts = defaultdict(int)
    for signature in signatures.values():
        counts[signature] += 1
    clustered = sorted(order, key=lambda n: (-bool(signatures[n][0]), -counts[signatures[n]],
                                              signatures[n], priority[n]))
    alternative = pack_ready(clustered, drafts, group_size, affinity=True)
    after = grouping_cost(alternative)
    # Never add runners, increase either preparation count, or reorder for an unproven tie.
    if all(a <= b for a, b in zip(after, before)) and after[1:] != before[1:]:
        return alternative, before, after
    return baseline, before, before


def plan(lock, inv, catalog, evidence, quarantine, shortlist=None):
    require(lock["schema"] == 1 and lock["target"] == p.TARGET and lock["mode"] == "offline-reviewed-build-waves-v1",
            "Unexpected planning lock")
    affinity = lock.get("group_by_exact_release_references", False)
    require(type(affinity) is bool, "Exact release-reference grouping must be explicitly Boolean")
    group_size, concurrency = lock["max_group_size"], lock["max_parallel_groups"]
    require(type(group_size) is int and 1 <= group_size <= 12 and
            type(concurrency) is int and 1 <= concurrency <= 12, "Use wave/group bounds between one and twelve")
    paths, graph = measured(inv, catalog, lock)
    release, quarantine, legacy = state(evidence, quarantine)
    roots = lock["roots"]
    require(isinstance(roots, list) and roots and len(set(roots)) == len(roots) and set(roots) <= paths.keys(),
            "Requested roots must be exact inventory names")
    order_hints = set()
    if shortlist is not None:
        require(shortlist["schema"] == 1 and shortlist["core_revision"] == lock["core_revision"] and
                shortlist["status"] == "static-shortlist-only", "Stale or invalid lexical hints")
        order_hints = {item["formula"] for batch in shortlist["review_batches"] for item in batch} & paths.keys()
    hosts = lock["reviewed_host_closures"]
    for host, names in hosts.items():
        require(p.NAME.fullmatch(host) and isinstance(names, list) and host in names and
                len(names) == len(set(names)) and all(p.NAME.fullmatch(n) for n in names),
                "Invalid explicit host-role closure")
    deps = {n: set(g["target_dependencies"]) for n, g in graph.items()}
    reachable, todo = set(), list(roots)
    while todo:
        n = todo.pop()
        if n not in reachable:
            reachable.add(n)
            todo.extend(deps.get(n, set()))
    layers, cyclic = topo(reachable & graph.keys(), deps)
    info, refs = {}, {}
    for n in sorted(reachable):
        if n in quarantine:
            info[n] = {"category": "quarantine-review", "observations": quarantine[n]}
        elif n not in graph:
            info[n] = {"category": "missing-measured-metadata" if n in paths else "missing-inventory-dependency"}
        elif n in cyclic:
            info[n] = {"category": "cycle-or-cycle-dependant", "edges": sorted(deps[n])}
        elif not graph[n]["version"]:
            info[n] = {"category": "no-measured-stable-version"}
        elif release[n]:
            exact = [q for q in release[n] if q["version"] == graph[n]["version"]
                     and q["dependencies"].keys() == deps[n]]
            if len(exact) == 1:
                refs[n] = exact[0]
            else:
                info[n] = {"category": "stale-or-ambiguous-existing-release-record", "records": release[n]}
        elif n in legacy:
            info[n] = {"category": "legacy-release-record-review"}
        elif graph[n]["manual_flags"]:
            info[n] = {"category": "advanced-requirement-review", "flags": graph[n]["manual_flags"]}
        elif set(graph[n]["host_tools"]) - hosts.keys():
            info[n] = {"category": "unreviewed-host-tool-closure",
                       "tools": sorted(set(graph[n]["host_tools"]) - hosts.keys())}
    drafts = {}
    phases = []
    affinity_totals = [[0, 0, 0], [0, 0, 0]]
    improved_layers = 0
    for layer in layers:
        ready = []
        for n in layer:
            if n in info:
                continue
            row = graph[n]
            edges = deps[n]
            unresolved = sorted(d for d in edges if d in info and info[d]["category"] != "recorded-exact-release-reference")
            if unresolved:
                info[n] = {"category": "unresolved-required-dependency", "dependencies": unresolved}
                continue
            if n in refs:
                ref = refs[n]
                if any(d not in refs or d not in info or info[d]["category"] != "recorded-exact-release-reference"
                       or refs[d]["sha256"] != ref["dependencies"][d] or
                       (refs[d]["baseline"] != ref["baseline"] and
                        (ref["external_baselines"].get(d) != refs[d]["baseline"] or
                         int(refs[d]["tag"].rsplit("-", 1)[1]) >= int(ref["tag"].rsplit("-", 1)[1])))
                       for d in edges):
                    info[n] = {"category": "stale-recorded-runtime-closure", "record": ref}
                else:
                    info[n] = {"category": "recorded-exact-release-reference", "record": ref}
                continue
            closure = {n} | edges
            for d in edges:
                if d in drafts:
                    closure.update(drafts[d]["target_closure"])
                if d in refs:
                    closure.update(refs[d]["dependencies"].keys())
                    todo = list(refs[d]["dependencies"])
                    while todo:
                        k = todo.pop()
                        extra = refs[k]["dependencies"].keys() - closure
                        closure.update(extra)
                        todo.extend(extra)
            host_set = set().union(*(set(hosts[h]) for h in row["host_tools"]))
            if host_set & closure:
                info[n] = {"category": "host-target-role-collision", "formulas": sorted(host_set & closure)}
                continue
            prior = sorted(d for d in edges if d in drafts)
            drafts[n] = {**row, "formula": n, "path": paths[n], "target_closure": sorted(closure),
                         "host_closure": sorted(host_set), "requires_prior_draft_success_and_exact_artifacts": prior,
                         "requires_independent_release_and_original_stage_validation":
                             {d: refs[d] for d in sorted(closure & refs.keys())}}
            ready.append(n)
        # Independent groups are disposable runners, never background jobs
        # sharing one Homebrew. Partition incompatible roles before grouping.
        order = sorted(ready, key=lambda k: (k not in order_hints, k))
        groups, original_cost, new_cost = preferred_groups(order, drafts, group_size, affinity)
        if affinity:
            for total, row in zip(affinity_totals, (original_cost, new_cost)):
                for i, n in enumerate(row):
                    total[i] += n
            improved_layers += int(original_cost != new_cost)
        phases.extend([[{"formulas": g["jobs"]} for g in groups[i:i+concurrency]]
                       for i in range(0, len(groups), concurrency)])
    compact = [{"wave": w, "groups": phase}
               for w, phase in enumerate(phases, 1)]
    output = {"schema": 1, "status": "offline-draft-only-live-resolution-and-review-required",
            "core_revision": lock["core_revision"], "target": p.TARGET, "roots": sorted(roots),
            "source_candidates": drafts, "resolved_input_states": info, "waves": compact,
            "unmeasured_inventory_count": len(paths.keys() - graph.keys()),
            "build_or_release_authorized": False, "monterey_abi_verified": False, "native_runtime_verified": False}
    if affinity:
        keys = ("groups", "recorded_manifest_references_per_group_total", "recorded_bottle_references_per_group_total")
        output["release_reference_grouping"] = {
            "status": "draft-affinity-only-not-stage-admission",
            "improved_topological_layers": improved_layers,
            "first_fit": dict(zip(keys, affinity_totals[0])),
            "chosen": dict(zip(keys, affinity_totals[1])),
            "independent_original_stage_validation_required": True,
            "cache_reuse_admitted": False,
        }
    return output


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for k in ("lock", "inventory", "catalog", "evidence", "quarantine"):
        cli.add_argument("--" + k, type=Path, required=True)
    cli.add_argument("--shortlist", type=Path)
    a = cli.parse_args()
    try:
        lock = p.parse(a.lock.read_bytes())
        supplied = {k: getattr(a, k) for k in ("inventory", "catalog", "evidence", "quarantine", "shortlist")
                    if getattr(a, k) is not None}
        print(json.dumps(plan(lock, **{"inv" if k == "inventory" else k: v
                   for k, v in contents(supplied, lock).items()}), indent=2, sort_keys=True))
    except (AttributeError, KeyError, OSError, TypeError, ValueError) as e:
        cli.exit(1, f"Build-wave plan refused: {e}\n")
