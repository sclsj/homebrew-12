#!/usr/bin/env python3
"""Revalidate one raw sealed matrix group and package under a fresh CI run."""
import argparse
import importlib.util
import json
import os
import re
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path


def load(name):
    s = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + ".py"))
    m = importlib.util.module_from_spec(s)
    s.loader.exec_module(m)
    return m


matrix = load("review-cohort-matrix")
strict = load("verified-cohort-staging")
resolver = load("resolve-reviewed-cohort")
exporter = load("export-leaf-batch")
p = strict.public
require = p.require
WORKFLOW = ".github/workflows/monterey-reviewed-source-cohort-matrix.yml"
IDENTITY = "matrix-source-build-identity.json"
SEALED = "matrix-verified-evidence.json"
PASSED = "isolated-source-cohort-build-and-export-checks-passed-not-publishable"
REPORTS = {"plan.json", "execution.json", IDENTITY, SEALED, "target-metadata.json"}
LOGS = {"ambient-gettext.txt", "execute.log", "matrix-export-check.log", "resolve-errors.log",
        "host-config.txt", "host-tools.txt", "host-tool-versions.txt", "system-m4.txt"}


def read(path):
    return p.parse(path.read_bytes())


def verify_review(pin):
    require(set(pin) == {"schema", "mode", "group", "matrix_run_id", "run_attempt", "workflow_head",
                         "artifact_id", "artifact_sha256", "matrix_sha256", "group_lock_sha256"}
            and pin["schema"] == 1 and pin["mode"] == "exact-successful-matrix-group-postflight-v1"
            and matrix.GROUP.fullmatch(pin["group"]) and
            all(type(pin[k]) is int and pin[k] > 0 for k in ("matrix_run_id", "artifact_id", "run_attempt")) and
            p.REV.fullmatch(pin["workflow_head"]) and
            all(p.HEX.fullmatch(pin[k]) for k in ("artifact_sha256", "matrix_sha256", "group_lock_sha256")),
            "Invalid exact matrix postflight review")


def verify_origin(archive, run, artifact, pin):
    group, rid, attempt = (pin[k] for k in ("group", "matrix_run_id", "run_attempt"))
    name = f"monterey-matrix-source-evidence-NOT-PUBLISHABLE-{group}-{rid}-{attempt}"
    strict.verified_run(run, artifact, {"run_id": rid}, pin["artifact_id"], pin["artifact_sha256"], pin["workflow_head"])
    require(run["path"] == WORKFLOW and run["run_attempt"] == attempt and
            isinstance(run["head_branch"], str) and (run["head_branch"] == "dot/monterey-rollback" or
              run["head_branch"].startswith("dot/monterey-cohort-")) and
            artifact["name"] == name and artifact["expired"] is False,
            "Wrong completed matrix workflow attempt or named group artifact")
    require(archive.is_file() and not archive.is_symlink() and 0 < archive.stat().st_size <= strict.ARCHIVE_LIMIT and
            p.hash_file(archive) == pin["artifact_sha256"], "Exact named matrix artifact ZIP hash mismatch")


def review_group(pin, build_checkout, core):
    head = matrix.git(build_checkout, "rev-parse", "HEAD").decode().strip()
    require(head == pin["workflow_head"], "Wrong matrix build checkout")
    group_id = pin["group"]
    groups, msha = matrix.load(build_checkout)
    group = groups[group_id]
    require(msha == pin["matrix_sha256"] and group["sha256"] == pin["group_lock_sha256"],
            "Matrix or group lock fingerprint changed")
    lock = p.parse(matrix.exact_file(build_checkout, group["lock"]))
    require(matrix.git(core, "rev-parse", "HEAD").decode().strip() == matrix.CORE,
            "Wrong original core checkout")
    resolver.verify_lock(lock, core, matrix.CORE)
    for n, row in lock["formulas"].items():
        file = row["path"]
        tree = matrix.git(core, "ls-tree", matrix.CORE, "--", file).decode().strip()
        require(re.fullmatch(r"100644 blob [a-f0-9]{40}\t" + re.escape(file), tree) and
                p.digest(matrix.git(core, "show", f"{matrix.CORE}:{file}")) == row["sha256"],
                f"Wrong original pinned Git recipe: {n}")
    expected = matrix.fingerprint(groups, group_id, msha, pin["matrix_run_id"], pin["run_attempt"], head)
    return expected, lock


def recover(z, batch, recipes):
    entries = strict.checked_members(z)
    actual = {n: m for n, m in entries.items() if not m.is_dir()}
    require(actual, "Empty original matrix artifact")
    prefixed = all(n.startswith("results/") for n in actual)
    if prefixed:
        actual = {n[len("results/"):]: v for n, v in actual.items()}
    require(all("/" not in n for n in actual), "Unknown mixed or nested matrix artifact paths")
    needed = set(REPORTS)
    archives = set()
    for n, row in recipes.items():
        stem = f'{n}--{row["version"]}.{p.TARGET}.bottle'
        archives.add(stem + ".tar.gz")
        needed.update({n + "-source-audit.json", n + "-poured-audit.json", stem + ".json"})
    needed.update(archives)
    require(needed <= actual.keys() <= needed | LOGS,
            "Missing sealed original files or unexpected matrix sibling/archive members")
    batch.mkdir()
    for n in sorted(needed):
        member = actual[n]
        if n in archives:
            require(0 < member.file_size <= p.MAX_BLOB, "Invalid original bottle ZIP member: " + n)
            with z.open(member) as f, (batch / n).open("xb") as out:
                shutil.copyfileobj(f, out)
            require((batch / n).stat().st_size == member.file_size, "Incomplete original bottle: " + n)
        else:
            (batch / n).write_bytes(strict.read_small(z, entries, member.filename))


def verify_payload(batch, expected, lock):
    plan, executed = read(batch / "plan.json"), read(batch / "execution.json")
    marker, sealed = read(batch / IDENTITY), read(batch / SEALED)
    identity = {k: v for k, v in sealed.items() if k not in {"plan_sha256", "execution_sha256", "bottles"}}
    require(marker == expected and identity == {**expected, "status": PASSED},
            "Matrix group marker/seal differs (or belongs to a sibling or another attempt)")
    require(p.hash_file(batch / "plan.json") == sealed["plan_sha256"] and
            p.hash_file(batch / "execution.json") == sealed["execution_sha256"],
            "Sealed DAG or execution hash mismatch")
    # Replay the existing resolver against the archived actual Brew metadata.
    # This is pure graph/classification; do not invoke Brew from postflight.
    meta = read(batch / "target-metadata.json")
    graph = resolver.resolver.planner.plan(meta, lock["roots"])
    approved, host = matrix.source_cohort(lock)
    equivalent = resolver.resolver.classify(meta, graph, lock, matrix.CORE, approved, host)
    resolver.verify_plan(lock, equivalent)
    require(equivalent == plan and executed.keys() == approved == sealed["bottles"].keys(),
            "Archived Brew metadata, locked dependency graph, or exact job set differs")
    exporter.verified_runtime_graph(plan["jobs"], executed, allow_dependency_closed=True)
    for n, row in sealed["bottles"].items():
        e = executed[n]
        require(set(e) == {"action", "version", "sha256", "dependencies"} and
                set(row) == {"archive_sha256", "original_metadata_sha256", "version"} and
                e["version"] == row["version"] == lock["formulas"][n]["version"] and
                e["sha256"] == row["archive_sha256"] and p.HEX.fullmatch(row["archive_sha256"]) and
                p.HEX.fullmatch(row["original_metadata_sha256"]), "Wrong sealed execution identity: " + n)
        stem = f'{n}--{e["version"]}.{p.TARGET}.bottle'
        require(p.hash_file(batch / (stem + ".tar.gz")) == row["archive_sha256"], "Original bottle checksum differs: " + n)
        strict.verify_original_metadata((batch / (stem + ".json")).read_bytes(), n,
                                        {**e, "metadata_sha256": row["original_metadata_sha256"]})
        for phase in ("source", "poured"):
            audited = read(batch / f"{n}-{phase}-audit.json")
            require(audited["formula"] == n and audited["files"] and not audited["errors"],
                    "Missing successful exact per-keg audit: " + n + " " + phase)
    return sealed


def export(a):
    pin = read(a.review)
    verify_review(pin)
    require(type(a.run_id) is int and a.run_id > pin["matrix_run_id"], "Need a separate later postflight run ID")
    if os.environ.get("GITHUB_ACTIONS") == "true":
        require(str(a.run_id) == os.environ.get("GITHUB_RUN_ID"), "Use the postflight workflow's own exact run ID")
    verify_origin(a.archive, read(a.run), read(a.artifact), pin)
    expected, lock = review_group(pin, a.build_checkout, a.core)
    require(a.output.parent.is_dir() and not a.output.exists() and not a.output.is_symlink(),
            "Use an absent local postflight output")
    with tempfile.TemporaryDirectory(dir=a.output.parent) as d:
        temp = Path(d)
        batch = temp / "original"
        with zipfile.ZipFile(a.archive) as z:
            recover(z, batch, lock["formulas"])
        sealed = verify_payload(batch, expected, lock)
        out = temp / "postflight"
        out.mkdir()
        m = exporter.package(batch, a.core, out / "release-layout", a.run_id, allow_dependency_closed=True)
        require(m["run_id"] == a.run_id and set(m["bottles"]) == set(sealed["bottles"]) and
                all(row["sha256"] == sealed["bottles"][n]["archive_sha256"] and
                    row["source_recipe_sha256"] == lock["formulas"][n]["sha256"] for n, row in m["bottles"].items()),
                "Exporter changed source, scope, origin or reviewed binary bytes")
        provenance = {"schema": 1, "status": "matrix-postflight-ci-candidate-only", "upstream": pin,
                      "postflight_run_id": a.run_id, "group_seal_sha256": p.hash_file(batch / SEALED),
                      "candidate_manifest_sha256": p.hash_file(out / "release-layout/assets/manifest.json"),
                      "release_admitted": False, "monterey_abi_verified": False, "native_runtime_verified": False}
        (out / "matrix-postflight-provenance.json").write_text(json.dumps(provenance, sort_keys=True, indent=2) + "\n")
        os.rename(out, a.output)
    return provenance


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for k in ("review", "archive", "run", "artifact", "build-checkout", "core", "output"):
        cli.add_argument("--" + k, type=Path, required=True)
    cli.add_argument("--run-id", type=int, required=True)
    try:
        print(json.dumps(export(cli.parse_args()), indent=2, sort_keys=True))
    except (AttributeError, KeyError, OSError, TypeError, ValueError, zipfile.BadZipFile, subprocess.CalledProcessError) as e:
        cli.exit(1, f"Matrix postflight refused: {e}\n")
