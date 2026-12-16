#!/usr/bin/env python3
"""Project exact private catalogue evidence into a bounded public metadata schema."""
import argparse
import importlib.util
import json
import re
import subprocess
import zipfile
from pathlib import Path


def load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + ".py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


strict = load("verified-cohort-staging")
collector = load("collect-hosted-brew-catalog")
p = strict.public
require = p.require
RUN, ATTEMPT, ARTIFACT, SIZE = 49849142414, 1, 17023593126, 103997
HEAD = "6bbed7e258e92dfa6c00b03f1fe7a1ac9fd7f673"
SHA = "6850b12c3779059de9c3037c5df4faf5a7aff5a8f15d5fed04524d972e2b2d20"
CORE = "a3533922a798949706845bbaf0a03f642ef1f7da"
WORKFLOW = ".github/workflows/monterey-measured-brew-catalog.yml"
ARTIFACT_NAME = "measured-monterey-target-brew-catalog-not-build-proof"
ROOTS = ("python@3.12", "sqlite", "readline", "openssl@3", "ca-certificates", "mpdecimal", "pkgconf", "xz")
PINS = (
    ("Formula/p/python@3.12.rb", "482837fc7acd1c90574c3da36029feeeacade618aeb1fe684cf9505ef94c38c8"),
    ("Formula/s/sqlite.rb", "b63ab8a1baec3db7da45b1854b017f2aec37ba9735200815ad423cae7a3846b7"),
    ("Formula/r/readline.rb", "acc766d0e99685a772b79a4400bf7d0021fb019720080635c111d57b4cbef47b"),
    ("Formula/o/openssl@3.rb", "93fbd6f6ff672ac6f0bcbdf8877273f7964a854cd24512002ddb5c4d87745bc6"),
    ("Formula/c/ca-certificates.rb", "6b5650a4921f053ea7ed595a72ba5b51c3de3988f412086909e246db9535051e"),
    ("Formula/m/mpdecimal.rb", "1cd4d8e1c2961504b43468530b4ec7afc258fc7cf5d6eb84fd424304e1d23536"),
    ("Formula/p/pkgconf.rb", "388d976e852f07940603bd0a51684d93935d3bff8b5c87a1f6dd50ac37efb1d0"),
    ("Formula/x/xz.rb", "42f5b21ff379f26510e455616f6aa362dc6b4cbf49ed67c5945534b6d6bf976d"),
)
RECIPES = {n: {"path": path, "sha256": sha} for n, (path, sha) in zip(ROOTS, PINS)}
DOCUMENTS = {"catalog", "inventory", "evidence", "quarantine"}
RAW = {"metadata-measured": "measured", "measured-disabled-or-deprecated": "disabled",
       "measured-no-stable-version": "no-stable"}
FAILURES = {"metadata-invocation-timeout": "timeout", "metadata-invocation-failed": "failed",
            "unsupported-or-invalid-metadata": "unsupported"}
VERSION = re.compile(r"[0-9][0-9A-Za-z._+_-]{0,23}\Z")
LABEL = re.compile(r"[a-z0-9][a-z0-9+_.@-]{0,29}\Z")
PUBLIC = re.compile(r"[a-zA-Z0-9@_.=:+,/ -]+\Z")
MAX_LABEL = 235


def read(path):
    require(path.is_file() and not path.is_symlink() and 0 < path.stat().st_size <= p.MAX_MANIFEST,
            "Expected bounded independent API evidence")
    return p.parse(path.read_bytes())


def origin(run, art, archive):
    strict.verified_run(run, art, {"run_id": RUN}, ARTIFACT, SHA, HEAD)
    require(run["path"] == WORKFLOW and run["head_branch"] == "dot/monterey-rollback" and
            run["run_attempt"] == ATTEMPT and run["event"] == "push" and
            art["name"] == ARTIFACT_NAME and art["expired"] is False and art["size_in_bytes"] == SIZE and
            archive.is_file() and not archive.is_symlink() and archive.stat().st_size == SIZE and
            p.hash_file(archive) == SHA, "Expected only the exact independently reviewed successful catalog ZIP")


def git(repo, *args):
    return subprocess.check_output(["git", "--no-replace-objects", "-C", str(repo), *args], stderr=subprocess.DEVNULL)


def pinned_context(col_repo, core):
    require(git(col_repo, "rev-parse", "HEAD").decode().strip() == HEAD and
            git(core, "rev-parse", "HEAD").decode().strip() == CORE, "Wrong original collector checkout or core revision")
    lock = p.parse(git(col_repo, "show", f"{HEAD}:locks/monterey-catalog-sample.json"))
    require(lock == {"schema": 1, "target": p.TARGET, "mode": collector.MODE, "core_repo": collector.CORE,
                     "core_revision": CORE, "brew_sha": collector.BREW, "brew_version": collector.VERSION,
                     "roots": list(ROOTS), "recipes": RECIPES},
            "Exact original reviewed measurement lock differs")
    for n, r in RECIPES.items():
        path = r["path"]
        tree = git(core, "ls-tree", CORE, "--", path).decode().strip()
        require(re.fullmatch(r"100644 blob [a-f0-9]{40}\t" + re.escape(path), tree) and
                p.digest(git(core, "show", f"{CORE}:{path}")) == r["sha256"], "Original reviewed recipe bytes differ")
    hashes = {k: p.digest(git(col_repo, "show", f"{HEAD}:{path}")) for k, path in {
        "evidence": "evidence/monterey-compatibility.json", "quarantine": "evidence/monterey-quarantine.json"}.items()}
    return collector.inventory.inventory(core, CORE), hashes


def actual_catalog(archive, inv, context):
    with zipfile.ZipFile(archive) as z:
        entries = strict.checked_members(z)
        files = {n: info for n, info in entries.items() if not info.is_dir()}
        if all(n.startswith("measured-brew-catalog/") for n in files):
            files = {n.removeprefix("measured-brew-catalog/"): info for n, info in files.items()}
        required = {n + ".json" for n in DOCUMENTS} | {"input-sha256.json"}
        allowed = required | {f"measurements/{n}.{s}" for n in ROOTS for s in ("stderr.txt", "brew-info.json")}
        require(required <= files.keys() <= allowed, "Unsupported or missing exact original ZIP member")
        def raw(n):
            return strict.read_small(z, entries, files[n].filename)
        summary = p.parse(raw("input-sha256.json"))
        require(set(summary) == DOCUMENTS, "Input hash publication changed scope")
        for k in DOCUMENTS:
            require(summary[k] == p.digest(raw(k + ".json")) and
                    (k not in context or summary[k] == context[k]), "Pinned catalog/inventory/evidence/quarantine changed")
        require(p.parse(raw("inventory.json")) == inv, "Full inventory differs from original pinned core Git tree")
        for k in ("evidence", "quarantine"):
            require(p.parse(raw(k + ".json"))["schema"] == 1, "Unsupported measurement evidence schema")
        cat = p.parse(raw("catalog.json"))
        stable = {k: v for k, v in cat.items() if k not in {"outcomes", "formulae"}}
        require(stable == {"schema": 1, "status": "measured-brew-info-catalog", "target": p.TARGET,
                "invocation": collector.INVOCATION, "core_revision": CORE, "brew_sha": collector.BREW,
                "brew_version": collector.VERSION, "measurement_run_id": RUN, "collector_commit": HEAD,
                "measurement_scope": "metadata only; no install/build/test/compatibility conclusion",
                "requested": list(ROOTS)}, "Measured catalog identity or invocation changed")
        outcomes, measured = cat["outcomes"], cat["formulae"]
        require(set(outcomes) == set(ROOTS) and isinstance(measured, list) and
                len({f["name"] for f in measured}) == len(measured) and
                {f["name"] for f in measured} <= set(ROOTS), "Wrong measured formula coverage")
        rows = {f["name"]: f for f in measured}
        for n in ROOTS:
            result = outcomes[n]
            state = result["state"]
            raw_row, stderr = f"measurements/{n}.brew-info.json", f"measurements/{n}.stderr.txt"
            if state in RAW:
                expected = {"state": state}
                require(n in rows and stderr in files and files[stderr].file_size <= 32_000 and
                        raw_row in files and rows[n] == collector.archive_payload(raw(raw_row), n, RECIPES[n], CORE),
                        "Raw measured row does not equal catalog metadata")
                f = rows[n]
                if f["disabled"] or f["deprecated"]:
                    actual = "measured-disabled-or-deprecated"
                elif not f["versions"]["stable"]:
                    actual = "measured-no-stable-version"
                else:
                    actual = "metadata-measured"
                require(state == actual, "Measured row state mismatch")
            elif state == "metadata-invocation-timeout":
                expected = {"state": state, "limit_seconds": 45}
                require(n not in rows and raw_row not in files and stderr not in files,
                        "Timeout presented as measured metadata")
            elif state in {"metadata-invocation-failed", "unsupported-or-invalid-metadata"}:
                require(n not in rows and raw_row not in files and stderr in files and
                        files[stderr].file_size <= 32_000, "Failed metadata invocation presented as measured")
                if state == "metadata-invocation-failed":
                    require(type(result["exit"]) is int and result["exit"] != 0, "Invalid failed metadata exit status")
                    expected = {"state": state, "exit": result["exit"]}
                else:
                    require(isinstance(result.get("reason"), str) and len(result["reason"]) <= 500,
                            "Invalid recorded unsupported outcome")
                    expected = {"state": state, "reason": result["reason"]}
            else:
                raise ValueError("Unknown recorded metadata state")
            require(result == expected, "Outcome fields differ from measurement contract")
        return rows, {n: v["state"] for n, v in outcomes.items()}


def bounded(tokens, budget):
    if not tokens:
        return "-"
    for count in range(len(tokens), -1, -1):
        skipped = len(tokens) - count
        piece = ",".join(tokens[:count])
        if skipped:
            piece += ("," if piece else "") + f"+{skipped}"
        if len(piece) <= budget:
            return piece
    raise ValueError("Public metadata exceeded its exact field budget")


def public_jobs(rows, states, inventory):
    output = []
    aliases = {}
    for n, f in rows.items():
        for alias in f["aliases"]:
            alias = alias.removeprefix("homebrew/core/")
            aliases.setdefault(alias, set()).add(n)
    def classify_ref(value):
        n = value.removeprefix("homebrew/core/")
        require(p.NAME.fullmatch(n), "Unexpected non-core dependency token")
        if n not in inventory and len(aliases.get(n, set())) == 1:
            return next(iter(aliases[n]))
        return n
    def deps(n, *keys):
        f = rows.get(n)
        return sorted({classify_ref(d) for k in keys for d in f[k]}) if f else []
    def issue(n):
        if n not in inventory:
            return "absent"
        if n not in states:
            return "unmeasured"
        if states[n] in FAILURES:
            return FAILURES[states[n]]
        if states[n] != "metadata-measured":
            return RAW[states[n]]
        return None
    def disclose(names):
        # Publish only bounded recognized public inventory names, never
        # unknown token text. The count makes truncation explicit.
        return [n for n in names if n in inventory and LABEL.fullmatch(n)] + (
            ["other:" + str(sum(n not in inventory or not LABEL.fullmatch(n) for n in names))]
            if any(n not in inventory or not LABEL.fullmatch(n) for n in names) else [])
    for n in ROOTS:
        runtime = deps(n, "dependencies", "recommended_dependencies")
        build = deps(n, "build_dependencies")
        test = deps(n, "test_dependencies")
        flags = [short for key, short in (("uses_from_macos", "system"), ("requirements", "req"),
            ("optional_dependencies", "opt"), ("conflicts_with", "conflict"), ("link_overwrite", "overwrite"))
            if rows.get(n, {}).get(key)]
        missing, done, active, cycles = set(), set(), set(), set()
        def visit(child):
            if child in active:
                cycles.add(child)
                return
            if child in done:
                return
            why = issue(child)
            if why:
                missing.add("r" + "-" + why + ":" + (child if child in inventory and LABEL.fullmatch(child) else "other"))
                return
            active.add(child)
            for d in deps(child, "dependencies", "recommended_dependencies"):
                visit(d)
            active.remove(child)
            done.add(child)
        for child in runtime:
            visit(child)
        for role, values in (("b", build), ("t", test)):
            for child in values:
                why = issue(child)
                if why:
                    missing.add(role + "-" + why + ":" + (child if child in inventory and LABEL.fullmatch(child) else "other"))
        missing.update("cycle:" + child for child in cycles if child in inventory and LABEL.fullmatch(child))
        v = rows.get(n, {}).get("versions", {}).get("stable")
        rev = rows.get(n, {}).get("revision", 0)
        version = f"{v}_{rev}" if v and rev else v
        v = version if isinstance(version, str) and VERSION.fullmatch(version) else "-"
        state = (RAW | FAILURES)[states[n]]
        name = (f"Catalog {n} {state} v={v} r={bounded(disclose(runtime), 45)} b={bounded(disclose(build), 28)} "
                f"t={bounded(disclose(test), 17)} missing={bounded(sorted(missing), 42)} flags={bounded(flags, 17)}")
        require(len(name) <= MAX_LABEL and PUBLIC.fullmatch(name), "Public metadata declaration exceeded fixed schema")
        output.append({"public": name})
    return {"include": output}


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for k in ("run", "artifact", "archive", "collector-checkout", "core"):
        cli.add_argument("--" + k, type=Path, required=True)
    a = cli.parse_args()
    phase = "origin"
    try:
        origin(read(a.run), read(a.artifact), a.archive)
        phase = "pinned-git-context"
        inv, context = pinned_context(a.collector_checkout, a.core)
        phase = "private-artifact-verification"
        rows, states = actual_catalog(a.archive, inv, context)
        phase = "bounded-public-projection"
        print(json.dumps(public_jobs(rows, states, {r["formula"] for r in inv["formulae"]}), separators=(",", ":")))
    except (AttributeError, KeyError, OSError, TypeError, ValueError, zipfile.BadZipFile, subprocess.CalledProcessError):
        # Never include raw catalog/exception material in logs or job names.
        cli.exit(1, f"Foundation catalog verification refused in {phase}; no metadata projection emitted.\n")
