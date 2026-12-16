#!/usr/bin/env python3
"""Package a successful reviewed CI cohort without publishing anything."""
import argparse
import hashlib
import importlib.util
import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

SPEC = importlib.util.spec_from_file_location(
    "legacy", Path(__file__).with_name("legacy-formula.py"))
legacy = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(legacy)


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verified_runtime_graph(jobs, records, *, allow_dependency_closed):
    seen, graph = set(), {}
    for job in jobs:
        name = job["name"]
        item = records[name]
        deps = job["dependencies"]
        require(name not in seen and isinstance(deps, list) and len(set(deps)) == len(deps),
                f"{name}: duplicate node or dependency")
        require(job["action"] == item["action"] == "build", f"{name}: only newly built jobs are supported")
        require(not deps or allow_dependency_closed, f"{name}: only newly built leaves are supported")
        require(set(deps) <= seen, f"{name}: runtime dependencies must occur earlier in the cohort")
        pins = {dep: records[dep]["sha256"] for dep in deps}
        require(all(re.fullmatch(r"[a-f0-9]{64}", v) for v in pins.values()),
                f"{name}: malformed runtime dependency digest")
        require(item["dependencies"] == pins, f"{name}: execution and plan dependency pins differ")
        graph[name] = pins
        seen.add(name)
    return graph


def package(batch, core, output, run_id, *, allow_dependency_closed=False):
    plan = json.loads((batch / "plan.json").read_text())
    records = json.loads((batch / "execution.json").read_text())
    revision = plan["core_revision"]
    require(re.fullmatch(r"[0-9a-f]{40}", revision), "Malformed core revision")
    current = subprocess.check_output(
        ["git", "-C", str(core), "rev-parse", "HEAD"], text=True).strip()
    require(current == revision, "Core checkout does not match the completed batch")
    require(plan["target"] == "arm64_monterey" and plan["status"] == "pilot-plan-only",
            "Expected a pinned Monterey batch")
    jobs = {j["name"]: j for j in plan["jobs"]}
    require(len(jobs) == len(plan["jobs"]) and jobs.keys() == records.keys() and jobs,
            "Incomplete or duplicated batch records")
    graph = verified_runtime_graph(plan["jobs"], records, allow_dependency_closed=allow_dependency_closed)
    require(not output.exists(), "Output already exists")
    root_url = f"https://github.com/sclsj/homebrew-12/releases/download/monterey-arm64-batch-{run_id}"
    manifest = {"schema": 1, "target": "arm64_monterey", "core_revision": revision,
                "run_id": run_id, "release_root_url": root_url, "status": "ci-only-candidate-layout",
                "bottles": {}}
    with tempfile.TemporaryDirectory() as ctx:
        scratch = Path(ctx)
        for name in sorted(jobs):
            r, j = records[name], jobs[name]
            require(re.fullmatch(r"[a-z0-9][a-z0-9+_.@-]*", name), "Malformed formula name")
            v, digest = r["version"], r["sha256"]
            require(v == j["version"] and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]*", v)
                    and re.fullmatch(r"[a-f0-9]{64}", digest), f"{name}: unexpected version or digest")
            matches = [path for path in (core / "Formula").glob(f"*/{name}.rb") if path.is_file()]
            require(len(matches) == 1, f"{name}: expected one core recipe")
            path = matches[0].relative_to(core)
            pinned = subprocess.check_output(["git", "-C", str(core), "show", f"{revision}:{path.as_posix()}"])
            require(matches[0].read_bytes() == pinned, f"{name}: recipe changed since the pinned core")
            stem = f"{name}--{v}.arm64_monterey.bottle"
            archive = batch / (stem + ".tar.gz")
            meta = batch / (stem + ".json")
            require(sha(archive) == digest, f"{name}: archive digest mismatch")
            native_meta = json.loads(meta.read_text())
            entry, = native_meta.values()
            require(entry["formula"]["name"] == name and entry["formula"]["pkg_version"] == v and
                    entry["bottle"]["tags"]["arm64_monterey"]["sha256"] == digest,
                    f"{name}: bottle metadata identity mismatch")
            directory = scratch / name
            directory.mkdir()
            shutil.copyfile(archive, directory / archive.name)
            shutil.copyfile(meta, directory / meta.name)
            recipe_input = directory / f"{name}.rb"
            recipe_input.write_bytes(pinned)
            rendered = legacy.generate(recipe_input, directory / meta.name, directory, root_url)
            filename = f"{name}-{v}.arm64_monterey.bottle.tar.gz"
            copied = directory / "serve" / filename
            require(sha(copied) == digest, f"{name}: rendered archive digest mismatch")
            dest = scratch / "core" / path
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(rendered, encoding="utf-8")
            assets = scratch / "assets"
            assets.mkdir(exist_ok=True)
            shutil.copyfile(copied, assets / filename)
            manifest["bottles"][name] = {
                "filename": filename, "version": v, "sha256": digest, "dependencies": graph[name],
                "source_recipe_sha256": hashlib.sha256(pinned).hexdigest(),
                "release_recipe_sha256": sha(dest),
            }
        (assets / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
        (assets / "SHA256SUMS").write_text("".join(
            f'{r["sha256"]}  {r["filename"]}\n' for r in manifest["bottles"].values()))
        output.mkdir()
        shutil.copytree(assets, output / "assets")
        shutil.copytree(scratch / "core", output / "core")
    return manifest


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("batch", type=Path)
    parser.add_argument("--core", required=True, type=Path)
    parser.add_argument("--run-id", required=True, type=int)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--allow-dependency-closed", action="store_true")
    args = parser.parse_args()
    if args.run_id < 1:
        parser.error("Expected positive Actions run ID")
    try:
        print(json.dumps(package(args.batch, args.core, args.output, args.run_id,
                                 allow_dependency_closed=args.allow_dependency_closed), indent=2, sort_keys=True))
    except (ValueError, OSError, KeyError, TypeError, subprocess.CalledProcessError) as exc:
        parser.exit(1, f"Release packaging failed: {exc}\n")
