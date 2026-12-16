#!/usr/bin/env python3
"""Admit exact original Homebrew bottle JSON and bytes from one published CI cohort."""
import argparse
import importlib.util
import json
import os
import re
import shutil
import stat
import tempfile
import zipfile
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "public_cache", Path(__file__).with_name("cache-public-bottles.py"))
public = importlib.util.module_from_spec(spec)
spec.loader.exec_module(public)

require = public.require
REPO = "sclsj/homebrew-12"
POLICY = "same-revision-published-closure-v1"
JSON_LIMIT, ARCHIVE_LIMIT = 8 * 1024 * 1024, 1024 * 1024 * 1024


def validate_lock(lock):
    """Enforce the special admission metadata independently of legacy staging."""
    require(lock["schema"] == 1 and lock["target"] == public.TARGET and
            lock["reuse_policy"] == POLICY and public.REV.fullmatch(lock["core_revision"]),
            "Invalid strict reuse policy")
    sources = lock["sources"]
    require(isinstance(sources, list) and len(sources) == 1 and lock["official_dependencies"] == {},
            "Strict reuse accepts exactly one original CI cohort")
    source, = sources
    require(source["directory"] == "original" and all(
            type(source[field]) is int and source[field] > 0 for field in ("run_id", "artifact_id")) and all(
            public.HEX.fullmatch(source[field]) for field in ("artifact_sha256", "release_manifest_sha256")) and
            public.REV.fullmatch(source["workflow_head"]), "Missing exact CI artifact identity")
    bottles = source["bottles"]
    require(isinstance(bottles, dict) and bottles, "Empty strict reuse closure")
    for name, row in bottles.items():
        require(public.NAME.fullmatch(name) and public.VERSION.fullmatch(row["version"]) and
                public.HEX.fullmatch(row["sha256"]) and public.HEX.fullmatch(row["metadata_sha256"]) and
                isinstance(row["dependencies"], dict), f"Malformed strict pin: {name}")
        for dep, sha in row["dependencies"].items():
            require(dep in bottles and dep != name and sha == bottles[dep]["sha256"],
                    f"Unresolved strict edge: {name} -> {dep}")
    require(len({row["sha256"] for row in bottles.values()}) == len(bottles),
            "Strict stage cannot duplicate an archive digest across formulas")
    public.closure(bottles, list(bottles))
    return source


def verify_original_metadata(raw, name, row):
    require(public.digest(raw) == row["metadata_sha256"], f"{name}: original JSON hash mismatch")
    metadata = public.parse(raw)
    require(isinstance(metadata, dict) and len(metadata) == 1 and
            next(iter(metadata)) in {name, f"homebrew/core/{name}"}, f"{name}: unexpected bottle JSON key")
    entry, = metadata.values()
    bottle, formula = entry["bottle"], entry["formula"]
    tags = bottle["tags"]
    require(formula["name"] == name and formula["pkg_version"] == row["version"] and
            set(tags) == {public.TARGET} and bottle.get("rebuild", 0) == 0, f"{name}: invalid bottle identity")
    tag = tags[public.TARGET]
    expected_filename = f"{name}--{row['version']}.{public.TARGET}.bottle.tar.gz"
    require(tag["sha256"] == row["sha256"] and tag["local_filename"] == expected_filename,
            f"{name}: bottle digest or local filename differs")
    require(tag.get("cellar", bottle.get("cellar")) in
            (":any", "any", ":any_skip_relocation", "any_skip_relocation"), f"{name}: unexpected bottle cellar")


def register_stage_files(lock, output):
    """Validate the actual staged copy; does not trust the legacy stage manifest."""
    source = validate_lock(lock)
    require(output.is_dir() and not output.is_symlink(), "Strict stage needs a local real directory")
    manifest_path = output / "manifest.json"
    require(manifest_path.is_file() and not manifest_path.is_symlink(), "Unexpected staged manifest")
    manifest = public.parse(manifest_path.read_bytes())
    expected_names = {"manifest.json"}
    require(manifest["bottles"].keys() == source["bottles"].keys(), "Strict stage formula set differs")
    for name, row in source["bottles"].items():
        blobname = row["sha256"] + ".tar.gz"
        metaname = row["sha256"] + ".json"
        blob, meta = output / blobname, output / metaname
        require(all(p.is_file() and not p.is_symlink() for p in (blob, meta)),
                f"{name}: strict stage file is not regular")
        require(public.hash_file(blob) == row["sha256"], f"{name}: staged archive hash mismatch")
        verify_original_metadata(meta.read_bytes(), name, row)
        declared = manifest["bottles"][name]
        require(all(declared.get(k) == row[k] for k in row) and declared["blob"] == blobname and
                declared["run_id"] == source["run_id"] and declared["bytes"] == blob.stat().st_size,
                f"{name}: staged manifest lost strict pins")
        expected_names.update((blobname, metaname))
    require({p.name for p in output.iterdir()} == expected_names, "Unexpected strict stage contents")


def verified_run(run, artifact, release, artifact_id, artifact_digest, workflow_head):
    require(type(artifact_id) is int and artifact_id > 0 and public.HEX.fullmatch(artifact_digest)
            and public.REV.fullmatch(workflow_head), "Expected reviewed exact artifact and workflow pins")
    require(run["id"] == release["run_id"] and run["status"] == "completed" and
            run["conclusion"] == "success" and run["head_sha"] == workflow_head and
            run["repository"]["full_name"] == REPO and
            run["head_repository"]["full_name"] == REPO, "Not a completed successful exact repository run")
    require(artifact["id"] == artifact_id and artifact["digest"] == "sha256:" + artifact_digest and
            artifact["workflow_run"]["id"] == run["id"] and
            artifact["workflow_run"]["head_sha"] == workflow_head,
            "Artifact identity does not match reviewed exact run pins")


def checked_members(z):
    names = {}
    for info in z.infolist():
        path = info.filename
        bits = path.rstrip("/").split("/")
        mode = stat.S_IFMT(info.external_attr >> 16)
        require(all(bit not in {"", ".", ".."} for bit in bits) and "\\" not in path and
                path not in names and mode in (0, stat.S_IFREG, stat.S_IFDIR),
                "Unexpected duplicate, unsafe, or special ZIP member")
        names[path] = info
    return names


def read_small(z, members, name):
    m = members[name]
    require(not m.is_dir() and 0 < m.file_size <= JSON_LIMIT, f"Invalid evidence member: {name}")
    with z.open(m) as f:
        raw = f.read(JSON_LIMIT + 1)
    require(len(raw) == m.file_size, f"Truncated evidence member: {name}")
    return raw


def validate_plan(plan, records, manifest, release):
    jobs = plan["jobs"]
    bottles = manifest["bottles"]
    require(plan["schema"] == 1 and plan["target"] == public.TARGET and
            plan["status"] == "pilot-plan-only" and plan["core_revision"] == manifest["core_revision"] and
            plan["counts"] == {"build": len(bottles), "official": 0, "staged": 0} and
            len(jobs) == len(bottles) and {j["name"] for j in jobs} == set(bottles) == records.keys(),
            "Plan and execution do not prove the entire published source build")
    seen = set()
    for job in jobs:
        name = job["name"]
        want, got = bottles[name], records[name]
        deps = job["dependencies"]
        require(isinstance(deps, list) and len(deps) == len(set(deps)) and set(deps) <= seen and
                set(deps) == set(want["dependencies"]) and job["action"] == got["action"] == "build" and
                job["version"] == got["version"] == want["version"] and
                got["sha256"] == want["sha256"] and got["dependencies"] == want["dependencies"],
                f"{name}: incomplete execution or incorrect recursive closure")
        seen.add(name)
    require(seen == release["pins"].keys(), "Execution evidence coverage changed")


def materialize(evidence, baseline, archive, run, artifact, output, requested,
                *, artifact_id, artifact_digest, workflow_head):
    release = public.release_spec(evidence, baseline)
    verified_run(run, artifact, release, artifact_id, artifact_digest, workflow_head)
    require(archive.is_file() and not archive.is_symlink() and 0 < archive.stat().st_size <= ARCHIVE_LIMIT,
            "Expected bounded original CI artifact ZIP")
    require(public.hash_file(archive) == artifact_digest, "Original CI artifact ZIP hash mismatch")
    order = public.closure(release["pins"], requested)
    require(not output.exists() and not output.is_symlink() and output.parent.is_dir(),
            "Use an absent output in an existing caller-owned directory")
    with zipfile.ZipFile(archive) as z, tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        members = checked_members(z)
        manifest = public.validate_manifest(
            read_small(z, members, "release-layout/assets/manifest.json"), release)
        validate_plan(public.parse(read_small(z, members, "results/plan.json")),
                      public.parse(read_small(z, members, "results/execution.json")), manifest, release)
        staged = Path(tmp) / "admission"
        original = staged / "original"
        original.mkdir(parents=True)
        pins = {}
        for name in order:
            want = manifest["bottles"][name]
            row = {k: want[k] for k in ("version", "sha256", "dependencies")}
            stem = f"{name}--{row['version']}.{public.TARGET}.bottle"
            raw = read_small(z, members, f"results/{stem}.json")
            row["metadata_sha256"] = public.digest(raw)
            verify_original_metadata(raw, name, row)
            item = members[f"results/{stem}.tar.gz"]
            require(not item.is_dir() and 0 < item.file_size <= public.MAX_BLOB, f"{name}: invalid original archive")
            path = original / (stem + ".tar.gz")
            with z.open(item) as f, path.open("xb") as dst:
                shutil.copyfileobj(f, dst)
            require(path.stat().st_size == item.file_size and public.hash_file(path) == row["sha256"],
                    f"{name}: original archive differs from published pin")
            (original / (stem + ".json")).write_bytes(raw)
            pins[name] = row
        lock = {"schema": 1, "target": public.TARGET, "core_revision": manifest["core_revision"],
                "stage": "reviewed-published-ci-reuse", "reuse_policy": POLICY, "official_dependencies": {},
                "sources": [{"run_id": run["id"], "artifact_id": artifact_id, "directory": "original",
                             "artifact_sha256": artifact_digest, "workflow_head": workflow_head,
                             "release_manifest_sha256": release["manifest_sha256"], "bottles": pins}]}
        validate_lock(lock)
        (staged / "staging-lock.json").write_text(json.dumps(lock, indent=2, sort_keys=True) + "\n")
        os.rename(staged, output)
    return lock


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for field in ("evidence", "run-record", "artifact-record", "archive", "output"):
        cli.add_argument("--" + field, required=True, type=Path)
    cli.add_argument("--artifact-id", type=int, required=True)
    for field in ("baseline", "artifact-digest", "workflow-head"):
        cli.add_argument("--" + field, required=True)
    cli.add_argument("roots", nargs="+")
    args = cli.parse_args()
    try:
        read = lambda file: public.parse(file.read_bytes())
        lock = materialize(read(args.evidence), args.baseline, args.archive, read(args.run_record),
                           read(args.artifact_record), args.output, args.roots,
                           artifact_id=args.artifact_id, artifact_digest=args.artifact_digest,
                           workflow_head=args.workflow_head)
        print(f"Admitted {len(lock['sources'][0]['bottles'])} exact same-revision CI dependencies (not ABI/native)")
    except (AttributeError, KeyError, OSError, TypeError, ValueError, zipfile.BadZipFile) as exc:
        cli.exit(1, f"Staging admission refused: {exc}\n")
