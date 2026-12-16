#!/usr/bin/env python3
"""Verify and accompany a pinned leaf candidate with its corresponding sources."""
import argparse
import hashlib
import json
import re
import shutil
import subprocess
import tarfile
from pathlib import Path


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify_dependency_closure(bottles, allow):
    active, done = set(), set()

    def visit(name):
        require(name in bottles and name not in active,
                f"Missing or cyclic runtime dependency: {name}")
        if name in done:
            return
        active.add(name)
        deps = bottles[name]["dependencies"]
        require(isinstance(deps, dict) and (allow or not deps),
                f"Non-leaf release requires explicit dependency review: {name}")
        for other, pin in deps.items():
            visit(other)
            require(re.fullmatch(r"[a-f0-9]{64}", pin) and bottles[other]["sha256"] == pin,
                    f"Wrong released dependency hash: {name} -> {other}")
        active.remove(name)
        done.add(name)

    for name in bottles:
        visit(name)


def stage(layout, lock_path, core, source, output, *, inline_gpatch_review=False):
    lock = json.loads(lock_path.read_text())
    assets = layout / "assets"
    manifest = json.loads((assets / "manifest.json").read_text())
    require(lock["schema"] == manifest["schema"] == 1 and
            lock["run_id"] == manifest["run_id"] and
            lock["core_revision"] == manifest["core_revision"] and
            manifest["target"] == "arm64_monterey" and
            manifest["status"] == "ci-only-candidate-layout", "Wrong release candidate")
    require(lock["sources"].keys() == manifest["bottles"].keys(), "Unexpected package closure")
    verify_dependency_closure(manifest["bottles"], lock.get("allow_dependency_closed") is True)
    require(not output.exists(), "Output already exists")
    additions, public = {}, {}
    expected = {"manifest.json", "SHA256SUMS"}
    for name, row in sorted(lock["sources"].items()):
        require(re.fullmatch(r"[a-z0-9][a-z0-9+_.@-]*", name), f"Invalid name: {name}")
        v = row["version"]
        require(re.fullmatch(r"[0-9][0-9A-Za-z._+-]*", v), f"Invalid version: {v}")
        record = manifest["bottles"][name]
        bottle = f"{name}-{v}.arm64_monterey.bottle.tar.gz"
        require(record["filename"] == bottle and record["version"] == v,
                f"Unexpected version, bottle or dependency of {name}")
        require(sha(assets / bottle) == record["sha256"], f"Changed bottle: {name}")
        expected.add(bottle)
        path = row["recipe"]
        require(re.fullmatch(r"Formula/[a-z0-9]+/" + re.escape(name) + r"\.rb", path),
                f"Invalid pinned recipe path: {path}")
        raw_recipe = subprocess.check_output(["git", "-C", str(core), "show",
                                             f'{lock["core_revision"]}:{path}'])
        require(hashlib.sha256(raw_recipe).hexdigest() == record["source_recipe_sha256"],
                f"Wrong source recipe: {name}")
        require(sha(layout / "core" / path) == record["release_recipe_sha256"],
                f"Wrong release recipe: {name}")
        recipe = raw_recipe.decode("utf-8")
        require(f'  url "{row["url"]}"\n' in recipe and f'  sha256 "{row["sha256"]}"\n' in recipe,
                f"Corresponding source pin differs from the recipe: {name}")
        if inline_gpatch_review and name == "gpatch":
            # Separate explicit route; ordinary CLI below cannot select it.
            import importlib.util
            spec = importlib.util.spec_from_file_location("gpatch_review", Path(__file__).with_name("gpatch-inline-source-proof.py"))
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            require(lock.get("inline_gpatch_source_review") == module.POLICY and
                    set(lock["sources"]) == {"gpatch", "scdoc"}, "Missing explicit exact gpatch source review")
            module.archive_proof(name, lock["core_revision"], row, raw_recipe,
                                 source / "gpatch-2.8.1-source.tar.xz")
        else:
            require(not re.search(r"^\s*(?:resource|patch)\b", recipe, re.M),
                    f"Additional corresponding-source materials need explicit inclusion: {name}")
        extension = row.get("source_extension", "tar.gz")
        require(extension in {"tar.gz", "tar.xz", "tar.bz2"}, f"Unexpected source archive type: {name}")
        filename = f"{name}-{v}-source.{extension}"
        archive = source / filename
        if not archive.is_file() or sha(archive) != row["sha256"]:
            raise ValueError(f"Missing or changed source archive: {filename}")
        recipe_name = f"{name}-{v}-build-recipe.rb.txt"
        additions[recipe_name] = raw_recipe
        with tarfile.open(archive, "r:" + extension.split(".")[-1]) as tar:
            for target, member in row["notices"].items():
                require(re.fullmatch(r"[a-zA-Z0-9._-]+\.txt", target),
                        f"Unexpected notice filename: {target}")
                info = tar.getmember(member)
                require(info.isfile() and 1 <= info.size <= 1_000_000, f"Unexpected notice: {member}")
                with tar.extractfile(info) as fp:  # Exact pinned member only; never unpack paths.
                    additions[target] = fp.read()
        public[name] = {"source_url": row["url"], "source_asset": filename,
                        "source_sha256": row["sha256"], "build_recipe_asset": recipe_name,
                        "license_assets": sorted(row["notices"])}
    require({p.name for p in assets.iterdir()} == expected, "Unexpected original release asset")
    require(set(additions).isdisjoint(expected), "Source material would overwrite a bottle")
    output.mkdir()
    for p in assets.iterdir():
        if p.name != "SHA256SUMS":
            shutil.copyfile(p, output / p.name)
    for n, data in additions.items():
        (output / n).write_bytes(data)
    for row in public.values():
        name = row["source_asset"]
        shutil.copyfile(source / name, output / name)
    summary = {"schema": 1, "run_id": lock["run_id"], "core_revision": lock["core_revision"],
               "verification": "CI-verified only; not Monterey ABI or native runtime verified",
               "build_instructions": "Pinned Homebrew formula, with bake settings and logs in the named CI run.",
               "packages": public}
    (output / "SOURCE-PROVENANCE.json").write_text(json.dumps(summary, sort_keys=True, indent=2) + "\n")
    (output / "SHA256SUMS").write_text("".join(
        f"{sha(p)}  {p.name}\n" for p in sorted(output.iterdir())))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for attr in ("layout", "lock", "core", "sources", "output"):
        cli.add_argument("--" + attr, required=True, type=Path)
    args = cli.parse_args()
    try:
        stage(args.layout, args.lock, args.core, args.sources, args.output)
    except (OSError, ValueError, KeyError, tarfile.TarError, subprocess.CalledProcessError) as exc:
        cli.exit(1, f"Source verification failed: {exc}\n")
