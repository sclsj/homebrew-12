#!/usr/bin/env python3
"""Verify a Monterey release layout against the checked-in bottle locks."""
import argparse
import hashlib
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique_object(pairs):
    entries = {}
    for key, value in pairs:
        require(key not in entries, f"Duplicate JSON key: {key}")
        entries[key] = value
    return entries


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_object)


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def files_in(root):
    require(root.is_dir() and not root.is_symlink(), f"Not a regular directory: {root}")
    files = set()
    for path in root.rglob("*"):
        require(not path.is_symlink(), f"Unexpected symlink: {path}")
        if path.is_dir():
            continue
        require(path.is_file(), f"Not a regular file: {path}")
        files.add(path.relative_to(root).as_posix())
    return files


def pins_from(legacy, staging):
    result = {}
    for entries, action in [
        *((s["bottles"], "staged") for s in staging["sources"]),
        (staging["official_dependencies"], "official"),
        (legacy["new_bottles"], "build"),
    ]:
        for name, record in entries.items():
            require(re.fullmatch(r"[a-z0-9][a-z0-9+_.@-]*", name), f"Invalid name: {name}")
            require(name not in result, f"Duplicate pin: {name}")
            require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]*", record["version"]),
                    f"Invalid version: {name}")
            require(re.fullmatch(r"[a-f0-9]{64}", record["sha256"]), f"Invalid digest: {name}")
            result[name] = (record["version"], record["sha256"], action)
    return result


def verify(layout, locks):
    legacy = read_json(locks / "pilot-legacy.json")
    staging = read_json(locks / "staging-compression.json")
    pins = pins_from(legacy, staging)
    require(legacy["core_revision"] == staging["core_revision"], "Locks disagree on core revision")
    require(staging["target"] == "arm64_monterey", "Unexpected runner target in staging lock")
    expected_url = ("https://github.com/sclsj/homebrew-12/releases/download/"
                    f'monterey-arm64-pilot-{legacy["run_id"]}')
    assets = layout / "assets"
    recipes = layout / "core"
    asset_files, recipe_files = files_in(assets), files_in(recipes)
    require(all(p.is_file() for p in assets.iterdir()), "Assets directory must be flat")
    manifest = read_json(assets / "manifest.json")
    require(set(pins) == set(manifest["bottles"]), "Manifest closure differs from locks")
    for key, value in {
        "schema": 1,
        "target": "arm64_monterey",
        "target_min_os": "12.0",
        "core_revision": legacy["core_revision"],
        "source_pilot_run": legacy["run_id"],
        "release_root_url": expected_url,
    }.items():
        require(manifest[key] == value, f"Unexpected manifest {key}")

    expected_assets = {"manifest.json", "SHA256SUMS"}
    expected_recipes = set()
    checksum_lines = []
    graph = {}
    for name, (version, digest, action) in sorted(pins.items()):
        filename = f"{name}-{version}.arm64_monterey.bottle.tar.gz"
        recipe_path = f"Formula/{name[0]}/{name}.rb"
        expected_assets.add(filename)
        expected_recipes.add(recipe_path)
        checksum_lines.append(f"{digest}  {filename}\n")
        record = manifest["bottles"][name]
        for key, value in {
            "version": version, "sha256": digest, "action": action,
            "filename": filename, "mirror_of_official": action == "official",
        }.items():
            require(record[key] == value, f"{name}: incorrect {key}")
        graph[name] = record["dependencies"]
        require(isinstance(graph[name], dict), f"{name}: dependencies must be a mapping")
        for dep, dep_digest in graph[name].items():
            require(dep != name and dep in pins and pins[dep][1] == dep_digest,
                    f"{name}: dependency pin mismatch for {dep}")
        require(sha256(assets / filename) == digest, f"{name}: archive SHA-256 mismatch")
        recipe = recipes / recipe_path
        require(sha256(recipe) == record["release_recipe_sha256"], f"{name}: recipe SHA-256 mismatch")
        ruby = recipe.read_text(encoding="utf-8")
        blocks = re.findall(r"^  bottle do\n(.*?)^  end$", ruby, re.MULTILINE | re.DOTALL)
        require(len(blocks) == 1, f"{name}: expected one bottle block")
        block = blocks[0]
        require(re.findall(r'^    root_url "(.*)"$', block, re.M) == [expected_url],
                f"{name}: incorrect recipe root URL")
        require(re.findall(r'^    sha256 cellar: :any, arm64_monterey: "([a-f0-9]{64})"$',
                           block, re.M) == [digest],
                f"{name}: missing unique relocatable Monterey digest")

    require(asset_files == expected_assets, "Unexpected/missing files in assets")
    require(recipe_files == expected_recipes, "Unexpected/missing files in core overlay")
    require((assets / "SHA256SUMS").read_bytes() == "".join(checksum_lines).encode("ascii"),
            "SHA256SUMS differs from trusted locks")
    reached, visiting = set(), set()

    def visit(name):
        require(name in graph and name not in visiting, f"Invalid dependency graph at {name}")
        if name not in reached:
            visiting.add(name)
            for dep in graph[name]:
                visit(dep)
            visiting.remove(name)
            reached.add(name)

    for root in legacy["roots"]:
        visit(root)
    require(reached == set(pins), "Manifest dependency graph does not cover the pinned closure")
    return {"verified_bottles": len(pins), "release_root_url": expected_url,
            "historical_core": legacy["legacy_core"], "source_core": legacy["core_revision"],
            "manifest_sha256": sha256(assets / "manifest.json")}


def verify_public_assets(assets, root_url):
    """Read back public release downloads, without a GitHub credential."""
    with tempfile.TemporaryDirectory() as directory:
        target = Path(directory) / "download"
        for local in sorted(assets.iterdir()):
            subprocess.run([
                "/usr/bin/curl", "--disable", "--fail", "--silent", "--show-error",
                "--location", "--max-redirs", "5", "--proto", "=https",
                "--proto-redir", "=https", "--connect-timeout", "15", "--max-time", "90",
                "--max-filesize", str(local.stat().st_size),
                "--output", str(target), f"{root_url}/{local.name}",
            ], check=True)
            require(sha256(target) == sha256(local), f"Public bytes differ for {local.name}")
            target.unlink()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("layout", type=Path)
    parser.add_argument("--locks", type=Path, default=Path(__file__).resolve().parents[1] / "locks")
    parser.add_argument("--readback", action="store_true",
                        help="Also GET and verify each public HTTPS release asset; read-only")
    args = parser.parse_args()
    try:
        proof = verify(args.layout, args.locks)
        if args.readback:
            verify_public_assets(args.layout / "assets", proof["release_root_url"])
            proof["public_https_assets_verified"] = True
        print(json.dumps(proof, indent=2, sort_keys=True))
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as err:
        sys.exit(f"Release verification failed: {err}")
