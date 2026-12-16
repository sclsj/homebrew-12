#!/usr/bin/env python3
"""Export already verified pilot bytes as a deployable layout. Does not publish."""
import argparse
import hashlib
import json
import re
import shutil
from pathlib import Path
from urllib.parse import urlsplit

TARGET = "arm64_monterey"
LOCAL_ROOT = 'root_url "http://127.0.0.1:8765"'
PILOT = frozenset(("xz", "lz4", "zstd", "lzo", "squashfs", "oniguruma", "jq", "brotli"))
ALLOWED_ACTIONS = frozenset(("official", "staged", "build"))


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def export(overlay, lock_path, output, root_url):
    url = urlsplit(root_url)
    if (url.scheme != "https" or url.netloc != "github.com" or url.query or url.fragment
        or not re.fullmatch(r"/sclsj/homebrew-12/releases/download/[A-Za-z0-9._-]+", url.path)):
        raise ValueError("Expected a versioned HTTPS release URL for sclsj/homebrew-12")
    lock = json.loads(lock_path.read_text())
    expected = json.loads((overlay / "expected.json").read_text())
    if expected.keys() != PILOT:
        raise ValueError("Not the approved eight-package pilot closure")
    manifest = {"schema": 1, "target": TARGET, "target_min_os": "12.0",
                "validation": "hosted CI candidate; native bottle install pending",
                "release_root_url": root_url, "core_revision": lock["core_revision"],
                "source_pilot_run": lock["run_id"], "bottles": {}}
    # Reject wrong filenames, bytes, metadata, or dependency identities before
    # making any output directory. Never extract or execute archive contents.
    sources = {}
    for name, record in sorted(expected.items()):
        version, sha, action = (record[key] for key in ("version", "sha256", "action"))
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]*", version):
            raise ValueError(f"Invalid version for {name}")
        if not re.fullmatch(r"[0-9a-f]{64}", sha) or action not in ALLOWED_ACTIONS:
            raise ValueError(f"Invalid identity for {name}")
        if (action == "official") != (name == "lzo"):
            raise ValueError(f"Unexpected official provenance for {name}")
        for dep, dep_sha in record["dependencies"].items():
            if dep == name or dep not in expected or expected[dep]["sha256"] != dep_sha:
                raise ValueError(f"Unexpected dependency: {name} -> {dep}")
        filename = f"{name}-{version}.{TARGET}.bottle.tar.gz"
        archive = overlay / "serve" / filename
        if digest(archive) != sha:
            raise ValueError(f"Archive checksum mismatch: {filename}")
        recipe = (overlay / "recipes" / f"{name}.rb").read_text()
        if recipe.count(LOCAL_ROOT) != 1 or recipe.count(f'{TARGET}: "{sha}"') != 1:
            raise ValueError(f"Recipe does not match checked archive: {name}")
        release_recipe = recipe.replace(LOCAL_ROOT, f'root_url "{root_url}"')
        sources[name] = (archive, release_recipe)
        manifest["bottles"][name] = {**record, "filename": filename,
                                     "mirror_of_official": action == "official",
                                     "release_recipe_sha256": hashlib.sha256(
                                         release_recipe.encode("utf-8")).hexdigest()}
    output.mkdir()
    assets = output / "assets"
    assets.mkdir()
    for name, (archive, recipe) in sources.items():
        formula = output / "core" / "Formula" / name[0] / f"{name}.rb"
        formula.parent.mkdir(parents=True, exist_ok=True)
        formula.write_text(recipe)
        shutil.copyfile(archive, assets / archive.name)
        if digest(assets / archive.name) != manifest["bottles"][name]["sha256"]:
            raise ValueError(f"Copied archive checksum mismatch: {name}")
    (assets / "SHA256SUMS").write_text("".join(
        f'{bottle["sha256"]}  {bottle["filename"]}\n'
        for bottle in manifest["bottles"].values()))
    (assets / "manifest.json").write_text(json.dumps(manifest, sort_keys=True, indent=2) + "\n")
    print(f"Exported {len(sources)} pinned release assets; no publication")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--overlay", type=Path, required=True)
    cli.add_argument("--lock", type=Path, required=True)
    cli.add_argument("--output", type=Path, required=True)
    cli.add_argument("--root-url", required=True)
    args = cli.parse_args()
    export(args.overlay, args.lock, args.output, args.root_url)
