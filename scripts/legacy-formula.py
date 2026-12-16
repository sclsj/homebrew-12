#!/usr/bin/env python3
"""Generate a deliberately narrow Brew 4-compatible formula from a Brew 7 bottle.

Only explicitly supported metadata transformations are made. The caller must
parse and test the result under the legacy client. Never copy upstream bottle
checksums or manifest metadata onto a custom artifact.
"""
import argparse
import hashlib
import json
import re
import shutil
from pathlib import Path

def generate(recipe, metadata, directory, root_url):
    # The standard entry point never accepts a fixed cellar.
    return _generate(recipe, metadata, directory, root_url)


def _generate(recipe, metadata, directory, root_url, *, reviewed_fixed_cellar=None):
    data = json.loads(metadata.read_text())
    if len(data) != 1:
        raise ValueError("Expected exactly one formula")
    name, entry = next(iter(data.items()))
    formula = entry["formula"]
    name = name.removeprefix("homebrew/core/")
    if name != formula["name"] or "/" in name:
        raise ValueError("Expected a core formula")
    bottle = entry["bottle"]
    tag = bottle["tags"]["arm64_monterey"]
    if set(bottle["tags"]) != {"arm64_monterey"}:
        raise ValueError("Expected only Monterey ARM64")
    if bottle.get("rebuild", 0) != 0:
        raise ValueError("Nonzero rebuild needs explicit translation")
    cellar = tag.get("cellar", bottle.get("cellar"))
    if reviewed_fixed_cellar is None:
        if cellar not in (":any", "any", ":any_skip_relocation", "any_skip_relocation"):
            raise ValueError(f"Unexpected cellar {cellar!r}")
        cellar = ":" + cellar.lstrip(":")
    else:
        # Internal rendering hook, reachable from the separate reviewed lane;
        # never expose this as a generic CLI/library option for the exporter.
        if reviewed_fixed_cellar != "/opt/homebrew/Cellar" or cellar != reviewed_fixed_cellar:
            raise ValueError("Not the exact reviewed standard fixed Cellar")
        cellar = '"/opt/homebrew/Cellar"'
    archive = directory / tag["local_filename"]
    if archive.parent != directory or not archive.is_file():
        raise ValueError("Missing or invalid archive path")
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    if digest != tag["sha256"]:
        raise ValueError("Archive checksum mismatch")
    version = formula["pkg_version"]
    if not re.fullmatch(r"[A-Za-z0-9_.+@-]+", version):
        raise ValueError("Unexpected package version")
    source = recipe.read_text()
    source, _ = re.subn(r"\n  bottle do\n.*?\n  end\n", "\n", source, count=1, flags=re.S)
    source = re.sub(r"^  compatibility_version \d+\n", "", source, flags=re.M)
    source = source.replace("refute_path_exists path", "refute_predicate path, :exist?")
    if not re.match(r'https?://[A-Za-z0-9.:/_@-]+$', root_url):
        raise ValueError("Invalid root URL")
    if "  deny_network_access!" not in source:
        raise ValueError("No supported insertion point")
    block = ("  bottle do\n"
             f'    root_url "{root_url}"\n'
             f'    sha256 cellar: {cellar}, arm64_monterey: "{digest}"\n'
             "  end\n\n")
    output = source.replace("  deny_network_access!", block + "  deny_network_access!", 1)
    serve = directory / "serve"
    serve.mkdir(exist_ok=True)
    # Brew 4's conventional HTTP filename uses a single hyphen.
    for filename in {tag["filename"], archive.name, f"{name}-{version}.arm64_monterey.bottle.tar.gz"}:
        if Path(filename).name != filename or filename in {".", ".."}:
            raise ValueError("Invalid bottle filename")
        shutil.copyfile(archive, serve / filename)
    return output

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("recipe", type=Path)
    p.add_argument("metadata", type=Path)
    p.add_argument("output", type=Path)
    p.add_argument("--root-url", required=True)
    args = p.parse_args()
    args.output.write_text(generate(args.recipe, args.metadata, args.metadata.parent, args.root_url))
