#!/usr/bin/env python3
"""Download exact historical Monterey bottles and prepare a baseline overlay."""
import argparse
import hashlib
import json
import re
import subprocess
from pathlib import Path

old_versions = {"xz": "5.6.2", "lz4": "1.10.0", "zstd": "1.5.6",
                "jq": "1.7.1", "oniguruma": "6.9.9", "brotli": "1.1.0",
                "squashfs": "4.6.1", "lzo": "2.10"}
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--core", type=Path, help="Repository with the pinned historical core commit")
parser.add_argument("--assets", type=Path, default=Path("overlay/serve"))
parser.add_argument("--output", type=Path, default=Path("baseline"))
args = parser.parse_args()
lock = json.loads((Path(__file__).resolve().parents[1] / "locks/pilot-legacy.json").read_text())
core = args.core or Path(subprocess.check_output(
    ["brew", "--repository", "homebrew/core"], text=True).strip())
args.assets.mkdir(parents=True, exist_ok=True)
root = args.output
root.mkdir()
(root / "recipes").mkdir()
records = {}
for name, version in old_versions.items():
    path = f"Formula/{name[0]}/{name}.rb"
    recipe = subprocess.check_output(["/usr/bin/git", "-C", core, "show",
                                      lock["legacy_core"] + ":" + path], text=True)
    matches = re.findall(r'^\s+sha256 cellar: (:any|:any_skip_relocation),\s+arm64_monterey:\s*"([0-9a-f]{64})"', recipe, re.M)
    if len(matches) != 1:
        raise ValueError(f"Unexpected historical Monterey metadata for {name}")
    cellar, digest = matches[0]
    archive = args.assets / f"{name}-{version}.arm64_monterey.bottle.tar.gz"
    if not archive.exists():
        subprocess.run(["/usr/bin/curl", "--fail", "--location", "--retry", "3",
                        "--proto", "=https", "--proto-redir", "=https",
                        "--header", "Authorization: Bearer QQ==",
                        f"https://ghcr.io/v2/homebrew/core/{name}/blobs/sha256:{digest}",
                        "--output", str(archive)], check=True)
    if hashlib.sha256(archive.read_bytes()).hexdigest() != digest:
        raise ValueError(f"Historical archive SHA-256 mismatch for {name}")
    block = ('\n  bottle do\n    root_url "http://127.0.0.1:8765"\n'
             f'    sha256 cellar: {cellar}, arm64_monterey: "{digest}"\n  end\n')
    result, n = re.subn(r"\n  bottle do\n.*?\n  end\n", lambda _: block, recipe, count=1, flags=re.S)
    if n != 1:
        raise ValueError(f"Missing historical bottle block for {name}")
    (root / "recipes" / f"{name}.rb").write_text(result)
    records[name] = {"version": version, "sha256": digest}
(root / "expected.json").write_text(json.dumps(records, sort_keys=True, indent=2) + "\n")
