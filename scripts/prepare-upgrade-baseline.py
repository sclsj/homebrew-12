#!/usr/bin/env python3
"""Download exact historical Monterey bottles and prepare a baseline overlay."""
import hashlib
import json
import re
import shutil
import subprocess
from pathlib import Path

old_versions = {"xz": "5.6.2", "lz4": "1.10.0", "zstd": "1.5.6",
                "jq": "1.7.1", "oniguruma": "6.9.9", "brotli": "1.1.0",
                "squashfs": "4.6.1", "lzo": "2.10"}
lock = json.loads(Path("locks/pilot-legacy.json").read_text())
core = Path(subprocess.check_output(["brew", "--repository", "homebrew/core"], text=True).strip())
root = Path("baseline")
root.mkdir()
(root / "recipes").mkdir()
records = {}
for name, version in old_versions.items():
    path = f"Formula/{name[0]}/{name}.rb"
    recipe = subprocess.check_output(["/usr/bin/git", "-C", core, "show",
                                      lock["legacy_core"] + ":" + path], text=True)
    matches = re.findall(r'^\s+sha256 cellar: (:any|:any_skip_relocation),\s+arm64_monterey:\s*"([0-9a-f]{64})"', recipe, re.M)
    assert len(matches) == 1, name
    cellar, digest = matches[0]
    archive = Path("overlay/serve") / f"{name}-{version}.arm64_monterey.bottle.tar.gz"
    if not archive.exists():
        subprocess.run(["/usr/bin/curl", "--fail", "--location", "--retry", "3",
                        "--proto", "=https", "--proto-redir", "=https",
                        "--header", "Authorization: Bearer QQ==",
                        f"https://ghcr.io/v2/homebrew/core/{name}/blobs/sha256:{digest}",
                        "--output", str(archive)], check=True)
    assert hashlib.sha256(archive.read_bytes()).hexdigest() == digest, name
    block = ('\n  bottle do\n    root_url "http://127.0.0.1:8765"\n'
             f'    sha256 cellar: {cellar}, arm64_monterey: "{digest}"\n  end\n')
    result, n = re.subn(r"\n  bottle do\n.*?\n  end\n", lambda _: block, recipe, count=1, flags=re.S)
    assert n == 1
    (root / "recipes" / f"{name}.rb").write_text(result)
    records[name] = {"version": version, "sha256": digest}
(root / "expected.json").write_text(json.dumps(records, sort_keys=True, indent=2) + "\n")
