#!/usr/bin/env python3
"""Inventory the formula universe at a pinned core commit without executing recipes."""
import argparse
import json
import re
import subprocess
from pathlib import Path


def inventory(repo, revision):
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("Use a complete core commit SHA")
    def git(*args):
        return subprocess.check_output(["git", "-C", str(repo), *args], text=True)
    if git("rev-parse", f"{revision}^{{commit}}").strip() != revision:
        raise ValueError("Unexpected core revision")
    paths = git("ls-tree", "-r", "-z", "--name-only", revision, "--", "Formula").split("\0")
    entries = []
    for path in paths:
        if not path.endswith(".rb"):
            continue
        if not re.fullmatch(r"Formula/(?:[a-z0-9]+/)+[a-z0-9][a-z0-9+_.@-]*\.rb", path):
            raise ValueError(f"Unknown formula tree layout: {path}")
        entries.append({"formula": Path(path).stem, "path": path})
    names = {entry["formula"] for entry in entries}
    if len(entries) != len(names):
        raise ValueError("Duplicated core formula name")
    if not names:
        raise ValueError("Empty core formula inventory")
    return {"schema": 1, "core_revision": revision, "formula_count": len(entries),
            "scope": "Only core formula files; not casks, aliases, installability or eligibility.",
            "formulae": sorted(entries, key=lambda r: r["formula"])}


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("repo", type=Path)
    cli.add_argument("revision")
    args = cli.parse_args()
    try:
        print(json.dumps(inventory(args.repo, args.revision), indent=2, sort_keys=True))
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        cli.exit(1, f"Inventory failed: {exc}\n")
