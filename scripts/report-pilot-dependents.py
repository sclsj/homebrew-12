#!/usr/bin/env python3
"""Read Homebrew receipts for likely reverse dependencies; never run Brew or write."""
import argparse
import json
from pathlib import Path

PILOT = frozenset(("brotli", "jq", "lz4", "lzo", "oniguruma", "squashfs", "xz", "zstd"))


def pilot_dependency(entry):
    if not isinstance(entry, dict) or not isinstance(entry.get("full_name"), str):
        raise ValueError("Malformed runtime dependency entry")
    full = entry["full_name"]
    return full[len("homebrew/core/"):] if full.startswith("homebrew/core/") else full


def report(prefix):
    cellar = prefix / "Cellar"
    if not cellar.is_dir() or cellar.is_symlink():
        raise ValueError(f"Expected a real Cellar directory under {prefix}")
    matches, unreadable = [], []
    installed = {}
    counted = 0
    for formula in sorted(cellar.iterdir()):
        if not formula.is_dir() or formula.is_symlink():
            continue
        opt = prefix / "opt" / formula.name
        selected = opt.resolve() if opt.is_symlink() else None
        for keg in sorted(formula.iterdir()):
            if not keg.is_dir() or keg.is_symlink():
                continue
            counted += 1
            key = f"{formula.name}/{keg.name}"
            try:
                receipt = keg / "INSTALL_RECEIPT.json"
                if receipt.is_symlink():
                    raise ValueError("Symlinked receipt")
                data = json.loads(receipt.read_text(encoding="utf-8"))
                if not isinstance(data, dict):
                    raise ValueError("Malformed receipt")
                entries = data.get("runtime_dependencies")
                if not isinstance(entries, list):
                    raise ValueError("Receipt has no usable runtime dependency list")
                deps = sorted(PILOT.intersection(map(pilot_dependency, entries)))
                if deps and formula.name not in PILOT:
                    matches.append({"keg": key, "active_opt": selected == keg, "uses": deps})
            except (OSError, ValueError):
                unreadable.append(key)
            if formula.name in PILOT:
                installed.setdefault(formula.name, []).append(
                    {"version": keg.name, "active_opt": selected == keg})
    return {"installed_pilot": installed, "receipt_matches": matches,
            "missing_or_unusable_receipts": unreadable, "kegs_checked": counted,
            "scope": "Recorded runtime dependency names only; does not prove ABI or discover "
                     "unrecorded, unmanaged, linked-at-runtime, or external consumers."}


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("prefix", type=Path, help="Local Homebrew prefix (read only)")
    args = cli.parse_args()
    try:
        print(json.dumps(report(args.prefix.resolve(strict=True)), indent=2))
    except (OSError, ValueError) as exc:
        cli.exit(1, f"{exc}\n")
