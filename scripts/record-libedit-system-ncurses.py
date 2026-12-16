#!/usr/bin/env python3
"""Exact diagnostic inputs and bounded output for an isolated libedit build/pour."""
import argparse
import importlib.util
import json
import re
from pathlib import Path

spec = importlib.util.spec_from_file_location("audit_libedit", Path(__file__).with_name("audit-libedit-system-ncurses.py"))
a = importlib.util.module_from_spec(spec)
spec.loader.exec_module(a)
DIGEST = re.compile(r"[0-9a-f]{64}")
TARGET = "arm64_monterey"
KEG = Path(a.KROOT)
PREFIX = Path("/opt/homebrew")


def inventory(cellar):
    a.require(cellar.is_dir() and not cellar.is_symlink(), "Expected standard real Cellar")
    return sorted(str(k.relative_to(cellar)) for rack in cellar.iterdir() if rack.is_dir() and not rack.is_symlink()
                  for k in rack.iterdir() if k.is_dir() and not k.is_symlink())


def compare_inventory(before, after, installed):
    a.require(isinstance(before, list) and before == sorted(set(before)) and
              isinstance(after, list) and after == sorted(set(after)), "Malformed installed keg inventory")
    own = a.FORMULA + "/" + a.VERSION
    a.require(all(not p.startswith(a.FORMULA + "/") for p in before) and
              set(after) == set(before) | ({own} if installed else set()),
              "Installed keg inventory was not exactly baseline plus expected libedit")
    return {"new_kegs": [own] if installed else []}


def receipt(tab, poured):
    source = tab.get("source", {})
    a.require(tab.get("built_as_bottle") is True and tab.get("poured_from_bottle") is poured and
              tab.get("runtime_dependencies") == [] and source.get("tap") == "homebrew/core" and
              source.get("tap_git_head") == a.CORE and source.get("spec") == "stable" and
              source.get("versions", {}).get("stable") == a.VERSION and
              tab.get("relocated_build_prefix") is None and tab.get("relocated_files") in (None, []),
              "Unexpected exact source/pour receipt or brewed runtime dependency")
    return {"poured_from_bottle": poured, "runtime_dependencies": []}


def bottle(bottles, archive):
    a.require(isinstance(bottles, dict) and len(bottles) == 1, "Expected one original Brew bottle metadata entry")
    entry, = bottles.values()
    formula, raw = entry["formula"], entry["bottle"]
    a.require(formula["name"] == a.FORMULA and formula["pkg_version"] == a.VERSION and
              formula.get("path") == "Library/Taps/homebrew/homebrew-core/" + a.RECIPE and
              formula.get("tap_git_path") == a.RECIPE and formula.get("tap_git_revision") == a.CORE and
              formula.get("tap_git_remote") == "https://github.com/sclsj/homebrew-core.git",
              "Original bottle metadata recipe, provenance, or exact version differs")
    a.require(raw["rebuild"] == 0 and set(raw["tags"]) == {TARGET}, "Not the single fresh requested ARM64 Monterey tag")
    tag = raw["tags"][TARGET]
    normal = f"{a.FORMULA}--{a.VERSION}.{TARGET}.bottle.tar.gz"
    a.require(archive.name == normal and archive.is_file() and not archive.is_symlink() and
              0 < archive.stat().st_size < 50_000_000 and DIGEST.fullmatch(tag["sha256"]) and
              a.sha(archive) == tag["sha256"], "Original exact bottle bytes differ from Brew metadata")
    cello = raw["cellar"]
    a.require(tag.get("cellar", cello) == cello and
              cello in {"/opt/homebrew/Cellar", "any", "any_skip_relocation", ":any", ":any_skip_relocation"},
              "Unexpected unreviewed bottle Cellar label")
    return {"archive_sha256": tag["sha256"], "cellar": cello}


def outcome(raw, raw_meta, evidence, run_id, attempt, head):
    for name in ("validated-target-metadata.json", "rechecked-target-metadata.json", "validated-original-source.json", "host.json",
                 "source-inspect.json", "poured-inspect.json", "source-keg.json", "poured-keg.json",
                 "source-receipt.json", "poured-receipt.json", "source-inventory.json", "poured-inventory.json",
                 "caller-static.json", "caller-dyld.json"):
        a.read(evidence / name)
    a.require(re.fullmatch(r"[1-9][0-9]{0,19}", run_id) and re.fullmatch(r"[1-9][0-9]{0,3}", attempt) and
              re.fullmatch(r"[0-9a-f]{40}", head), "Bad host diagnostic workflow identity")
    label = {"schema": 1, "status": "hosted-source-and-repour-system-ncurses-proof-only",
             "formula": a.FORMULA, "version": a.VERSION, "target": TARGET,
             "run_id": int(run_id), "attempt": int(attempt), "head": head,
             "build_brew": a.BREW, "core": a.CORE, "recipe_sha256": a.RECIPE_SHA, "source_sha256": a.SOURCE_SHA,
             "archive_sha256": raw["archive_sha256"], "brew_bottle_metadata_sha256": a.sha(raw_meta),
             "original_cellar_label": raw["cellar"], "system_provider": a.SYSTEM_CURSES,
             "monterey_abi_verified": False, "monterey_native_runtime_verified": False,
             "release_or_cache_admitted": False}
    label["evidence_sha256"] = {p.name: a.sha(p) for p in sorted(evidence.glob("*.json"))
                                if p.name != "diagnostic-outcome.json"}
    return label


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("mode", choices=("inventory", "compare", "source-receipt", "poured-receipt", "bottle", "caller", "outcome"))
    ap.add_argument("--baseline", type=Path)
    ap.add_argument("--installed", action="store_true")
    ap.add_argument("--metadata", type=Path)
    ap.add_argument("--archive", type=Path)
    ap.add_argument("--arch", type=Path)
    ap.add_argument("--loads", type=Path)
    ap.add_argument("--evidence", type=Path)
    ap.add_argument("--run-id")
    ap.add_argument("--attempt")
    ap.add_argument("--head")
    x = ap.parse_args()
    try:
        if x.mode in {"inventory", "compare"}:
            a.host_curses_guard()
            inv = inventory(PREFIX / "Cellar")
            result = inv if x.mode == "inventory" else compare_inventory(a.read(x.baseline), inv, x.installed)
        elif x.mode in {"source-receipt", "poured-receipt"}:
            result = receipt(a.read(KEG / "INSTALL_RECEIPT.json"), x.mode == "poured-receipt")
        elif x.mode == "bottle":
            result = bottle(a.read(x.metadata), x.archive)
        elif x.mode == "caller":
            result = a.audit_loads(x.arch.read_text(), x.loads.read_text(), smoke=True)
        else:
            result = outcome(bottle(a.read(x.metadata), x.archive), x.metadata, x.evidence, x.run_id, x.attempt, x.head)
        print(json.dumps(result, sort_keys=True, indent=2))
    except (AttributeError, KeyError, OSError, TypeError, ValueError) as e:
        ap.exit(1, f"libedit diagnostic refused: {e}\n")


if __name__ == "__main__":
    main()
