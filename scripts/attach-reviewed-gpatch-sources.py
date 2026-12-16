#!/usr/bin/env python3
"""Explicit caller for the single exact gpatch inline-test source review lane."""
import argparse
import importlib.util
import json
import subprocess
import tarfile
from pathlib import Path


def load(name):
    s = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + ".py"))
    mod = importlib.util.module_from_spec(s)
    s.loader.exec_module(mod)
    return mod


base = load("attach-leaf-sources")
gpatch = load("gpatch-inline-source-proof")


def run(a):
    pin = json.loads(a.lock.read_text())
    gpatch.require(pin.get("inline_gpatch_source_review") == gpatch.POLICY and
                   set(pin["sources"]) == {"gpatch", "scdoc"} and not a.proof.exists() and not a.proof.is_symlink(),
                   "The explicit reviewed exact gpatch/scdoc source lane is required")
    row = pin["sources"]["gpatch"]
    raw = subprocess.check_output(["git", "--no-replace-objects", "-C", str(a.core), "show",
                                   f"{gpatch.CORE}:{gpatch.ROW['recipe']}"])
    proof = gpatch.archive_proof("gpatch", pin["core_revision"], row, raw, a.sources / "gpatch-2.8.1-source.tar.xz")
    base.stage(a.layout, a.lock, a.core, a.sources, a.output, inline_gpatch_review=True)
    a.proof.write_text(json.dumps(proof, sort_keys=True, indent=2) + "\n")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for k in ("layout", "lock", "core", "sources", "output", "proof"):
        p.add_argument("--" + k, type=Path, required=True)
    try:
        run(p.parse_args())
    except (AttributeError, KeyError, OSError, TypeError, ValueError, tarfile.TarError, subprocess.SubprocessError) as e:
        p.exit(1, f"Explicit gpatch source attachment refused: {e}\n")
