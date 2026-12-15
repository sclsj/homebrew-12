#!/usr/bin/env python3
"""Content-addressed bottle cache index primitives (no network or publication).

A build key describes inputs; a blob digest describes output bytes. Never
assume that two builds with the same inputs produce identical bytes. Refuse
conflicting mappings rather than silently replacing a previously verified one.
"""
import argparse
import hashlib
import json
import re
from pathlib import Path

HEX = re.compile(r"[0-9a-f]{64}\Z")
FIELDS = {"formula", "version", "recipe_sha256", "build_policy_sha256",
          "target", "prefix", "brew_revision", "compiler", "sdk", "host_os",
          "host_tools", "runtime_bottles"}

def digest(value):
    if not isinstance(value, str) or not HEX.fullmatch(value):
        raise ValueError(f"Expected SHA-256, got {value!r}")
    return value

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("ascii")

def build_key(inputs):
    if set(inputs) != FIELDS:
        raise ValueError("Unexpected or missing build inputs")
    for field in FIELDS - {"host_tools", "runtime_bottles"}:
        if not isinstance(inputs[field], str) or not inputs[field]:
            raise ValueError(f"Invalid {field}")
    for field in ("recipe_sha256", "build_policy_sha256"):
        digest(inputs[field])
    if inputs["target"] != "arm64_monterey" or inputs["prefix"] != "/opt/homebrew":
        raise ValueError("Unsupported target or prefix")
    # Both maps must identify exact tool or bottle content, not only versions.
    for field in ("host_tools", "runtime_bottles"):
        if not isinstance(inputs[field], dict):
            raise ValueError(f"Expected mapping for {field}")
        for name, sha in inputs[field].items():
            if not isinstance(name, str) or not name:
                raise ValueError(f"Invalid name in {field}")
            digest(sha)
    return hashlib.sha256(canonical({"schema": 1, "inputs": inputs})).hexdigest()

def sha256_file(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

def register(index, inputs, archive, expected_sha):
    key = build_key(inputs)
    actual = sha256_file(archive)
    if actual != digest(expected_sha):
        raise ValueError("Archive checksum mismatch")
    entry = {"inputs": json.loads(canonical(inputs)), "sha256": actual, "size": archive.stat().st_size}
    if key in index and index[key] != entry:
        raise ValueError("Conflicting output for existing build key")
    index[key] = entry
    return key

def verify(index, inputs, archive):
    key = build_key(inputs)
    entry = index.get(key)
    if entry is None:
        return False
    if build_key(entry["inputs"]) != key or entry["inputs"] != inputs:
        raise ValueError("Cache index input mismatch")
    if archive.stat().st_size != entry["size"] or sha256_file(archive) != digest(entry["sha256"]):
        raise ValueError("Cached blob corrupted")
    return True

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("inputs", type=Path)
    args = parser.parse_args()
    print(build_key(json.loads(args.inputs.read_text())))
