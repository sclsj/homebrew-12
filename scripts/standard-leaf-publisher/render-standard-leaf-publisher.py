#!/usr/bin/env python3
"""Render, but never run/install, an already reviewed standard publisher."""
import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
TEMPLATE = HERE / "fixtures/three.workflow.txt"
TEMPLATE_SHA = "b6f7c593995420a7c19bc9097cc4f116726f36e1ef08da3e89c6261935cad250"
CORE = "a3533922a798949706845bbaf0a03f642ef1f7da"
STANDARD_NOTE = "They built, poured and passed formula smoke tests on hosted macOS 15 while Homebrew selected the Monterey target."
CMAKE_NOTE = "They built with CMake on hosted macOS 15, poured and passed the original formula smoke tests while Homebrew selected the Monterey target."
SINGLE_NOTE = "This bottle built, poured and passed the original formula smoke tests on hosted macOS 15 while Homebrew selected the Monterey target."
SINGLE_CMAKE_NOTE = "This bottle built with CMake on hosted macOS 15, poured and passed the original formula smoke tests while Homebrew selected the Monterey target."
NAME = r"[a-z][a-z0-9]*(?:[-_][a-z0-9]+)*"
VERSION = r"(?:[0-9]{8}|0[0-9]{2}|[0-9]+(?:\.[0-9]+){1,4}(?:[a-z][0-9]*)?)"
SAFE_FILE = r"[A-Za-z0-9][A-Za-z0-9._+-]{0,160}"
LIMIT = 65536


def want(test, reason):
    if not test:
        raise ValueError(reason)


def matches(pattern, value):
    return isinstance(value, str) and re.fullmatch(pattern, value, flags=re.ASCII) is not None


def integer(n):
    return type(n) is int and 0 < n < 10**17


def shape(o, keys):
    return isinstance(o, dict) and o.keys() == set(keys.split())


def unique(items):
    out = {}
    for k, v in items:
        want(k not in out, "duplicate-json-key")
        out[k] = v
    return out


def load(raw):
    want(0 < len(raw) <= LIMIT, "input-size")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique)


def official_https(s):
    if not matches(r"https://[\x21-\x7e]{1,1024}", s):
        return False
    u = urlsplit(s)
    return (matches(r"[A-Za-z0-9.-]+", u.netloc) and u.path.startswith("/") and
            not u.fragment and not u.query and "\\" not in u.path)


def read_bounded(path):
    with path.open("rb") as f:
        return f.read(LIMIT + 1)


def validate(lock_raw, binding_raw):
    lock, binding = load(lock_raw), load(binding_raw)
    want(shape(lock, "schema run_id core_revision ci_artifact sources"), "not-standard-lock-schema")
    want(type(lock["schema"]) is int and lock["schema"] == 1 and
         integer(lock["run_id"]) and lock["core_revision"] == CORE, "not-reviewed-standard-core")
    a = lock["ci_artifact"]
    want(shape(a, "id name sha256 workflow") and integer(a["id"]) and matches(r"[0-9a-f]{64}", a["sha256"]) and
         a["name"] == "monterey-closed-cohort-evidence" and
         a["workflow"] == ".github/workflows/monterey-closed-cohort.yml", "not-standard-ci-artifact")
    roots = lock["sources"]
    want(isinstance(roots, dict) and 1 <= len(roots) <= 5, "not-standard-one-five-root-cohort")
    asset_count = 3  # SHA256SUMS, manifest.json, SOURCE-PROVENANCE.json
    notice_assets = set()
    for name, v in roots.items():
        want(matches(NAME, name) and len(name) <= 50 and
             shape(v, "recipe version url sha256 source_extension notices"), "invalid-locked-root")
        shard = "lib" if name.startswith("lib") else name[0]
        want(v["recipe"] == f"Formula/{shard}/{name}.rb" and matches(VERSION, v["version"]) and
             len(v["version"]) <= 35 and official_https(v["url"]) and
             matches(r"[0-9a-f]{64}", v["sha256"]) and
             v["source_extension"] in ("tar.gz", "tar.xz", "tar.bz2", "zip"), "invalid-locked-source")
        want(isinstance(v["notices"], dict) and len(v["notices"]) > 0, "missing-locked-notices")
        asset_count += 3 + len(v["notices"])  # bottle, source, recipe, notices
        want(asset_count <= 100, "release-assets-exceed-one-reviewed-api-page")
        for asset, member in v["notices"].items():
            want(matches(SAFE_FILE, asset) and asset.startswith(name + "-") and asset.endswith(".txt") and
                 isinstance(member, str) and 0 < len(member) <= 250 and
                 all(matches(SAFE_FILE, seg) and seg not in (".", "..") for seg in member.split("/")),
                 "invalid-locked-notice")
            want(asset not in notice_assets, "duplicate-locked-notice-asset")
            notice_assets.add(asset)
    want(shape(binding, "schema lock_sha256 source_run_id legacy_run_id legacy_head artifact_id artifact_name artifact_sha256 notes_profile"),
         "not-reviewed-legacy-binding-schema")
    want(type(binding["schema"]) is int and binding["schema"] == 1 and
         binding["lock_sha256"] == hashlib.sha256(lock_raw).hexdigest() and
         integer(binding["source_run_id"]) and binding["source_run_id"] == lock["run_id"], "legacy-binding-lock-mismatch")
    want(integer(binding["legacy_run_id"]) and binding["legacy_run_id"] > lock["run_id"] and
         matches(r"[0-9a-f]{40}", binding["legacy_head"]) and
         integer(binding["artifact_id"]) and binding["artifact_id"] != a["id"] and
         binding["artifact_name"] == "reviewed-leaf-release-ready" and
         matches(r"[0-9a-f]{64}", binding["artifact_sha256"]), "invalid-legacy-artifact-binding")
    want(binding["notes_profile"] in ("standard", "cmake-host-only"), "invalid-reviewed-notes-profile")
    return lock, binding


def english(items):
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1]


def render(lock_raw, binding_raw):
    lock, binding = validate(lock_raw, binding_raw)
    raw = read_bounded(TEMPLATE)
    want(hashlib.sha256(raw).hexdigest() == TEMPLATE_SHA, "immutable-reviewed-template-mismatch")
    t = raw.decode("ascii")
    roots = sorted(lock["sources"])
    versions = {n: lock["sources"][n]["version"] for n in roots}
    names = ["ToFroDOS" if n == "tofrodos" else n for n in roots]
    titled = english(names)
    noted = english([f"{d} {versions[n]}" for n,d in zip(roots,names)])
    cmake = binding["notes_profile"] == "cmake-host-only"
    if len(roots) == 1:
        title_edit = ("double-conversion, llhttp and nsync cohort CI-only candidates",
                      titled + " CI-only candidate", 2)
        note_edit = ("CI-only experimental ARM64 bottle candidates for double-conversion 3.4.0, llhttp 9.5.0 and nsync 1.30.0.",
                     "CI-only experimental ARM64 bottle candidate for " + noted + ".", 1)
        proof_note = SINGLE_CMAKE_NOTE if cmake else SINGLE_NOTE
    else:
        title_edit = ("double-conversion, llhttp and nsync cohort", titled + " cohort", 2)
        note_edit = ("double-conversion 3.4.0, llhttp 9.5.0 and nsync 1.30.0.", noted + ".", 1)
        proof_note = CMAKE_NOTE if cmake else STANDARD_NOTE
    # Replace only documented fields in the reviewed template. Expected occurrence
    # counts protect against accidental broadened or unfilled substitutions.
    edits = (
        title_edit,
        note_edit,
        (CMAKE_NOTE, proof_note, 1),
        ('{"double-conversion","llhttp","nsync"}',
         "{" + ",".join(json.dumps(n) for n in roots) + "}", 1),
        ('{"double-conversion":"3.4.0","llhttp":"9.5.0","nsync":"1.30.0"}',
         json.dumps(versions, separators=(",", ":")), 1),
        ("49898166459", str(lock["run_id"]), 6),
        ("4d3f294dc97eec068eabac0b72f288f764f2149b", binding["legacy_head"], 3),
        ("17046256956", str(binding["artifact_id"]), 1),
        ("49899274156", str(binding["legacy_run_id"]), 1),
        ("bb9cf1bb431c300f2c1f229844754fe2921d327dca945fb6d19e8ba9e9da40f5",
         binding["artifact_sha256"], 1),
    )
    for old, _, count in edits:
        want(t.count(old) == count, "immutable-reviewed-field-mismatch")
    # One-pass replacement: validated new values cannot become replacement inputs.
    table = {old: new for old, new, _ in edits}
    p = re.compile("|".join(re.escape(old) for old in sorted(table, key=lambda v: -len(v))))
    return p.sub(lambda m: table[m[0]], t).encode("ascii")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("reviewed_lock", type=Path)
    p.add_argument("reviewed_legacy_binding", type=Path)
    a = p.parse_args()
    try:
        out = render(read_bounded(a.reviewed_lock), read_bounded(a.reviewed_legacy_binding))
    except (ValueError, OSError, UnicodeError, RecursionError):
        p.exit(2, "Refusing to render: invalid input or reviewed template. No workflow produced.\n")
    sys.stdout.buffer.write(out)


if __name__ == "__main__":
    main()
