#!/usr/bin/env python3
"""Materialize a recorded public Monterey release closure; no staging or build admission."""
import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
import tempfile
from pathlib import Path

NAME = re.compile(r"[a-z0-9][a-z0-9+_.@-]*\Z")
VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+_@-]*\Z")
HEX = re.compile(r"[a-f0-9]{64}\Z")
REV = re.compile(r"[a-f0-9]{40}\Z")
TARGET = "arm64_monterey"
PAGE = "https://github.com/sclsj/homebrew-12/releases/tag/"
DOWNLOAD = "https://github.com/sclsj/homebrew-12/releases/download/"
TAG = re.compile(r"monterey-arm64-(?:batch|pilot)-([1-9][0-9]*)\Z")
# Guard the manifest parser and the temporary cache against oversized content.
MAX_MANIFEST = 4 * 1024 * 1024
MAX_BLOB = 1024 * 1024 * 1024


def require(ok, message):
    if not ok:
        raise ValueError(message)


def unique(pairs):
    result = {}
    for k, v in pairs:
        require(k not in result, f"Duplicate JSON key: {k}")
        result[k] = v
    return result


def parse(data):
    return json.loads(data, object_pairs_hook=unique)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def hash_file(file):
    h = hashlib.sha256()
    with file.open("rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def release_spec(evidence, baseline):
    require(evidence["schema"] == 1 and isinstance(evidence["events"], list), "Unsupported evidence")
    expected = evidence["baselines"][baseline]
    require(isinstance(expected, dict) and expected, "Empty baseline")
    public = [e for e in evidence["events"] if e["baseline"] == baseline and
              e["target"] == TARGET and e["label"] == "ci-verified" and e.get("public_release")]
    require(len(public) == 1, "Expected exactly one recorded public CI release for baseline")
    event, = public
    require(event["public_release"].startswith(PAGE), "Unexpected release repository")
    tag = event["public_release"][len(PAGE):]
    match = TAG.fullmatch(tag)
    require(bool(match), "Unrecognized public release tag")
    require(HEX.fullmatch(event["release_manifest_sha256"]), "Missing released manifest hash")
    packages = event["packages"]
    require(isinstance(packages, list) and len(packages) == len(expected) and
            set(packages) == set(expected), "Release event coverage differs from baseline")
    for name, record in expected.items():
        require(NAME.fullmatch(name) and VERSION.fullmatch(record["version"]) and
                HEX.fullmatch(record["sha256"]), f"Malformed baseline pin for {name}")
        deps = record["dependencies"]
        require(isinstance(deps, dict), f"Malformed dependency map for {name}")
        for dep, pin in deps.items():
            require(dep in expected and dep != name and pin == expected[dep]["sha256"],
                    f"Unresolved dependency pin: {name} -> {dep}")
    return {
        "root": DOWNLOAD + tag, "tag": tag, "run_id": int(match[1]),
        "manifest_sha256": event["release_manifest_sha256"], "pins": expected,
    }


def require_unconstrained_bottle(row):
    # The generic cache report has no prefix/Cellar contract. A manifest
    # declaring one needs a separate reviewed fixed-location intake.
    require(isinstance(row, dict) and "bottle_constraints" not in row,
            "Constrained bottle requires separate fixed-location cache policy")


def validate_manifest(raw, spec):
    require(digest(raw) == spec["manifest_sha256"], "Public release manifest hash mismatch")
    manifest = parse(raw)
    require(manifest["schema"] == 1 and manifest["target"] == TARGET and
            manifest["release_root_url"] == spec["root"] and
            manifest["run_id"] == spec["run_id"] and REV.fullmatch(manifest["core_revision"]),
            "Public manifest identity differs from recorded release")
    bottles = manifest["bottles"]
    require(isinstance(bottles, dict) and bottles.keys() == spec["pins"].keys(),
            "Public manifest closure differs from baseline")
    for name, expected in spec["pins"].items():
        bottle = bottles[name]
        require_unconstrained_bottle(bottle)
        for key in ("version", "sha256", "dependencies"):
            require(bottle[key] == expected[key], f"{name}: public {key} differs from baseline")
        filename = f"{name}-{expected['version']}.{TARGET}.bottle.tar.gz"
        require(bottle["filename"] == filename, f"{name}: unexpected archive filename")
    # Reject a corrupt/unproven graph anywhere, not just for the chosen roots.
    closure(bottles, list(bottles))
    return manifest


def closure(bottles, requested):
    require(bool(requested) and len(set(requested)) == len(requested) and
            all(NAME.fullmatch(n) and n in bottles for n in requested), "Unexpected requested roots")
    done, active, ordered = set(), set(), []

    def walk(name):
        require(name not in active, f"Dependency cycle at {name}")
        if name in done:
            return
        active.add(name)
        for dep in sorted(bottles[name]["dependencies"]):
            walk(dep)
        active.remove(name)
        ordered.append(name)
        done.add(name)

    for name in sorted(requested):
        walk(name)
    return ordered


def download(url, output, limit):
    subprocess.run(["/usr/bin/curl", "--disable", "--fail", "--silent", "--show-error",
                    "--location", "--max-redirs", "5", "--proto", "=https", "--proto-redir", "=https",
                    "--connect-timeout", "15", "--max-time", "300", "--max-filesize", str(limit),
                    "--output", str(output), url], check=True)


def verified_cache(root, directory, key, filename, root_url, limit, fetch, validator=None):
    """Reuse a verified local object or install atomically without overwriting."""
    require(HEX.fullmatch(key), "Invalid object key")
    sub = root / directory
    try:
        sub.mkdir()
    except FileExistsError:
        pass
    require(sub.is_dir() and not sub.is_symlink(), "Cache category must be a real directory")
    dst = sub / (key + (".json" if directory == "manifests" else ".tar.gz"))

    def verify(file, *, stored=False):
        st = file.lstat()
        require(stat.S_ISREG(st.st_mode) and 0 < st.st_size <= limit,
                "Cache object is not a bounded regular file")
        require(hash_file(file) == key, f"Content hash mismatch: {filename}")
        if stored:
            require(st.st_mode & 0o222 == 0, "Stored cache object is writable")
        if validator is not None:
            validator(file.read_bytes())

    if dst.exists() or dst.is_symlink():
        verify(dst, stored=True)
        return dst
    # Only link into the digest namespace after byte and schema verification.
    # Linking (rather than replacing) does not silently clobber a concurrent
    # mapping. This assumes a caller-owned local cache, not a hostile writer.
    fd, tmpname = tempfile.mkstemp(prefix=".partial-", dir=sub)
    os.close(fd)
    tmp = Path(tmpname)
    try:
        fetch(root_url + "/" + filename, tmp, limit)
        verify(tmp)
        tmp.chmod(0o444)
        try:
            os.link(tmp, dst)
        except FileExistsError:
            verify(dst, stored=True)
    finally:
        tmp.unlink(missing_ok=True)
    return dst


def materialize(evidence, baseline, requested, cache, fetch=download):
    spec = release_spec(evidence, baseline)
    order = closure(spec["pins"], requested)
    cache.mkdir(parents=True, exist_ok=True)
    require(cache.is_dir() and not cache.is_symlink(), "Cache root must be a real directory")
    manifest_file = verified_cache(cache, "manifests", spec["manifest_sha256"], "manifest.json",
                                   spec["root"], MAX_MANIFEST, fetch,
                                   validator=lambda raw: validate_manifest(raw, spec))
    manifest = validate_manifest(manifest_file.read_bytes(), spec)
    results = {}
    for name in order:
        bottle = manifest["bottles"][name]
        path = verified_cache(cache, "blobs", bottle["sha256"], bottle["filename"],
                              spec["root"], MAX_BLOB, fetch)
        results[name] = {"version": bottle["version"], "sha256": bottle["sha256"],
                         "dependencies": bottle["dependencies"],
                         "blob": path.relative_to(cache).as_posix()}
    return {"schema": 1, "status": "published-dependency-bytes-verified-only",
            "target": TARGET, "release_tag": spec["tag"], "verified_roots": sorted(requested),
            "release_manifest_sha256": spec["manifest_sha256"], "bottles": results,
            "build_key_admitted": False, "executor_staging_compatible": False,
            "abi_or_native_admitted": False}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", type=Path)
    parser.add_argument("baseline")
    parser.add_argument("cache", type=Path)
    parser.add_argument("roots", nargs="+")
    args = parser.parse_args()
    try:
        evidence = parse(args.evidence.read_bytes())
        print(json.dumps(materialize(evidence, args.baseline, args.roots, args.cache), indent=2))
    except (AttributeError, KeyError, TypeError, ValueError, OSError, subprocess.CalledProcessError) as exc:
        parser.exit(1, f"Public dependency cache refused: {exc}\n")
