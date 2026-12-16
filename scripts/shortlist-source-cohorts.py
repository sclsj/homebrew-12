#!/usr/bin/env python3
"""Conservatively order source-only review candidates from pinned core bytes.

This is a static shortlist, not a Ruby parser, dependency proof, build lock,
test result, or publication approval. Use the live reviewed-cohort resolver.
"""
import argparse
from collections import Counter
import hashlib
import importlib.util
import json
import re
import subprocess
from pathlib import Path
from urllib.parse import urlsplit

spec = importlib.util.spec_from_file_location(
    "inventory", Path(__file__).with_name("inventory-core.py"))
catalog = importlib.util.module_from_spec(spec)
spec.loader.exec_module(catalog)

NAME = re.compile(r"[a-z0-9][a-z0-9+_.@-]*\Z")
HASH = re.compile(r"[a-f0-9]{64}\Z")
REV = re.compile(r"[a-f0-9]{40}\Z")
VERSION = re.compile(r"[0-9][0-9A-Za-z.+_-]*\Z")
ARCHIVE = re.compile(r"\.(tar\.(?:gz|xz|bz2))\Z")
BARRIERS = {
    "visible-dependency-or-requirement-directive": r"\b(?:depends_on|uses_from_macos|Requirement)\b",
    "visible-extra-input-directive": r"\b(?:resource|patch|stable)\s+(?:[\'\"\(:]|do\b)",
    "embedded-or-generated-recipe": r"^\s*__END__\s*$|\b(?:eval|class_eval|instance_eval|define_method|send)\s*\(",
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique_object(pairs):
    obj = {}
    for k, v in pairs:
        require(k not in obj, f"Duplicate JSON key: {k}")
        obj[k] = v
    return obj


def read(path):
    return json.loads(path.read_text(), object_pairs_hook=unique_object)


def exclusions(evidence, quarantine, reserve):
    require(evidence["schema"] == quarantine["schema"] == 1 and
            isinstance(evidence["baselines"], dict) and isinstance(evidence["events"], list) and
            isinstance(quarantine["observations"], list), "Unexpected evidence schemas")
    # Existing public pilot has no public_release on its original events.
    public_baselines = {"public-pilot"} if "public-pilot" in evidence["baselines"] else set()
    for event in evidence["events"]:
        if event.get("public_release") and event["target"] == "arm64_monterey":
            public_baselines.add(event["baseline"])
    published = set()
    for baseline in public_baselines:
        blobs = evidence["baselines"][baseline]
        require(isinstance(blobs, dict) and bool(blobs), f"Missing public baseline: {baseline}")
        for name, asset in blobs.items():
            require(NAME.fullmatch(name) and HASH.fullmatch(asset["sha256"]),
                    f"Malformed published pin for {name}")
            published.add(name)
    blocked = set()
    for q in quarantine["observations"]:
        if q["target"] == "arm64_monterey":
            name = q["formula"]
            require(NAME.fullmatch(name) and isinstance(q["state"], str) and
                    q["state"].startswith("quarantined-"), "Unexpected Monterey quarantine row")
            blocked.add(name)
    reserved = set()
    for lock in reserve:
        require(lock["schema"] == 1 and lock["target"] == "arm64_monterey" and
                isinstance(lock["formulas"], dict), "Expected a reviewed cohort reservation lock")
        for name in lock["formulas"]:
            require(NAME.fullmatch(name), "Invalid reserved formula")
            reserved.add(name)
    return {"published": published, "quarantined": blocked, "reserved": reserved}


def scan(raw):
    text = raw.decode("utf-8")
    text = re.sub(r"^\s*#.*$", "", text, flags=re.M)
    # Report broad lexical markers conservatively, including in inactive Ruby
    # branches. The absence of a marker is not dependency evidence.
    # Explicit SPDX license and source pins must be literal and unambiguous.
    for reason, pattern in BARRIERS.items():
        if re.search(pattern, text, re.M):
            return reason, None
    if not re.search(r"^  deny_network_access!\s*$", text, re.M):
        return "no-default-network-denial-declaration", None

    def literal(field):
        matches = re.findall(r'^  ' + re.escape(field) + r' "([^"\n]+)"\s*$', text, re.M)
        num = len(re.findall(r"^  " + re.escape(field) + r"\b", text, re.M))
        return matches[0] if len(matches) == num == 1 else None

    url, sha, license_ = map(literal, ("url", "sha256", "license"))
    if url is None or sha is None or license_ is None or not HASH.fullmatch(sha):
        return "ambiguous-source-or-license", None
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.+-]*", license_):
        return "nonliteral-or-complex-license", None
    uri = urlsplit(url)
    if (uri.scheme != "https" or not uri.hostname or uri.username or uri.password or uri.query or uri.fragment
        or not re.fullmatch(r"https://[A-Za-z0-9._~/%+-]+", url)):
        return "unsupported-primary-url", None
    extension = ARCHIVE.search(uri.path)
    if not extension:
        return "unsupported-source-archive", None
    explicit = re.findall(r"^  version\b.*$", text, re.M)
    version = literal("version")
    if explicit and (version is None or not VERSION.fullmatch(version)):
        return "ambiguous-version", None
    if not version:
        filename = uri.path.rsplit("/", 1)[-1][: -len(extension[0])]
        guessed = re.search(r"(?:^|[-_])v?([0-9]+(?:\.[0-9]+){1,4}[A-Za-z0-9]*)$", filename)
        if not guessed:
            return "no-version-hint", None
        version = guessed[1]
    revisions = re.findall(r"^  revision\b.*$", text, re.M)
    if revisions:
        match = re.fullmatch(r"  revision ([1-9][0-9]*)", revisions[0])
        if len(revisions) != 1 or not match:
            return "ambiguous-revision", None
        version += "_" + match[1]
    return "review-candidate", {"version_hint_not_brew_metadata": version, "source_url": url,
                                "source_sha256": sha, "source_extension": extension[1],
                                "declared_license": license_}


def shortlist(repo, revision, exclude, chunk):
    require(type(chunk) is int and 1 <= chunk <= 12, "Batch size must be one to twelve")
    info = catalog.inventory(repo, revision)
    require(REV.fullmatch(info["core_revision"]), "Unexpected git revision")
    counters = Counter()
    rows = []
    proc = subprocess.Popen(["git", "-C", str(repo), "cat-file", "--batch"],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    with proc:
        try:
            for formula in info["formulae"]:
                name, path = formula["formula"], formula["path"]
                excluded = next((label for label, names in exclude.items() if name in names), None)
                if excluded:
                    counters[excluded] += 1
                    continue
                if path not in (f"Formula/{name[0]}/{name}.rb", f"Formula/lib/{name}.rb"):
                    counters["unsupported-reviewed-cohort-path"] += 1
                    continue
                request = f"{revision}:{path}\n".encode("ascii")
                proc.stdin.write(request)
                proc.stdin.flush()
                header = proc.stdout.readline().strip()
                match = re.fullmatch(rb"[a-f0-9]{40} blob ([0-9]+)", header)
                require(bool(match), f"No pinned recipe bytes for {path}")
                nbytes = int(match[1])
                require(0 < nbytes <= 2_000_000, f"Unexpected recipe size for {path}")
                raw = proc.stdout.read(nbytes)
                require(len(raw) == nbytes and proc.stdout.read(1) == b"\n", f"Truncated recipe: {path}")
                status, found = scan(raw)
                counters[status] += 1
                if found is not None:
                    rows.append({"formula": name, "path": path,
                                 "recipe_sha256": hashlib.sha256(raw).hexdigest(), **found})
        finally:
            proc.stdin.close()
        require(proc.wait() == 0, "Could not read pinned git blobs")
    return {"schema": 1, "core_revision": revision, "status": "static-shortlist-only",
            "scope": "No Ruby execution, dependency resolution, approval, compatibility, or release proof.",
            "formula_count": info["formula_count"], "counts": dict(sorted(counters.items())),
            "review_batches": [rows[i:i + chunk] for i in range(0, len(rows), chunk)]}


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("core", type=Path)
    p.add_argument("revision")
    p.add_argument("--evidence", type=Path, required=True)
    p.add_argument("--quarantine", type=Path, required=True)
    p.add_argument("--reserve-lock", type=Path, action="append", default=[])
    p.add_argument("--batch-size", type=int, default=5)
    args = p.parse_args()
    try:
        blocked = exclusions(read(args.evidence), read(args.quarantine),
                             [read(path) for path in args.reserve_lock])
        print(json.dumps(shortlist(args.core, args.revision, blocked, args.batch_size), indent=2))
    except (AttributeError, KeyError, OSError, TypeError, ValueError, subprocess.CalledProcessError) as exc:
        p.exit(1, f"Shortlist refused: {exc}\n")
