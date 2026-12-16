#!/usr/bin/env python3
"""Prepare exact CI-only leaf-source lock fragments without building or releasing."""
import argparse
import importlib.util
import json
import re
import subprocess
import tarfile
from pathlib import Path, PurePosixPath
from urllib.parse import urlsplit

s = importlib.util.spec_from_file_location("public", Path(__file__).with_name("cache-public-bottles.py"))
public = importlib.util.module_from_spec(s)
s.loader.exec_module(public)
require = public.require
TYPE = {"tar.gz": "gz", "tar.xz": "xz", "tar.bz2": "bz2"}
SAFE_PART = re.compile(r"[A-Za-z0-9_][A-Za-z0-9.+_@-]*\Z")
VERSION = re.compile(r"[0-9][0-9A-Za-z._+-]*\Z")
OUTPUT_NOTICE = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._-]*\.txt\Z")
# Intentionally conservative triage, not a Ruby parser or a legal opinion.
EXTRAS = re.compile(r'''(?:^[ \t]*|;[ \t]*)(resource|patch)\b|(?<![\w])(?:resource|patch)(?=[ \t]*["':(])|^__END__[ \t]*$''', re.M)
RECIPE_URL = re.compile(r'^  url "([^"\n]+)"\n', re.M)
RECIPE_SHA = re.compile(r'^  sha256 "([a-f0-9]{64})"\n', re.M)
MAX_COMPRESSED = 512 * 1024**2
MAX_EXPANDED = 4 * 1024**3
MAX_MEMBERS = 200_000
MAX_NOTICE = 1_000_000


def git(core, *args):
    return subprocess.check_output(["git", "--no-replace-objects", "-C", str(core), *args])


def checked_recipe(core, rev, n, row):
    rel = row["recipe"]
    require(re.fullmatch(r"Formula/[a-z0-9]+/" + re.escape(n) + r"\.rb", rel) and
            public.HEX.fullmatch(row["recipe_sha256"]), f"Unsupported or unpinned recipe path: {n}")
    tracked = git(core, "ls-tree", rev, "--", rel).decode().strip()
    require(re.fullmatch(r"100644 blob [a-f0-9]{40}\t" + re.escape(rel), tracked),
            f"Expected a normal exact pinned recipe: {n}")
    raw = git(core, "show", f"{rev}:{rel}")
    require(0 < len(raw) <= 2_000_000 and public.digest(raw) == row["recipe_sha256"],
            f"Pinned core recipe bytes differ: {n}")
    return raw.decode("utf-8")


def source_identity(n, row, recipe):
    require(VERSION.fullmatch(row["version"]) and row["source_extension"] in TYPE,
            f"Unsupported source version or archive extension: {n}")
    urls = RECIPE_URL.findall(recipe)
    sums = RECIPE_SHA.findall(recipe)
    require(len(urls) == len(sums) == 1 and urls[0] == row["url"] and
            public.HEX.fullmatch(row["sha256"]) and sums[0] == row["sha256"] and
            len(re.findall(r"^  url\b", recipe, re.M)) == 1 and
            len(re.findall(r"^  sha256\b", recipe, re.M)) == 1,
            f"Unknown, nonliteral, or changed primary source: {n}")
    url = urlsplit(row["url"])
    require(url.scheme == "https" and url.hostname and not url.username and not url.password and
            url.port is None and not url.query and not url.fragment and not url.path.endswith("/") and
            re.fullmatch(r"/[A-Za-z0-9._+@/-]+", url.path) and
            all(SAFE_PART.fullmatch(part) for part in url.path.split("/")[1:]),
            f"Unsupported or noncanonical primary source URL: {n}")
    # Supported primary source versions are explicit versioned archives. Brew
    # package revision does not change upstream source file naming.
    version = re.sub(r"_\d+$", "", row["version"])
    leaf = url.path.rsplit("/", 1)[1]
    extra = "." + row["source_extension"]
    require(leaf in {f"{n}-{version}{extra}", f"{n}-v{version}{extra}"} or
            (url.hostname == "github.com" and "/archive/" in url.path and leaf in {version+extra, "v"+version+extra}),
            f"Unsupported or unversioned primary source filename: {n}")
    return f"{n}-{row['version']}-source.{row['source_extension']}"


def checked_member(n, member):
    path = PurePosixPath(member)
    require(str(path) == member and not path.is_absolute() and len(path.parts) >= 2 and
            all(SAFE_PART.fullmatch(part) and part not in (".", "..") for part in path.parts),
            f"Noncanonical or unsafe notice member for {n}: {member}")


def notices(n, row, archive):
    lst = row["notices"]
    require(isinstance(lst, dict) and 1 <= len(lst) <= 20 and len(set(lst.values())) == len(lst),
            f"Select exact nonempty unique notice members: {n}")
    for target, member in lst.items():
        require(OUTPUT_NOTICE.fullmatch(target) and target.startswith(n + "-") and not target.endswith(".rb.txt"),
                f"Unsupported notice output filename: {target}")
        checked_member(n, member)
    require(archive.is_file() and not archive.is_symlink() and 0 < archive.stat().st_size <= MAX_COMPRESSED and
            public.hash_file(archive) == row["sha256"], f"Missing, unsafe or changed source archive: {n}")
    wanted, got = {member: label for label, member in lst.items()}, {}
    total = 0
    with tarfile.open(archive, "r|" + TYPE[row["source_extension"]]) as tar:
        for count, m in enumerate(tar, 1):
            total += m.size
            require(count <= MAX_MEMBERS and 0 <= total <= MAX_EXPANDED, "Source TAR exceeds review bounds")
            member = m.name
            if member not in wanted:
                # An equivalent noncanonical path could hide a second notice.
                canonical = str(PurePosixPath(member))
                require(canonical not in wanted, "Ambiguous noncanonical TAR notice alias: " + member)
                continue
            label = wanted[member]
            require(label not in got and m.isfile() and not m.issparse() and 0 < m.size <= MAX_NOTICE,
                    f"Missing regular, unique license text: {member}")
            with tar.extractfile(m) as f:
                raw = f.read(MAX_NOTICE + 1)
            require(len(raw) == m.size and b"\0" not in raw and raw.strip(), f"Not a bounded text notice: {member}")
            got[label] = {"member": member, "sha256": public.digest(raw), "bytes": m.size}
    require(got.keys() == lst.keys(), f"Missing reviewed exact notice member: {n}")
    return got


def candidate(manifest_path, expected, rev, packages):
    if expected is None:
        require(manifest_path is None, "Candidate manifest requires an exact reviewed SHA-256 pin")
        return None
    require(isinstance(expected, str) and public.HEX.fullmatch(expected) and manifest_path is not None and
            manifest_path.is_file() and not manifest_path.is_symlink() and
            0 < manifest_path.stat().st_size <= public.MAX_MANIFEST and
            public.hash_file(manifest_path) == expected, "Candidate manifest SHA mismatch")
    m = public.parse(manifest_path.read_bytes())
    require(m["schema"] == 1 and m["target"] == public.TARGET and m["core_revision"] == rev and
            m["status"] == "ci-only-candidate-layout" and type(m["run_id"]) is int and m["run_id"] > 0 and
            set(m["bottles"]) == packages.keys(), "Unreviewed candidate manifest target or formula scope")
    for n, pkg in packages.items():
        b = m["bottles"][n]
        require(b["source_recipe_sha256"] == pkg["recipe_sha256"] and b["version"] == pkg["version"] and
                public.HEX.fullmatch(b["sha256"]) and b["filename"] == f'{n}-{pkg["version"]}.{public.TARGET}.bottle.tar.gz'
                and b["dependencies"] == {}, f"Not an exact matched leaf candidate: {n}")
    return {"sha256": expected, "run_id": m["run_id"]}


def plan(review, core, sources, manifest=None):
    require(set(review) == {"schema", "target", "mode", "core_revision", "packages", "candidate_manifest_sha256"} and
            review["schema"] == 1 and review["target"] == public.TARGET and
            review["mode"] == "reviewed-primary-source-lock-fragment-v1" and
            public.REV.fullmatch(review["core_revision"]), "Invalid reviewed source plan")
    rev, pkgs = review["core_revision"], review["packages"]
    require(isinstance(pkgs, dict) and 1 <= len(pkgs) <= 12 and
            git(core, "rev-parse", f"{rev}^{{commit}}").decode().strip() == rev and
            sources.is_dir() and not sources.is_symlink(), "Invalid source review scope")
    bound = candidate(manifest, review["candidate_manifest_sha256"], rev, pkgs)
    approved, observation, blocked = {}, {}, {}
    for n, row in sorted(pkgs.items()):
        require(public.NAME.fullmatch(n) and set(row) == {"version", "recipe", "recipe_sha256",
            "url", "sha256", "source_extension", "notices"}, "Invalid reviewed source row")
        recipe = checked_recipe(core, rev, n, row)
        flags = [{"kind": hit.group(1) or (hit.group().strip() if hit.group().strip() != "__END__" else "embedded-source-data"),
                  "line": recipe.count("\n", 0, hit.start()) + 1}
                 for hit in EXTRAS.finditer(recipe)]
        if flags:
            blocked[n] = {"status": "additional-corresponding-source-review-required", "flags": flags}
            continue
        file = source_identity(n, row, recipe)
        observation[n] = {"source_recipe_sha256": row["recipe_sha256"], "source_filename": file,
                          "notices": notices(n, row, sources / file), "detected_extra_sources": []}
        approved[n] = {k: v for k, v in row.items() if k != "recipe_sha256"}
    return {"schema": 1, "status": ("blocked-extra-corresponding-source" if blocked else "source-evidence-only"),
            "target": public.TARGET, "core_revision": rev, "candidate_manifest": bound,
            "sources": {} if blocked else approved, "verified_source_evidence": observation,
            "blocked": blocked, "build_or_release_authorized": False}


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for k in ("review", "core", "sources"):
        p.add_argument("--" + k, type=Path, required=True)
    p.add_argument("--manifest", type=Path)
    a = p.parse_args()
    try:
        require(a.review.is_file() and not a.review.is_symlink() and
                0 < a.review.stat().st_size <= public.MAX_MANIFEST, "Invalid bounded review document")
        report = plan(public.parse(a.review.read_bytes()), a.core, a.sources, a.manifest)
        print(json.dumps(report, sort_keys=True, indent=2))
        if report["blocked"]:
            p.exit(2, "No source lock entries emitted: review additional corresponding source material.\n")
    except (AttributeError, KeyError, OSError, TypeError, ValueError, tarfile.TarError, subprocess.CalledProcessError) as e:
        p.exit(1, f"Source evidence refused: {e}\n")
