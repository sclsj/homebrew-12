#!/usr/bin/env python3
"""Cache a reviewed cross-release CI bottle closure and prove exact unchanged recipes."""
import argparse
import importlib.util
import json
import re
import subprocess
from pathlib import Path

spec = importlib.util.spec_from_file_location("public", Path(__file__).with_name("cache-public-bottles.py"))
public = importlib.util.module_from_spec(spec)
spec.loader.exec_module(public)
require = public.require
CORE_REPO = "https://github.com/sclsj/homebrew-core.git"


def anchored_release(evidence, section):
    require(set(section) == {"baseline", "tag", "manifest_sha256"}, "Unexpected release lock fields")
    baseline = section["baseline"]
    require(isinstance(baseline, str) and re.fullmatch(r"[a-z0-9][a-z0-9-]{1,149}", baseline),
            "Unexpected published baseline name")
    pins = evidence["baselines"][baseline]
    require(evidence["schema"] == 1 and isinstance(pins, dict) and pins and
            isinstance(evidence["events"], list), "Invalid publication evidence schema")
    matching = [e for e in evidence["events"] if e["baseline"] == baseline and e["target"] == public.TARGET
                and e["label"] == "ci-verified" and e.get("public_release")]
    require(len(matching) == 1, "Expected exactly one public CI release evidence event")
    event, = matching
    match = public.TAG.fullmatch(section["tag"])
    require(bool(match) and event["public_release"] == public.PAGE + section["tag"] and
            public.HEX.fullmatch(section["manifest_sha256"]) and
            event["release_manifest_sha256"] == section["manifest_sha256"],
            "Release tag or manifest digest differs from independently tracked public evidence")
    require(isinstance(event["packages"], list) and len(event["packages"]) == len(pins) and
            set(event["packages"]) == set(pins), "Release scope differs from recorded manifest")
    for n, p in pins.items():
        require(public.NAME.fullmatch(n) and public.VERSION.fullmatch(p["version"]) and
                public.HEX.fullmatch(p["sha256"]) and isinstance(p["dependencies"], dict),
                f"Invalid exact published pin for {n}")
        for dep, digest in p["dependencies"].items():
            require(public.NAME.fullmatch(dep) and dep != n and public.HEX.fullmatch(digest),
                    f"Invalid runtime edge for {n}")
    return {**section, "run_id": int(match[1]), "root": public.DOWNLOAD + section["tag"], "pins": pins}


def validate_manifest(raw, spec):
    require(public.digest(raw) == spec["manifest_sha256"], "Public manifest SHA mismatch")
    m = public.parse(raw)
    require(m["schema"] == 1 and m["target"] == public.TARGET and m["run_id"] == spec["run_id"] and
            m["status"] == "ci-only-candidate-layout" and m["release_root_url"] == spec["root"] and
            public.REV.fullmatch(m["core_revision"]), "Invalid public manifest identity or target")
    require(isinstance(m["bottles"], dict) and set(m["bottles"]) == set(spec["pins"]),
            "Manifest bottle coverage differs from recorded release")
    for n, row in m["bottles"].items():
        public.require_unconstrained_bottle(row)
        p = spec["pins"][n]
        require(all(row[k] == p[k] for k in ("sha256", "version", "dependencies")) and
                row["filename"] == f"{n}-{p['version']}.{public.TARGET}.bottle.tar.gz" and
                public.HEX.fullmatch(row["source_recipe_sha256"]) and
                public.HEX.fullmatch(row["release_recipe_sha256"]), "Published bottle or recipe pin changed: " + n)
    require(isinstance(m.get("external_dependencies", {}), dict), "Invalid external dependency claims")
    return m


def exact_external(spec, row):
    public.require_unconstrained_bottle(row)
    return {"release_baseline": spec["baseline"], "release_tag": spec["tag"],
            "release_manifest_sha256": spec["manifest_sha256"],
            "public_url": spec["root"] + "/" + row["filename"],
            **{k: row[k] for k in ("filename", "version", "sha256", "dependencies", "release_recipe_sha256")}}


def index(releases, roots):
    rows, origin = {}, {}
    for spec, m in releases:
        for n, row in m["bottles"].items():
            require(n not in rows, f"Ambiguous formula across released manifests: {n}")
            rows[n] = row
            origin[n] = spec
    externals = {}
    for spec, m in releases:
        external = {}
        for n, row in m["bottles"].items():
            for dep, digest in row["dependencies"].items():
                require(dep in rows and rows[dep]["sha256"] == digest,
                        f"Missing or stale cross-release digest: {n} -> {dep}")
                old = origin[dep]
                if old["tag"] != spec["tag"]:
                    require(old["run_id"] < spec["run_id"], f"Not a prior public release: {n} -> {dep}")
                    external[dep] = exact_external(old, rows[dep])
        externals[spec["tag"]] = external
    for spec, m in releases:
        require(m.get("external_dependencies", {}) == externals[spec["tag"]],
                f"External dependency metadata differs from independent provenance: {spec['tag']}")
    # Validate all manifest records, not just requested artifacts, unless the
    # independently recorded manifest itself excluded a formula.
    public.closure(rows, sorted(rows))
    require(isinstance(roots, dict) and roots and all(n in rows and rows[n]["sha256"] == digest
                for n, digest in roots.items()), "Unexpected or stale requested root")
    ordered = public.closure(rows, sorted(roots))
    require({origin[n]["tag"] for n in ordered} == {spec["tag"] for spec, _ in releases},
            "Selected an unrelated release")
    return rows, origin, ordered


def verify_recipes(lock, core, ordered, rows):
    base, consumer = lock["core_baseline"], lock["core_consumer"]
    require(public.REV.fullmatch(base) and public.REV.fullmatch(consumer) and
            lock["core_repo"] == CORE_REPO, "Invalid reviewed core recipe commits")
    require(set(lock["recipes"]) == set(ordered), "Recipe pins must equal the recursive closure")
    def git(*args):
        return subprocess.check_output(["git", "--no-replace-objects", "-C", str(core), *args])
    require(git("rev-parse", "HEAD").decode().strip() == consumer and
            git("remote", "get-url", "origin").decode().strip() == CORE_REPO, "Wrong consumer checkout")
    git("merge-base", "--is-ancestor", base, consumer)
    for n in ordered:
        rel = lock["recipes"][n]
        require(re.fullmatch(r"Formula/[a-z0-9]+/" + re.escape(n) + r"\.rb", rel), f"Invalid recipe path: {n}")
        expect = rows[n]["release_recipe_sha256"]
        path = core / rel
        require(all(not (core / p).is_symlink() for p in (*Path(rel).parents, rel)) and
                path.is_file() and public.hash_file(path) == expect,
                f"Working tree recipe not exact: {n}")
        for commit in (base, consumer):
            entry = git("ls-tree", commit, "--", rel).decode().strip()
            require(re.fullmatch(r"100644 blob [a-f0-9]{40}\t" + re.escape(rel), entry),
                    f"Nonregular tracked recipe {n}: {commit}")
            require(public.digest(git("show", f"{commit}:{rel}")) == expect,
                    f"Tracked recipe differs for {n}: {commit}")


def materialize(lock, evidence, cache, core, fetch=public.download):
    require(set(lock) == {"schema", "target", "mode", "releases", "roots", "core_repo",
                         "core_baseline", "core_consumer", "recipes"} and lock["schema"] == 1 and
            lock["target"] == public.TARGET and lock["mode"] == "exact-published-cross-release-closure-v1",
            "Unrecognized cross-release cache lock")
    require(isinstance(lock["releases"], list) and 2 <= len(lock["releases"]) <= 64, "Expected a cross-release lock")
    specs = [anchored_release(evidence, item) for item in lock["releases"]]
    for k in ("baseline", "tag", "manifest_sha256", "run_id"):
        require(len({s[k] for s in specs}) == len(specs), f"Duplicate release {k}")
    cache.mkdir(parents=True, exist_ok=True)
    require(cache.is_dir() and not cache.is_symlink(), "Expected a real cache directory")
    released = []
    for s in specs:
        f = public.verified_cache(cache, "manifests", s["manifest_sha256"], "manifest.json",
                                  s["root"], public.MAX_MANIFEST, fetch,
                                  validator=lambda raw: validate_manifest(raw, s))
        released.append((s, validate_manifest(f.read_bytes(), s)))
    rows, origin, ordered = index(released, lock["roots"])
    verify_recipes(lock, core, ordered, rows)
    results = {}
    for n in ordered:
        row, s = rows[n], origin[n]
        path = public.verified_cache(cache, "blobs", row["sha256"], row["filename"],
                                     s["root"], public.MAX_BLOB, fetch)
        results[n] = {**exact_external(s, row), "blob": path.relative_to(cache).as_posix(),
                      "source_recipe_sha256": row["source_recipe_sha256"], "recipe": lock["recipes"][n]}
    return {"schema": 1, "status": "published-cross-release-bytes-and-recipes-verified-only",
            "target": public.TARGET, "roots": lock["roots"], "bottles": results, "order": ordered,
            "core_baseline": lock["core_baseline"], "core_consumer": lock["core_consumer"],
            "build_key_admitted": False, "executor_staging_compatible": False, "abi_or_native_admitted": False}


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for k in ("lock", "evidence", "cache", "core"):
        p.add_argument("--" + k, type=Path, required=True)
    args = p.parse_args()
    try:
        lock, evidence = (public.parse(x.read_bytes()) for x in (args.lock, args.evidence))
        print(json.dumps(materialize(lock, evidence, args.cache, args.core), indent=2))
    except (AttributeError, KeyError, OSError, TypeError, ValueError, subprocess.CalledProcessError) as exc:
        p.exit(1, f"Cross-release cache refused: {exc}\n")
