#!/usr/bin/env python3
"""Record a single fresh hosted chibi-scheme diagnostic, never publish it."""
import argparse
import importlib.util
import json
import os
import platform
import re
import subprocess
import tarfile
from pathlib import Path

s = importlib.util.spec_from_file_location("diagnostic", Path(__file__).with_name("diagnose-fixed-cellar.py"))
d = importlib.util.module_from_spec(s)
s.loader.exec_module(d)
p, require = d.p, d.require
FORMULA, VERSION = "chibi-scheme", "0.12"
CORE = "a3533922a798949706845bbaf0a03f642ef1f7da"
BREW = "b8443ca5951c6e793802490f83ebfab3c45aa338"
RECIPE = "Formula/c/chibi-scheme.rb"
RECIPE_SHA = "1582bf7cb5d88c999bb12bdbfaf78ed33ab6669238b9f834ac97bdc650eec184"
URL = "https://github.com/ashinn/chibi-scheme/archive/refs/tags/0.12.tar.gz"
SOURCE_SHA = "b70a1147bc70a0f90df3fb6081bc99808237fd17a9accf9ee7a2cc20d95a4df0"
COPYING = "chibi-scheme-0.12/COPYING"
COPYING_SHA = "86805fe7af1bd20d5f5050d86c61d6fe038452cb08c6106a08761e010d37da43"
COPYING_SIZE = 1394
REJECTED = 49844683156
STEM = f"{FORMULA}--{VERSION}.{d.TARGET}.bottle"


def cmd(*args):
    return subprocess.check_output([str(arg) for arg in args])


def git(path, *args):
    return cmd("git", "--no-replace-objects", "-C", path, *args)


def live(core, brew, source, environ=os.environ):
    require(environ.get("GITHUB_ACTIONS") == "true" and environ.get("RUNNER_ENVIRONMENT") == "github-hosted" and
            environ.get("GITHUB_REPOSITORY") == "sclsj/homebrew-12" and
            platform.system() == "Darwin" and platform.machine() == "arm64" and
            environ.get("HOMEBREW_FAKE_MACOS") == environ.get("MACOSX_DEPLOYMENT_TARGET") == "12.0" and
            all(environ.get(k) == "1" for k in ("HOMEBREW_NO_INSTALL_FROM_API", "HOMEBREW_NO_AUTO_UPDATE",
                                                 "HOMEBREW_NO_INSTALL_CLEANUP")),
            "Use only disposable hosted ARM64 macOS with the explicit Monterey selection")
    require(not any(k in environ for k in ("HOMEBREW_RELOCATE_BUILD_PREFIX", "HOMEBREW_FORCE_BOTTLE",
                                           "HOMEBREW_BOTTLE_DOMAIN", "HOMEBREW_ARTIFACT_DOMAIN")),
            "Unapproved relocation, force or bottle domain environment override")
    run, attempt, head = int(environ["GITHUB_RUN_ID"]), int(environ["GITHUB_RUN_ATTEMPT"]), environ["GITHUB_SHA"]
    require(run > REJECTED and attempt > 0 and p.REV.fullmatch(head), "Not a fresh exact run")
    require(str(brew) == "/opt/homebrew/bin/brew" and
            cmd(brew, "--prefix").decode().strip() == d.PREFIX and
            cmd(brew, "--cellar").decode().strip() == d.CELLAR,
            "Use only the observed standard Brew prefix and Cellar")
    for path, sha in ((brew.parent.parent, BREW), (core, CORE)):
        require(git(path, "rev-parse", "HEAD").decode().strip() == sha and
                not git(path, "status", "--porcelain", "--untracked-files=no"),
                "Actual Brew/core checkout or tracked files differ")
    pinned = git(core, "show", f"{CORE}:{RECIPE}")
    recipe = core / RECIPE
    require(recipe.resolve() == core.resolve() / RECIPE and recipe.read_bytes() == pinned and
            p.digest(pinned) == RECIPE_SHA and f'  url "{URL}"\n'.encode() in pinned and
            f'  sha256 "{SOURCE_SHA}"\n'.encode() in pinned and not
            re.search(rb"(?m)^\s*(?:resource|patch)\b", pinned), "Wrong exact leaf source recipe")
    cache = Path(environ["HOMEBREW_CACHE"]).resolve(strict=True)
    resolved = source.resolve(strict=True)
    require(resolved.is_relative_to(cache) and d.bounded(resolved, 20_000_000) and
            p.hash_file(resolved) == SOURCE_SHA, "Wrong source cache bytes for the exact chibi-scheme recipe")
    # Check that this is still Brew's loaded primary source object, not a
    # caller-provided candidate file from some other run.
    actual_cache = Path(cmd(brew, "--cache", "--build-from-source", f"homebrew/core/{FORMULA}").decode().strip())
    require(actual_cache.resolve(strict=True) == resolved, "Source path differs from Brew's primary cache path")
    return {"schema": 1, "scope": "fresh-hosted-cellar-diagnosis-only", "run_id": run, "run_attempt": attempt,
            "workflow_head": head, "formula": FORMULA, "target": d.TARGET, "runner_environment": "github-hosted",
            "host_arch": "arm64", "monterey_fake": "12.0", "brew_sha": BREW, "core_revision": CORE,
            "prefix": d.PREFIX, "cellar": d.CELLAR, "relocation_override": None,
            "recipe_sha256": RECIPE_SHA, "consumed_source_sha256": SOURCE_SHA}


def source_notice(source):
    require(p.hash_file(source) == SOURCE_SHA, "Wrong original source archive")
    with tarfile.open(source, "r:gz") as t:
        rows = [m for m in t.getmembers() if m.name == COPYING]
        require(len(rows) == 1 and rows[0].isfile() and not rows[0].issparse() and rows[0].size == COPYING_SIZE,
                "Missing exact regular upstream COPYING notice")
        with t.extractfile(rows[0]) as fp:
            raw = fp.read(COPYING_SIZE + 1)
    require(len(raw) == COPYING_SIZE and p.digest(raw) == COPYING_SHA, "Exact upstream COPYING bytes differ")
    return {"member": COPYING, "bytes": COPYING_SIZE, "sha256": COPYING_SHA, "source_sha256": SOURCE_SHA}


def finish(results, before, after, notice):
    require(before == after, "Measured exact host/core/source context changed during build")
    context = {k: v for k, v in before.items() if k not in {"prefix", "cellar", "relocation_override"}}
    for timing in ("before", "after"):
        for key in ("prefix", "cellar", "relocation_override"):
            context[f"{key}_{timing}"] = before[key]
    raw = results / (STEM + ".json")
    archive = results / (STEM + ".tar.gz")
    require(d.bounded(raw, d.strict.JSON_LIMIT) and d.bounded(archive, p.MAX_BLOB), "Missing original exact output bytes")
    review = {"formula": FORMULA, "version": VERSION, "core_revision": CORE, "brew_sha": BREW,
              "fresh_run_id": before["run_id"], "run_attempt": before["run_attempt"],
              "workflow_head": before["workflow_head"], "recipe_sha256": RECIPE_SHA, "source_sha256": SOURCE_SHA,
              "archive_sha256": p.hash_file(archive), "metadata_sha256": p.hash_file(raw)}
    d.context(review, context)
    def evidence(name):
        return d.record(results / name)
    d.validate_execution(review, evidence("plan.json"), evidence("execution.json"),
                         [evidence(f"{FORMULA}-{phase}-audit.json") for phase in ("source", "poured")])
    kind, cellar = d.metadata_kind(raw.read_bytes(), review)
    labels = {d.CELLAR: "fixed-standard", "any": "relocatable-any", ":any": "relocatable-any",
              "any_skip_relocation": "relocatable-any-skip", ":any_skip_relocation": "relocatable-any-skip"}
    report = {"schema": 1, "status": kind, "label": labels[cellar], "original_cellar": cellar,
              **review, "notice": notice, "release_admitted": False, "monterey_abi_verified": False,
              "native_runtime_verified": False}
    for path, data in ((results / d.PROBE, context), (results / "fixed-cellar-diagnosis.json", report)):
        with path.open("x") as fd:
            json.dump(data, fd, sort_keys=True, indent=2)
            fd.write("\n")
    return report


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("phase", choices=("begin", "finish"))
    for name in ("core", "brew", "source", "before", "results"):
        ap.add_argument("--" + name, required=True, type=Path)
    a = ap.parse_args()
    try:
        now = live(a.core, a.brew, a.source)
        notice = source_notice(a.source)
        if a.phase == "begin":
            with a.before.open("x") as out:
                json.dump(now, out, sort_keys=True, indent=2)
                out.write("\n")
        else:
            result = finish(a.results, d.record(a.before), now, notice)
            print(json.dumps({k: result[k] for k in ("label", "archive_sha256", "metadata_sha256")}, sort_keys=True))
    except (AttributeError, KeyError, OSError, TypeError, ValueError, subprocess.CalledProcessError, tarfile.TarError) as e:
        ap.exit(1, f"Fresh chibi-scheme diagnosis refused: {e}\n")
