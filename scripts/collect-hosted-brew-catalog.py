#!/usr/bin/env python3
"""Bounded hosted Monterey-target catalog of actual Brew info JSON, never installs."""
import argparse
import importlib.util
import json
import os
import platform
import re
import subprocess
import tempfile
from pathlib import Path

def load(name):
    s = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + ".py"))
    mod = importlib.util.module_from_spec(s)
    s.loader.exec_module(mod)
    return mod

p = load("cache-public-bottles")
inventory = load("inventory-core")
require = p.require
CORE = "https://github.com/sclsj/homebrew-core.git"
BREW = "b8443ca5951c6e793802490f83ebfab3c45aa338"
VERSION = "7.0.19"
MODE = "bounded-reviewed-hosted-brew-catalog-v1"
MAX = 8
FIELDS = ("aliases", "dependencies", "recommended_dependencies", "build_dependencies", "optional_dependencies",
          "requirements", "uses_from_macos", "test_dependencies", "conflicts_with", "link_overwrite")
INVOCATION = {"command": "brew info --json=v2", "host_os": "macOS", "host_arch": "arm64", "fake_macos": "12.0",
              "deploy_target": "12.0", "no_install_from_api": True, "clean_pinned_checkouts": True}


def write(path, raw):
    path.write_text(json.dumps(raw, sort_keys=True, indent=2) + "\n")


def git(path, *args):
    return subprocess.check_output(["git", "--no-replace-objects", "-C", str(path), *args])


def reviewed(lock, brewed, core):
    require(set(lock) == {"schema", "target", "mode", "core_repo", "core_revision",
                         "brew_sha", "brew_version", "roots", "recipes"} and
            lock["schema"] == 1 and lock["target"] == p.TARGET and lock["mode"] == MODE and
            lock["core_repo"] == CORE and p.REV.fullmatch(lock["core_revision"]) and
            lock["brew_sha"] == BREW and lock["brew_version"] == VERSION, "Invalid reviewed measurement lock")
    roots = lock["roots"]
    require(isinstance(roots, list) and 1 <= len(roots) <= MAX and len(set(roots)) == len(roots) and
            set(roots) == lock["recipes"].keys() and all(p.NAME.fullmatch(n) for n in roots),
            "Select one to eight exact reviewed roots only")
    for worktree, expected in ((brewed, BREW), (core, lock["core_revision"])):
        require(git(worktree, "rev-parse", "HEAD").decode().strip() == expected and
                not git(worktree, "status", "--porcelain", "--untracked-files=no"),
                "Unexpected Brew/core commit or dirty tracked checkout")
    require(git(core, "remote", "get-url", "origin").decode().strip() == CORE, "Unexpected core origin")
    for n in roots:
        row = lock["recipes"][n]
        rel = row["path"]
        require(set(row) == {"path", "sha256"} and
                re.fullmatch(r"Formula/(?:[a-z0-9]+/)+" + re.escape(n) + r"\.rb", rel) and
                p.HEX.fullmatch(row["sha256"]), f"Invalid recipe review pin: {n}")
        work = core / rel
        require(work.is_file() and work.resolve() == core.resolve() / rel and not work.is_symlink() and
                p.hash_file(work) == p.digest(git(core, "show", f"HEAD:{rel}")) == row["sha256"],
                f"Pinned tracked/working formula recipe differs: {n}")
    return roots


def strict_host():
    require(os.environ.get("GITHUB_ACTIONS") == "true" and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted" and
            platform.system() == "Darwin" and platform.machine() == "arm64" and
            os.environ.get("HOMEBREW_FAKE_MACOS") == os.environ.get("MACOSX_DEPLOYMENT_TARGET") == "12.0" and
            all(os.environ.get(k) == "1" for k in ("HOMEBREW_NO_INSTALL_FROM_API", "HOMEBREW_NO_AUTO_UPDATE",
                                                   "HOMEBREW_NO_ANALYTICS", "HOMEBREW_NO_INSTALL_CLEANUP")),
            "Only Run on disposable hosted ARM64 macOS with explicit Monterey fake target")
    run_id = int(os.environ["GITHUB_RUN_ID"])
    sha = os.environ["GITHUB_SHA"]
    require(run_id > 0 and p.REV.fullmatch(sha), "Missing hosted measurement identity")
    return run_id, sha


def archive_payload(raw, n, recipe, revision):
    require(0 < len(raw) <= 1_000_000, "Empty or oversized Brew JSON")
    data = p.parse(raw)
    f, = data["formulae"]
    require(data.get("casks", []) == [] and f["name"] == n and f["full_name"] in {n, f"homebrew/core/{n}"} and
            f["tap"] == "homebrew/core" and f["tap_git_head"] == revision and
            f["ruby_source_path"] == recipe["path"] and f["ruby_source_checksum"]["sha256"] == recipe["sha256"] and
            isinstance(f["versions"], dict) and "stable" in f["versions"] and
            type(f["disabled"]) is bool and type(f["deprecated"]) is bool and
            type(f["revision"]) is int and f["revision"] >= 0 and all(isinstance(f[k], list) for k in FIELDS),
            "Brew JSON does not identify the reviewed formula recipe and metadata schema")
    return f


def collect(lock, brewed, roots, run_id, sha, logs, execute=subprocess.run):
    records = []
    outcomes = {}
    logs.mkdir()
    for n in roots:
        try:
            result = execute([str(brewed / "bin/brew"), "info", "--json=v2", f"homebrew/core/{n}"],
                             capture_output=True, check=False, timeout=45)
        except subprocess.TimeoutExpired:
            outcomes[n] = {"state": "metadata-invocation-timeout", "limit_seconds": 45}
            continue
        (logs / f"{n}.stderr.txt").write_bytes(result.stderr[-32_000:])
        if result.returncode:
            outcomes[n] = {"state": "metadata-invocation-failed", "exit": result.returncode}
            continue
        try:
            row = archive_payload(result.stdout, n, lock["recipes"][n], lock["core_revision"])
        except (AttributeError, KeyError, TypeError, ValueError) as exc:
            outcomes[n] = {"state": "unsupported-or-invalid-metadata", "reason": str(exc)[:500]}
            continue
        (logs / f"{n}.brew-info.json").write_bytes(result.stdout)
        if row["disabled"] or row["deprecated"]:
            state = "measured-disabled-or-deprecated"
        elif not row["versions"].get("stable"):
            state = "measured-no-stable-version"
        else:
            state = "metadata-measured"
        outcomes[n] = {"state": state}
        records.append(row)
    return {"schema": 1, "status": "measured-brew-info-catalog", "target": p.TARGET,
            "invocation": INVOCATION, "core_revision": lock["core_revision"], "brew_sha": BREW,
            "brew_version": VERSION, "measurement_run_id": run_id, "collector_commit": sha,
            "measurement_scope": "metadata only; no install/build/test/compatibility conclusion",
            "requested": roots, "outcomes": outcomes, "formulae": records}


def main(a):
    run_id, sha = strict_host()
    lock = p.parse(a.lock.read_bytes())
    require(not a.output.exists() and not a.output.is_symlink() and a.output.parent.is_dir(),
            "Use an absent output directory")
    roots = reviewed(lock, a.brew, a.core)
    checked = subprocess.check_output([str(a.brew / "bin/brew"), "--version"]).decode().splitlines()[0]
    require(checked == f"Homebrew {VERSION}", "Running Brew differs from reviewed version: " + checked)
    with tempfile.TemporaryDirectory(dir=a.output.parent) as td:
        temp = Path(td) / "catalog"
        temp.mkdir()
        data = collect(lock, a.brew, roots, run_id, sha, temp / "measurements")
        # Cross-check after every invocation that the reviewed checkouts
        # still reflect the same targeted metadata context.
        require(reviewed(lock, a.brew, a.core) == roots, "Recipe context drifted during query")
        write(temp / "catalog.json", data)
        write(temp / "inventory.json", inventory.inventory(a.core, lock["core_revision"]))
        context = {"catalog": p.hash_file(temp / "catalog.json"), "inventory": p.hash_file(temp / "inventory.json"),
                   "evidence": p.hash_file(a.evidence), "quarantine": p.hash_file(a.quarantine)}
        for n in ("evidence", "quarantine"):
            raw = getattr(a, n).read_bytes()
            require(p.parse(raw)["schema"] == 1, "Unexpected evidence or quarantine schema")
            (temp / f"{n}.json").write_bytes(raw)
            require(p.hash_file(temp / f"{n}.json") == context[n], "Evidence file changed during measurement")
        write(temp / "input-sha256.json", context)
        os.rename(temp, a.output)
    return data


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("lock", "brew", "core", "output", "evidence", "quarantine"):
        cli.add_argument("--" + name, type=Path, required=True)
    try:
        data = main(cli.parse_args())
        print(json.dumps({"run": data["measurement_run_id"], "outcomes": data["outcomes"]}, sort_keys=True))
    except (AttributeError, KeyError, IndexError, OSError, TypeError, ValueError, subprocess.SubprocessError) as e:
        cli.exit(1, f"Measurement refused: {e}\n")
