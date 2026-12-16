#!/usr/bin/env python3
"""Record scoped inputs of an audited primary-source-only CI leaf recipe.

This is observational provenance, NOT cache admission. It hashes selected
files and all files in the declared host-tool kegs. It does not assert that
the executor consumed only these inputs.
"""
import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
from pathlib import Path

REV = re.compile(r"[a-f0-9]{40}\Z")
HEX = re.compile(r"[a-f0-9]{64}\Z")
NAME = re.compile(r"[a-z0-9][a-z0-9+_.@-]*\Z")
ENV = ("HOMEBREW_FAKE_MACOS", "MACOSX_DEPLOYMENT_TARGET",
       "HOMEBREW_NO_INSTALL_FROM_API", "HOMEBREW_NO_AUTO_UPDATE",
       "HOMEBREW_CURL_PATH", "HOMEBREW_GIT_PATH", "CC", "CXX",
       "SDKROOT", "DEVELOPER_DIR", "HOMEBREW_CC", "HOMEBREW_CXX",
       "HOMEBREW_MAKE_JOBS")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def canonical(record):
    return json.dumps(record, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode()


def strict_json(path):
    def object_hook(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, f"Duplicate JSON key: {key}")
            result[key] = value
        return result
    return json.loads(path.read_text(), object_pairs_hook=object_hook)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def hash_file(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def output(*cmd):
    return subprocess.check_output(cmd, text=True).strip()


def owned_bytes(root):
    """Hash the keg tree, with path/type/mode and symlink identity."""
    rows = []
    for path in sorted(root.rglob("*")):
        mode = path.lstat().st_mode
        if path.is_symlink():
            target = os.readlink(path)
            # Do not expand unrelated files, and disclose boundary edges.
            real = path.resolve()
            if root not in (real, *real.parents):
                raise ValueError(f"Undeclared host keg link target: {path.name}")
            val = ["symlink", target]
        elif stat.S_ISREG(mode):
            val = ["file", hash_file(path)]
        elif stat.S_ISDIR(mode):
            val = ["dir"]
        else:
            raise ValueError(f"Special file inside host keg: {path.name}")
        rows.append([path.relative_to(root).as_posix(), stat.S_IMODE(mode), *val])
    require(bool(rows), "Empty host-tool keg")
    return digest(canonical(rows))


def host_fingerprint(name, *, prefix):
    """Crawl installed receipt runtime closure at observed opt versions."""
    rows, todo = {}, [name]
    cellar = (prefix / "Cellar").resolve()
    while todo:
        item = todo.pop()
        if item in rows:
            continue
        require(NAME.fullmatch(item), f"Unsupported host-tool name: {item}")
        keg = (prefix / "opt" / item).resolve(strict=True)
        require(keg.parent == cellar / item, f"Host opt path not in Cellar: {item}")
        receipt_path = keg / "INSTALL_RECEIPT.json"
        require(receipt_path.is_file() and not receipt_path.is_symlink(),
                f"Untrusted receipt path: {item}")
        receipt = strict_json(receipt_path)
        deps = receipt.get("runtime_dependencies")
        require(isinstance(deps, list), f"Missing runtime receipt closure for {item}")
        direct = []
        for d in deps:
            dep = d["full_name"].removeprefix("homebrew/core/")
            require(NAME.fullmatch(dep), f"Unsupported host dependency: {dep}")
            todo.append(dep)
            direct.append(dep)
        rows[item] = {"version": keg.name, "keg_tree_sha256": owned_bytes(keg),
                      "receipt_dep_names": sorted(set(direct))}
    return {"closure": rows, "closure_sha256": digest(canonical(rows))}


def verify_recipe(raw_recipe, expected, archive):
    require(HEX.fullmatch(expected["recipe_sha256"]) and
            digest(raw_recipe) == expected["recipe_sha256"], "Recipe hash mismatch")
    require(HEX.fullmatch(expected["sha256"]), "Invalid primary source digest")
    require(re.fullmatch(r'https://[^\s"\'<>]+', expected["url"]), "Invalid primary URL")
    recipe = raw_recipe.decode("utf-8")
    for label, value in (("url", expected["url"]), ("sha256", expected["sha256"])):
        pins = re.findall(r'^  ' + label + r' "([^"\n]*)"\s*$', recipe, re.M)
        require(pins == [value], f"Missing or ambiguous primary recipe {label}")
    # Conservative syntax check, not a Ruby parser. The exact recipe must
    # independently be reviewed; bytes, not this regex, bind that review.
    require(not re.search(r"^\s*(?:resource|patch|depends_on\s+.+=>\s+:test)\b", recipe, re.M)
            and "__END__" not in recipe, "Unsupported additional recipe materials")
    require(archive.is_file() and not archive.is_symlink(), "Expected regular source archive")
    require(hash_file(archive) == expected["sha256"], "Source archive hash mismatch")


def collect(plan, approved, *, core, sources, brew_rev):
    require(os.environ.get("GITHUB_ACTIONS") == "true" and
            os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted" and
            output("uname", "-s") == "Darwin" and output("uname", "-m") == "arm64",
            "Observation requires disposable hosted ARM64 macOS")
    require(all(os.environ.get(x) == "12.0" for x in ENV[:2]),
            "Expected explicit Monterey target environment")
    require(approved["schema"] == 1 and plan["schema"] == 1 and
            plan["status"] == "pilot-plan-only" and plan["target"] == "arm64_monterey" and
            plan["core_revision"] == approved["core_revision"] and
            REV.fullmatch(approved["core_revision"]) and REV.fullmatch(brew_rev),
            "Plan, review lock, or revision does not match")
    require(output("git", "-C", str(core), "rev-parse", "HEAD") == approved["core_revision"] and
            not output("git", "-C", str(core), "status", "--porcelain"), "Core checkout mismatch")
    prefix = Path(output("brew", "--prefix"))
    brew = Path(output("brew", "--repository"))
    require(prefix == Path("/opt/homebrew") and
            output("git", "-C", str(brew), "rev-parse", "HEAD") == brew_rev and
            not output("git", "-C", str(brew), "status", "--porcelain"), "Brew checkout mismatch")
    rows = {j["name"]: j for j in plan["jobs"]}
    require(len(rows) == len(plan["jobs"]) and rows.keys() == approved["sources"].keys(),
            "Plan job closure differs from review lock")
    sdk = Path(output("xcrun", "--sdk", "macosx", "--show-sdk-path")).resolve(strict=True)
    llvm = {}
    for name in ("clang", "ld", "ar", "ranlib", "lipo", "strip"):
        path = Path(output("xcrun", "--sdk", "macosx", "--find", name)).resolve(strict=True)
        require(path.is_file() and path.is_absolute(), f"Unresolved Xcode tool: {name}")
        llvm[name] = hash_file(path)
    metadata = {}
    for name in ("SDKSettings.json", "SDKSettings.plist", "System/Library/CoreServices/SystemVersion.plist"):
        file = sdk / name
        if file.is_file():
            metadata[name] = hash_file(file)
    require(bool(metadata), "Missing SDK settings")
    host = {"product": output("sw_vers", "-productVersion"), "build": output("sw_vers", "-buildVersion"),
            "kernel": output("uname", "-r"), "xcode": output("xcodebuild", "-version")}
    compiler = output("xcrun", "--sdk", "macosx", "clang", "--version")
    package_records, host_tools = {}, {}
    for name, row in sorted(approved["sources"].items()):
        require(NAME.fullmatch(name) and rows[name]["action"] == "build" and
                rows[name]["dependencies"] == [] and rows[name]["version"] == row["version"],
                f"Not the approved source-only leaf: {name}")
        recipe = row["recipe"]
        require(re.fullmatch(r"Formula/[a-z0-9]+/" + re.escape(name) + r"\.rb", recipe),
                f"Unsupported recipe path: {recipe}")
        raw = subprocess.check_output(["git", "-C", str(core), "show", f'HEAD:{recipe}'])
        archive = sources / f"{name}-{row['sha256']}.source"
        verify_recipe(raw, row, archive)
        declared = rows[name]["host_tools"]
        require(isinstance(declared, list) and len(set(declared)) == len(declared),
                f"Invalid host tools: {name}")
        for tool in declared:
            if tool not in host_tools:
                host_tools[tool] = host_fingerprint(tool, prefix=prefix)
        package_records[name] = {"version": row["version"], "recipe_sha256": row["recipe_sha256"],
                                 "source": {"url": row["url"], "sha256": row["sha256"]},
                                 "host_tools": {tool: host_tools[tool]["closure_sha256"] for tool in declared}}
    return {"schema": 1, "status": "observed-only", "cache_eligible": False,
            "limits": "No full SDK or system-library hash; no hermetic build/input-use attestation.",
            "core_revision": approved["core_revision"], "brew_revision": brew_rev,
            "build_policy_env": {k: os.environ[k] for k in ENV if k in os.environ},
            "host_os": host, "compiler": compiler,
            "sdk": {"version": output("xcrun", "--sdk", "macosx", "--show-sdk-version"),
                    "settings_sha256": metadata}, "selected_tool_binaries_sha256": llvm,
            "host_tool_evidence": host_tools, "packages": package_records}


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("plan", "approved", "core", "sources"):
        cli.add_argument("--" + name, required=True, type=Path)
    cli.add_argument("--brew-revision", required=True)
    args = cli.parse_args()
    try:
        print(json.dumps(collect(strict_json(args.plan), strict_json(args.approved),
                                 core=args.core, sources=args.sources, brew_rev=args.brew_revision),
                         sort_keys=True, indent=2))
    except (KeyError, OSError, TypeError, ValueError, subprocess.CalledProcessError) as exc:
        cli.exit(1, f"Provenance observation failed: {exc}\n")
