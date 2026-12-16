#!/usr/bin/env python3
"""Prepare a local-only legacy formula overlay from pinned CI-verified bottles."""
import importlib.util
import json
import re
import shutil
import subprocess
from pathlib import Path

def load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + ".py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m

stage_tools = load("stage-bottles")
legacy = load("legacy-formula")
lock = json.loads(Path("locks/pilot-legacy.json").read_text())
stage_lock = Path("locks/staging-compression.json")
stage_tools.verify(stage_lock, Path("staging"))
manifest = json.loads(Path("staging/manifest.json").read_text())
assert manifest["core_revision"] == lock["core_revision"]
plan = json.loads(Path("pilot/plan.json").read_text())
records = json.loads(Path("pilot/execution.json").read_text())
assert plan["core_revision"] == lock["core_revision"]
assert plan["roots"] == sorted(lock["roots"])
assert set(records) == {j["name"] for j in plan["jobs"]}
pins = {**manifest["bottles"], **manifest["official_dependencies"], **lock["new_bottles"]}
assert set(pins) == set(records)
for job in plan["jobs"]:
    name = job["name"]
    assert re.fullmatch(r"[a-z0-9][a-z0-9+_.@-]*", name)
    pin = pins[name]
    record = records[name]
    assert (record["version"], record["sha256"]) == (pin["version"], pin["sha256"])
    assert record["action"] == job["action"]
    assert record["dependencies"] == {d: pins[d]["sha256"] for d in job["dependencies"]}
    assert job["action"] == ("build" if name in lock["new_bottles"] else
                              "official" if name in manifest["official_dependencies"] else "staged")
core = Path(subprocess.check_output(["brew", "--repository", "homebrew/core"], text=True).strip())
assert subprocess.check_output(["/usr/bin/git", "-C", core, "rev-parse", "HEAD"], text=True).strip() == lock["core_revision"]
root = Path("overlay")
root.mkdir()
(root / "recipes").mkdir()
(root / "serve").mkdir()
for job in plan["jobs"]:
    name = job["name"]
    pin = pins[name]
    version, digest = pin["version"], pin["sha256"]
    recipe_path = f"Formula/{name[0]}/{name}.rb"
    source = (core / recipe_path).read_text()
    dest = root / "recipes" / f"{name}.rb"
    filename = f"{name}--{version}.arm64_monterey.bottle.tar.gz"
    archive = root / filename
    if job["action"] == "official":
        assert name == "lzo" and not job["dependencies"]
        old = subprocess.check_output(["/usr/bin/git", "-C", core, "show",
                                       lock["legacy_core"] + ":" + recipe_path], text=True)
        assert re.search(r'arm64_monterey:\s*"' + digest + '"', old)
        subprocess.run(["/usr/bin/curl", "--fail", "--location", "--retry", "3",
                        "--proto", "=https", "--proto-redir", "=https",
                        "--header", "Authorization: Bearer QQ==",
                        f"https://ghcr.io/v2/homebrew/core/{name}/blobs/sha256:{digest}",
                        "--output", str(archive)], check=True)
        assert stage_tools.sha(archive) == digest
        block = ('\n  bottle do\n    root_url "http://127.0.0.1:8765"\n'
                 f'    sha256 cellar: :any, arm64_monterey: "{digest}"\n  end\n')
        result, n = re.subn(r"\n  bottle do\n.*?\n  end\n", lambda _: block, old, count=1, flags=re.S)
        assert n == 1
        shutil.copyfile(archive, root / "serve" / f"{name}-{version}.arm64_monterey.bottle.tar.gz")
    else:
        meta = root / f"{name}--{version}.arm64_monterey.bottle.json"
        if job["action"] == "staged":
            shutil.copyfile(Path("staging") / pin["blob"], archive)
            shutil.copyfile(Path("staging") / (digest + ".json"), meta)
        else:
            shutil.copyfile(Path("pilot") / filename, archive)
            shutil.copyfile(Path("pilot") / meta.name, meta)
        assert stage_tools.sha(archive) == digest
        if name == "squashfs":
            # These are newer patch bookkeeping annotations, not build flags.
            assert source.count("    type :backport\n") == 1
            assert source.count('    resolves "https://github.com/plougher/squashfs-tools/pull/356"\n') == 1
            source = source.replace("    type :backport\n", "").replace(
                '    resolves "https://github.com/plougher/squashfs-tools/pull/356"\n', "")
        dest.write_text(source)
        result = legacy.generate(dest, meta, root, "http://127.0.0.1:8765")
    dest.write_text(result)
    print("Prepared", name, version, digest)
(root / "expected.json").write_text(json.dumps(records, indent=2, sort_keys=True))
