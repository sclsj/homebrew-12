#!/usr/bin/env python3
"""Exact single-formula inline-test exception; does not evaluate Ruby recipes."""
import hashlib
import json
import os
import subprocess
import tarfile
from pathlib import Path

POLICY = "exact-gpatch-2.8.1-inline-test-only-v1"
ADMISSION_MODE = "exact-matrix-postflight-inline-gpatch-source-rehearsal-v1"
CORE = "a3533922a798949706845bbaf0a03f642ef1f7da"
RECIPE_SHA = "ae95c56efa9f1a5009397c9da4bdd641e8f417602fedeff8317ccf6aac4f466f"
SOURCE_SHA = "3240c7959c5347c8ed347e3c4201c0337bf4240d5cf09d68889e58eeaba30e17"
COPYING_SHA = "8ceb4b9ee5adedde47b31e975c1d90c73ad27b6b165a1dcd80c7c545eb65b903"
TEST_FIXTURE_SHA = "c6abbd85463ea6b5ab6f608000ce4bb167a99da6a36968454dd3e8609e30679d"
NOTICE = "patch-2.8.1/COPYING"
RUBY = Path("/usr/bin/ruby")
ROW = {"version": "2.8.1", "recipe": "Formula/g/gpatch.rb", "source_extension": "tar.xz",
       "url": "https://ftpmirror.gnu.org/patch/patch-2.8.1.tar.xz", "sha256": SOURCE_SHA,
       "notices": {"gpatch-1-LICENSE.txt": NOTICE}}


def require(value, message):
    if not value:
        raise ValueError(message)


def digest(x):
    return hashlib.sha256(x).hexdigest()


def recipe_proof(name, core_revision, row, raw):
    require(name == "gpatch" and core_revision == CORE and row == ROW and digest(raw) == RECIPE_SHA,
            "Exact gpatch recipe/revision/source/license review differs")
    # Ignore Ruby environment overrides that might auto-load hooks. Interpreter
    # flags or recipe contents are never taken from supplied locks.
    env = {k: v for k, v in os.environ.items() if not k.startswith(("RUBY", "GEM", "BUNDLE"))}
    result = subprocess.run([str(RUBY), "--disable-gems", str(Path(__file__).with_name("verify-gpatch-inline-test.rb"))],
                            input=raw, env=env, capture_output=True, timeout=15)
    require(result.returncode == 0, "Non-evaluating Ruby syntax check failed: " + result.stderr.decode(errors="replace")[:400])
    proof = json.loads(result.stdout)
    require(proof == {"schema": 1, "status": "exact-gpatch-inline-test-fixture-not-source-patch",
                     "original_recipe_sha256": RECIPE_SHA, "test_fixture_sha256": TEST_FIXTURE_SHA,
                     "local_patch_identifier_locations": [[51, 4], [58, 47], [60, 46]],
                     "additional_patch_or_resource_dsl_calls": False}, "Unexpected exact gpatch Ruby parser proof")
    return proof


def archive_proof(name, core_revision, row, raw, archive):
    proof = recipe_proof(name, core_revision, row, raw)
    require(archive.is_file() and not archive.is_symlink() and 0 < archive.stat().st_size <= 10_000_000 and
            digest(archive.read_bytes()) == SOURCE_SHA, "Original GNU gpatch archive SHA changed")
    with tarfile.open(archive, "r:xz") as t:
        members = [m for m in t.getmembers() if m.name == NOTICE]
        require(len(members) == 1 and members[0].isfile() and not members[0].issparse() and
                0 < members[0].size <= 100_000, "Require one normal exact GNU COPYING member")
        with t.extractfile(members[0]) as f:
            license_bytes = f.read(100_001)
        require(len(license_bytes) == members[0].size and digest(license_bytes) == COPYING_SHA,
                "Original GNU gpatch license SHA changed")
    return {**proof, "source_archive_sha256": SOURCE_SHA, "license_sha256": COPYING_SHA,
            "license_member": NOTICE, "review_policy": POLICY}
