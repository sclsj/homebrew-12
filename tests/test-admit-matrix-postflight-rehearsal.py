#!/usr/bin/env python3
import importlib.util
import json
import os
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).absolute().parents[1]


def load(path):
    s = importlib.util.spec_from_file_location("fixture", path)
    mod = importlib.util.module_from_spec(s)
    s.loader.exec_module(mod)
    return mod


x = load(ROOT / "scripts/admit-matrix-postflight-rehearsal.py")
fixture = load(ROOT / "tests/test-export-matrix-group.py")
fixture.m = x.post


class RehearsalAdmission(unittest.TestCase):
    def setUp(self):
        self.f = fixture.MatrixPostflight()
        self.addCleanup(self.f.doCleanups)
        # Extend the generic bottle-only fixture with a real tracked SHA
        # field for this separately tested source-claim gate.
        original = Path.write_text
        def recipe_text(path, data, *args, **kwargs):
            if path.suffix == ".rb" and data.startswith("class Sample < Formula"):
                data = data.replace("  deny_network_access!", '  sha256 "' + "b"*64 + '"\n  deny_network_access!')
            return original(path, data, *args, **kwargs)
        with patch.object(Path, "write_text", recipe_text):
            self.f.setUp()
        # The synthetic postflight run ID cannot inherit this hosted
        # workflow's unrelated GITHUB_RUN_ID.
        with patch.dict(os.environ, {"GITHUB_ACTIONS": "false"}):
            self.f.run_export()
        self.root = self.f.root
        out = self.root / "output"
        self.pin = {"schema": 1, "mode": "exact-matrix-postflight-source-rehearsal-v1",
                    "core_revision": self.f.core_sha, "upstream": x.read(self.root / "lock.json")}
        post = self.root / "postflight-checkout"
        post.mkdir()
        git = self.f.git
        git(post, "init", "-q")
        git(post, "config", "user.name", "Fixture")
        git(post, "config", "user.email", "fixture@example.invalid")
        lock = post / x.LOCK
        lock.parent.mkdir()
        self.f.put(lock, self.pin["upstream"])
        git(post, "add", ".")
        git(post, "commit", "-qm", "Reviewed group postflight")
        head = git(post, "rev-parse", "HEAD")
        self.pin["postflight"] = {"run_id": 303, "run_attempt": 1, "workflow_head": head, "artifact_id": 811,
            "review_lock_sha256": x.p.hash_file(lock), "candidate_manifest_sha256": x.p.hash_file(out / x.MANIFEST)}
        self.pin["sources"] = {"sample": {"version": "1.0", "url": "https://example.invalid/sample-1.0.tar.gz",
            "sha256": "b"*64, "recipe": self.f.rels["sample"], "source_extension": "tar.gz",
            "notices": {"sample-COPYING.txt": "sample-1.0/COPYING"}}}
        repo = {"full_name": x.strict.REPO}
        self.run = {"id": 303, "run_attempt": 1, "head_sha": head, "status": "completed", "conclusion": "success",
                    "path": x.POST, "head_branch": "dot/monterey-postflight-fixture",
                    "repository": repo, "head_repository": repo}
        self.art = {"id": 811, "expired": False, "name": "monterey-matrix-postflight-candidate-NOT-PUBLISHED-303",
                    "workflow_run": {"id": 303, "head_sha": head}}
        self.members = {p.relative_to(out).as_posix(): p.read_bytes() for p in out.rglob("*") if p.is_file()}
        self.a = SimpleNamespace(review=self.root / "separate-review.json", archive=self.root / "candidate.zip",
            postflight_run=self.root / "postflight-run.json", postflight_artifact=self.root / "postflight-artifact.json",
            matrix_run=self.root / "run.json", matrix_artifact=self.root / "artifact.json",
            postflight_checkout=post, matrix_checkout=self.f.repo, core=self.f.core,
            output=self.root / "admitted")

    def simulate(self, stale=False):
        with zipfile.ZipFile(self.a.archive, "w") as z:
            for name, data in self.members.items():
                z.writestr(name, data)
        sha = "f"*64 if stale else x.p.hash_file(self.a.archive)
        self.pin["postflight"]["artifact_sha256"] = sha
        self.art["digest"] = "sha256:" + sha
        for path, value in ((self.a.review, self.pin), (self.a.postflight_run, self.run),
                            (self.a.postflight_artifact, self.art)):
            self.f.put(path, value)
        x.admit(self.a)

    def test_exact_postflight_layout_produces_ordinary_leaf_source_lock(self):
        self.simulate()
        ready = x.read(self.a.output / "admitted-source-lock.json")
        self.assertEqual(ready["run_id"], 303)
        self.assertEqual(ready["ci_artifact"]["workflow"], x.POST)
        self.assertEqual(ready["sources"], self.pin["sources"])
        self.assertEqual((self.a.output / x.MANIFEST).read_bytes(), self.members[x.MANIFEST])

    def test_raw_matrix_or_report_only_or_failed_postflight_is_ineligible(self):
        self.run["path"] = x.post.WORKFLOW
        with self.assertRaisesRegex(ValueError, "Wrong postflight workflow"):
            self.simulate()
        self.run["path"] = x.POST
        self.art["name"] = "monterey-matrix-source-evidence-NOT-PUBLISHABLE-sample-cohort-101-2"
        with self.assertRaisesRegex(ValueError, "named candidate artifact"):
            self.simulate()
        self.run["conclusion"] = "failure"
        with self.assertRaisesRegex(ValueError, "completed successful"):
            self.simulate()

    def test_stale_candidate_zip_and_manifest_and_sibling_proof_are_ineligible(self):
        with self.assertRaisesRegex(ValueError, "ZIP SHA mismatch"):
            self.simulate(stale=True)
        original = self.members[x.MANIFEST]
        self.members[x.MANIFEST] = original + b" "
        with self.assertRaisesRegex(ValueError, "candidate manifest SHA differs"):
            self.simulate()
        self.members[x.MANIFEST] = original
        p = x.p.parse(self.members[x.PROVENANCE])
        p["upstream"]["group"] = "sibling-cohort"
        self.members[x.PROVENANCE] = self.f.encode(p)
        with self.assertRaisesRegex(ValueError, "references another group"):
            self.simulate()

    def test_corrupt_candidate_bottle_and_wrong_source_row_refused(self):
        name, = [n for n in self.members if n.endswith(".bottle.tar.gz")]
        self.members[name] += b"tampered"
        with self.assertRaisesRegex(ValueError, "bottle checksum mismatch"):
            self.simulate()
        self.pin["sources"]["sample"]["notices"]["sample-COPYING.txt"] = "sample-1.0/../COPYING"
        with self.assertRaisesRegex(ValueError, "notice path"):
            self.simulate()

    def test_pinned_recipe_url_and_bytes_checked_before_rehearsal(self):
        self.pin["sources"]["sample"]["url"] = "https://wrong.example/sample-1.0.tar.gz"
        with self.assertRaisesRegex(ValueError, "doesn't match the pinned core"):
            self.simulate()

    def test_original_matrix_run_success_required_again(self):
        old = x.read(self.a.matrix_run)
        self.f.put(self.a.matrix_run, {**old, "conclusion": "failure"})
        with self.assertRaisesRegex(ValueError, "completed successful"):
            self.simulate()


if __name__ == "__main__":
    unittest.main()
