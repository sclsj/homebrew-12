#!/usr/bin/env python3
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
s = importlib.util.spec_from_file_location("recorder", ROOT / "scripts/record-chibi-scheme-cellar.py")
r = importlib.util.module_from_spec(s)
s.loader.exec_module(r)


class Diagnostic(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.results = Path(td.name)
        self.before = {"schema": 1, "scope": "fresh-hosted-cellar-diagnosis-only", "run_id": r.REJECTED+1,
                       "run_attempt": 1, "workflow_head": "a"*40, "formula": r.FORMULA,
                       "target": r.d.TARGET, "runner_environment": "github-hosted", "host_arch": "arm64",
                       "monterey_fake": "12.0", "brew_sha": r.BREW, "core_revision": r.CORE,
                       "prefix": r.d.PREFIX, "cellar": r.d.CELLAR, "relocation_override": None,
                       "recipe_sha256": r.RECIPE_SHA, "consumed_source_sha256": r.SOURCE_SHA}
        self.notice = {"member": r.COPYING, "bytes": r.COPYING_SIZE,
                       "sha256": r.COPYING_SHA, "source_sha256": r.SOURCE_SHA}
        bottle = self.results / (r.STEM + ".tar.gz")
        bottle.write_bytes(b"original synthetic bottle for recorder tests")
        self.sha = r.p.hash_file(bottle)
        self.tag = {"sha256": self.sha, "local_filename": r.STEM + ".tar.gz", "filename": r.STEM + ".tar.gz",
                    "cellar": r.d.CELLAR}
        self.meta = {r.FORMULA: {"formula": {"name": r.FORMULA, "pkg_version": r.VERSION},
                                "bottle": {"tags": {r.d.TARGET: self.tag}}}}
        self.plan = {"schema": 1, "status": "pilot-plan-only", "target": r.d.TARGET, "core_revision": r.CORE,
                     "roots": [r.FORMULA], "counts": {"build": 1, "official": 0, "staged": 0},
                     "host_tools": [], "reviewed_system_build_tools": {},
                     "jobs": [{"name": r.FORMULA, "version": r.VERSION, "action": "build", "dependencies": [],
                               "host_tools": []}]}
        self.execution = {r.FORMULA: {"action": "build", "version": r.VERSION,
                                     "sha256": self.sha, "dependencies": {}}}
        self.audit = {"formula": r.FORMULA, "files": [{"path": "lib/test.dylib"}], "errors": []}

    def finish(self, after=None):
        for name, data in ((r.STEM+".json", self.meta), ("plan.json", self.plan), ("execution.json", self.execution),
                           (r.FORMULA+"-source-audit.json", self.audit), (r.FORMULA+"-poured-audit.json", self.audit)):
            (self.results / name).write_text(json.dumps(data))
        return r.finish(self.results, self.before, self.before if after is None else after, self.notice)

    def test_fixed_metadata_and_compatible_exact_before_after_probe(self):
        report = self.finish()
        self.assertEqual(report["label"], "fixed-standard")
        context = json.loads((self.results / r.d.PROBE).read_text())
        self.assertEqual(context["prefix_before"], "/opt/homebrew")
        self.assertEqual(context["cellar_after"], "/opt/homebrew/Cellar")
        self.assertIsNone(context["relocation_override_before"])
        self.assertIsNone(context["relocation_override_after"])
        self.assertEqual(report["archive_sha256"], self.sha)
        self.assertFalse(report["release_admitted"])

    def test_original_relocatable_label_returns_normal_lane_observation(self):
        self.tag["cellar"] = ":any_skip_relocation"
        self.assertEqual(self.finish()["label"], "relocatable-any-skip")

    def test_old_wrong_prefix_relocation_and_then_scope_mismatch_refused(self):
        for after in (dict(self.before, prefix="/other/prefix"), dict(self.before, relocation_override="1")):
            with self.assertRaisesRegex(ValueError, "changed during build"):
                self.finish(after)
        self.tag["cellar"] = "/other/prefix/Cellar"
        with self.assertRaisesRegex(ValueError, "nonstandard absolute"):
            self.finish()
        self.tag["cellar"] = r.d.CELLAR
        self.plan["jobs"][0]["dependencies"] = ["unexpected"]
        with self.assertRaisesRegex(ValueError, "source leaf"):
            self.finish()
        self.assertFalse((self.results / r.d.PROBE).exists())

    def test_private_results_must_have_original_outputs_and_passing_audits(self):
        self.audit["errors"] = ["unexpected path"]
        with self.assertRaisesRegex(ValueError, "audit is missing/failing"):
            self.finish()
        self.audit["errors"] = []
        (self.results / (r.STEM+".tar.gz")).write_bytes(b"changed bytes")
        with self.assertRaisesRegex(ValueError, "source leaf"):
            self.finish()

    def test_blocks_local_run_and_preexisting_relocation_override_without_reading_paths(self):
        with self.assertRaisesRegex(ValueError, "Use only disposable hosted"):
            r.live(self.results, self.results, self.results, environ={})
        env = {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted", "GITHUB_REPOSITORY": "sclsj/homebrew-12",
               "HOMEBREW_FAKE_MACOS": "12.0", "MACOSX_DEPLOYMENT_TARGET": "12.0",
               "HOMEBREW_NO_INSTALL_FROM_API": "1", "HOMEBREW_NO_AUTO_UPDATE": "1",
               "HOMEBREW_NO_INSTALL_CLEANUP": "1", "HOMEBREW_RELOCATE_BUILD_PREFIX": ""}
        with patch.object(r.platform, "system", return_value="Darwin"), patch.object(r.platform, "machine", return_value="arm64"):
            with self.assertRaisesRegex(ValueError, "Unapproved relocation"):
                r.live(self.results, self.results, self.results, environ=env)


if __name__ == "__main__":
    unittest.main()
