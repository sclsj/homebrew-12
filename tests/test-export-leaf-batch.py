#!/usr/bin/env python3
import hashlib
import importlib.util
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "export", Path(__file__).resolve().parents[1] / "scripts/export-leaf-batch.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


class ExportLeafTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.core, self.batch, self.output = (self.root / x for x in ("core", "batch", "out"))
        self.recipe = self.core / "Formula/lib/libexample.rb"
        self.recipe.parent.mkdir(parents=True)
        self.batch.mkdir()
        self.recipe.write_text('class Libexample < Formula\n  deny_network_access!\nend\n')
        subprocess.run(["git", "init", "-q", str(self.core)], check=True)

        def git(*argv):
            return subprocess.check_output(["git", "-C", str(self.core), *argv], text=True).strip()

        git("add", ".")
        git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
            "-c", "commit.gpgsign=false", "commit", "-qm", "fixture")
        self.rev = git("rev-parse", "HEAD")
        self.archive = self.batch / "libexample--1.0.arm64_monterey.bottle.tar.gz"
        self.archive.write_bytes(b"binary fixture")
        digest = hashlib.sha256(self.archive.read_bytes()).hexdigest()
        self.job = {"name": "libexample", "action": "build", "version": "1.0", "dependencies": []}
        self.record = {"action": "build", "version": "1.0", "sha256": digest, "dependencies": {}}
        tag = {"sha256": digest, "cellar": ":any_skip_relocation",
               "local_filename": self.archive.name,
               "filename": "libexample-1.0.arm64_monterey.bottle.tar.gz"}
        (self.batch / "libexample--1.0.arm64_monterey.bottle.json").write_text(json.dumps(
            {"libexample": {"formula": {"name": "libexample", "pkg_version": "1.0"},
             "bottle": {"tags": {"arm64_monterey": tag}}}}))

    def run_export(self):
        (self.batch / "plan.json").write_text(json.dumps({
            "core_revision": self.rev, "target": "arm64_monterey", "status": "pilot-plan-only",
            "jobs": [self.job]}))
        (self.batch / "execution.json").write_text(json.dumps({"libexample": self.record}))
        return mod.package(self.batch, self.core, self.output, 42)

    def test_verified_leaf_candidate(self):
        manifest = self.run_export()
        name = manifest["bottles"]["libexample"]["filename"]
        self.assertEqual((self.output / "assets" / name).read_bytes(), self.archive.read_bytes())
        formula = (self.output / "core/Formula/lib/libexample.rb").read_text()
        self.assertIn("monterey-arm64-batch-42", formula)
        self.assertIn(":any_skip_relocation, arm64_monterey:", formula)
        self.assertEqual(manifest["status"], "ci-only-candidate-layout")

    def test_changed_archive_rejects_without_output(self):
        self.archive.write_bytes(b"different")
        with self.assertRaisesRegex(ValueError, "archive digest mismatch"):
            self.run_export()
        self.assertFalse(self.output.exists())

    def test_dependency_bearing_batch_remains_out_of_scope(self):
        self.job["dependencies"] = ["other"]
        with self.assertRaisesRegex(ValueError, "only newly built leaves"):
            self.run_export()

    def test_dirty_formula_rejects(self):
        self.recipe.write_text("altered recipe")
        with self.assertRaisesRegex(ValueError, "recipe changed"):
            self.run_export()


if __name__ == "__main__":
    unittest.main()
