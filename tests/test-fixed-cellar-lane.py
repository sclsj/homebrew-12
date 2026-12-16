import importlib.util
import json
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
spec = importlib.util.spec_from_file_location("fixed", SCRIPTS / "fixed-cellar-lane.py")
fixed = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixed)


def emit_fixture_recipe(out):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        archive = root / (fixed.STEM + ".tar.gz")
        archive.write_bytes(b"SYNTHETIC ONLY; NEVER FETCH OR POUR")
        d = fixed.public.hash_file(archive)
        meta = root / (fixed.STEM + ".json")
        meta.write_text(json.dumps(original(d)))
        recipe = root / "ncurses.rb"
        recipe.write_text('class Ncurses < Formula\n  desc "Selection fixture"\n'
                          '  homepage "https://example.invalid"\n'
                          '  url "https://example.invalid/ncurses-6.6.tar.gz"\n'
                          f'  sha256 "{"0" * 64}"\n  license "MIT"\n'
                          '  deny_network_access!\nend\n')
        # Call the internal renderer only in this NON-INSTALLABLE DSL fixture.
        out.write_text(fixed.legacy._generate(recipe, meta, root, "http://127.0.0.1:8765",
                                              reviewed_fixed_cellar=fixed.CELLAR))
        print(d)


def original(digest, cellar=fixed.CELLAR):
    return {"ncurses": {"formula": {"name": "ncurses", "pkg_version": "6.6"}, "bottle": {
        "tags": {"arm64_monterey": {"sha256": digest, "cellar": cellar,
                                  "filename": fixed.CONVENTIONAL,
                                  "local_filename": fixed.STEM + ".tar.gz"}}}}}


class FixedCellarTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.tmp = Path(temp.name)
        self.recipe = self.tmp / "ncurses.rb"
        self.recipe.write_text('class Ncurses < Formula\n  url "https://example.invalid/ncurses-6.6.tar.gz"\n'
                               '  deny_network_access!\nend\n')
        self.data = b"synthetic fixed archive"
        self.digest = fixed.public.digest(self.data)
        self.meta = self.tmp / (fixed.STEM + ".json")
        self.meta.write_text(json.dumps(original(self.digest)))
        (self.tmp / (fixed.STEM + ".tar.gz")).write_bytes(self.data)

    def test_default_exporter_still_rejects_fixed_cellar(self):
        with self.assertRaisesRegex(ValueError, "Unexpected cellar"):
            fixed.legacy.generate(self.recipe, self.meta, self.tmp, "http://127.0.0.1:8765")

    def test_nondefault_prefix_or_cellar_and_relocation_refused(self):
        fixed.locations(fixed.PREFIX, fixed.CELLAR)
        for prefix, cellar, override in [
                ("/tmp/sandbox", fixed.CELLAR, None),
                (fixed.PREFIX, "/tmp/sandbox/Cellar", None),
                ("/tmp/sandbox", "/tmp/sandbox/Cellar", None),
                (fixed.PREFIX, fixed.CELLAR, "1")]:
            with self.assertRaisesRegex(ValueError, "requires exact"):
                fixed.locations(prefix, cellar, relocation=override)

    def test_declared_arbitrary_or_relocatable_cellar_refused(self):
        for bad in ("/usr/local/Cellar", "/tmp/sandbox/Cellar", ":any", "/opt/homebrew/Cellar/"):
            with self.assertRaisesRegex(ValueError, "Original cellar"):
                fixed.original_metadata(json.dumps(original(self.digest, bad)).encode(), self.digest)
        data = original(self.digest)
        data["ncurses"]["bottle"]["cellar"] = "/tmp/other"
        with self.assertRaisesRegex(ValueError, "Original cellar"):
            fixed.original_metadata(json.dumps(data).encode(), self.digest)

    def test_internal_exact_render_preserves_label_and_checksum(self):
        result = fixed.legacy._generate(self.recipe, self.meta, self.tmp, "http://127.0.0.1:8765",
                                        reviewed_fixed_cellar=fixed.CELLAR)
        self.assertIn(f'sha256 cellar: "{fixed.CELLAR}", arm64_monterey: "{self.digest}"', result)
        self.assertNotIn(":any", result)
        self.assertEqual((self.tmp / "serve" / fixed.CONVENTIONAL).read_bytes(), self.data)

    def synthetic_build(self):
        run_id, head = 1234, "a" * 40
        plan = {"schema": 1, "target": fixed.TARGET, "status": "pilot-plan-only", "core_revision": fixed.CORE,
                "roots": ["ncurses"], "host_tools": [], "reviewed_system_build_tools": {}, "jobs": [{"name": "ncurses", "version": "6.6", "action": "build",
                                               "dependencies": [], "host_tools": []}],
                "counts": {"build": 1, "staged": 0, "official": 0}}
        execution = {"ncurses": {"version": "6.6", "action": "build", "sha256": self.digest, "dependencies": {}}}
        audit = {"formula": "ncurses", "files": [{"path": "bin/ncurses6-config"}], "errors": []}
        archive = self.tmp / "synthetic.zip"
        with zipfile.ZipFile(archive, "w") as z:
            for k, v in {"plan.json": plan, "execution.json": execution,
                         "ncurses-source-audit.json": audit, "ncurses-poured-audit.json": audit}.items():
                z.writestr("results/" + k, json.dumps(v))
            z.writestr(f"results/{fixed.STEM}.json", self.meta.read_bytes())
            z.writestr(f"results/{fixed.STEM}.tar.gz", self.data)
        review = {"schema": 1, "policy": "ncurses-6.6-fixed-cellar-proof-v1",
                  "formula": fixed.NAME, "version": fixed.VERSION, "target": fixed.TARGET,
                  "core_revision": fixed.CORE, "prefix": fixed.PREFIX, "cellar": fixed.CELLAR,
                  "run_id": run_id, "workflow_head": head, "artifact_id": 777,
                  "artifact_sha256": fixed.public.hash_file(archive), "archive_sha256": self.digest,
                  "metadata_sha256": fixed.public.hash_file(self.meta)}
        run = {"id": run_id, "head_sha": head, "status": "completed", "conclusion": "success",
               "repository": {"full_name": fixed.stage.REPO}, "head_repository": {"full_name": fixed.stage.REPO},
               "path": fixed.WORKFLOW}
        artifact = {"id": 777, "name": fixed.ARTIFACT_NAME, "digest": "sha256:" + review["artifact_sha256"],
                    "workflow_run": {"id": run_id, "head_sha": head}}
        return archive, review, run, artifact

    def test_successful_exact_synthetic_proof_and_failed_artifact_denied(self):
        archive, review, run, artifact = self.synthetic_build()
        with patch.object(fixed, "RECIPE", fixed.public.hash_file(self.recipe)):
            proof = fixed.render(archive, review, run, artifact, self.recipe, self.tmp / "fixed")
        self.assertEqual(proof["bottle_sha256"], self.digest)
        self.assertFalse(proof["publication_admitted"])
        self.assertIn('cellar: "/opt/homebrew/Cellar"', (self.tmp / "fixed/ncurses.rb").read_text())
        run["conclusion"] = "failure"
        with self.assertRaisesRegex(ValueError, "completed successful"):
            fixed.verified_review(review, run, artifact)
        run["conclusion"] = "success"
        review["run_id"] = run["id"] = 49818130175
        artifact["workflow_run"]["id"] = 49818130175
        with self.assertRaisesRegex(ValueError, "fresh specifically reviewed"):
            fixed.verified_review(review, run, artifact)


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--emit-recipe-fixture":
        emit_fixture_recipe(Path(sys.argv[2]))
    else:
        unittest.main()
