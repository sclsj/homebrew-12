#!/usr/bin/env python3
import importlib.util
import json
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace

s = importlib.util.spec_from_file_location("diagnose",
    Path(__file__).resolve().parents[1] / "scripts/diagnose-fixed-cellar.py")
m = importlib.util.module_from_spec(s)
s.loader.exec_module(m)


class ClosedDiagnosis(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = Path(td.name)
        self.review_path = self.root / "review.json"
        self.recipe = "Formula/f/fixture.rb"
        self.core = self.root / "core"
        self.core.mkdir()
        self.git("init", "-q")
        self.git("config", "user.name", "Fixture")
        self.git("config", "user.email", "fixture@example.invalid")
        self.source = self.root / "source"
        self.source.write_bytes(b"exact upstream source fixture")
        self.source_sha = m.p.hash_file(self.source)
        self.url = "https://example.test/fixture-1.2.tar.xz"
        recipe = self.core / self.recipe
        recipe.parent.mkdir(parents=True)
        recipe.write_text(f'class Fixture < Formula\n  url "{self.url}"\n  sha256 "{self.source_sha}"\nend\n')
        self.git("add", ".")
        self.git("commit", "-qm", "Pinned source recipe")
        self.core_sha = self.git("rev-parse", "HEAD").strip()
        self.bottle = b"exact original fresh hosted fixture"
        self.bsha = m.p.digest(self.bottle)
        self.review = {"schema": 1, "mode": "fresh-standard-cellar-diagnosis-only-v1", "formula": "fixture",
            "version": "1.2", "target": m.TARGET, "core_revision": self.core_sha, "brew_sha": "a"*40,
            "recipe_path": self.recipe, "recipe_sha256": m.p.hash_file(recipe), "source_url": self.url,
            "source_sha256": self.source_sha, "rejected_run_id": 10, "fresh_run_id": 20,
            "run_attempt": 1, "workflow_head": "b"*40, "artifact_id": 183, "archive_sha256": self.bsha}
        self.stem = f"fixture--1.2.{m.TARGET}.bottle"
        self.raw = {"fixture": {"formula": {"name": "fixture", "pkg_version": "1.2"},
            "bottle": {"tags": {m.TARGET: {"sha256": self.bsha, "cellar": m.CELLAR,
                         "local_filename": self.stem + ".tar.gz", "filename": self.stem + ".tar.gz"}}}}}
        self.ctx = {"schema": 1, "scope": "fresh-hosted-cellar-diagnosis-only", "run_id": 20, "run_attempt": 1,
            "workflow_head": "b"*40, "formula": "fixture", "target": m.TARGET, "runner_environment": "github-hosted",
            "host_arch": "arm64", "monterey_fake": "12.0", "brew_sha": "a"*40, "core_revision": self.core_sha,
            "relocation_override_before": None, "relocation_override_after": None, "prefix_before": m.PREFIX,
            "prefix_after": m.PREFIX, "cellar_before": m.CELLAR, "cellar_after": m.CELLAR,
            "recipe_sha256": m.p.hash_file(recipe), "consumed_source_sha256": self.source_sha}
        plan = {"schema": 1, "status": "pilot-plan-only", "target": m.TARGET, "core_revision": self.core_sha,
            "roots": ["fixture"], "counts": {"build": 1, "official": 0, "staged": 0}, "host_tools": [],
            "reviewed_system_build_tools": {}, "jobs": [{"name": "fixture", "version":"1.2", "action":"build",
                                                           "dependencies":[], "host_tools":[]}]}
        exe = {"fixture": {"action": "build", "version": "1.2", "sha256": self.bsha, "dependencies": {}}}
        audit = {"formula": "fixture", "files": [{"path":"lib/fixture.dylib"}], "errors": []}
        self.files = {"plan.json": self.encode(plan), "execution.json": self.encode(exe),
                      "fixture-source-audit.json": self.encode(audit), "fixture-poured-audit.json": self.encode(audit),
                      self.stem+".tar.gz": self.bottle}
        self.zip = self.root / "original.zip"
        repo = {"full_name": m.strict.REPO}
        self.run = {"id":20, "head_sha":"b"*40, "status":"completed", "conclusion":"success", "run_attempt":1,
                    "path":".github/workflows/monterey-fixed-fixture-build.yml", "head_branch":"dot/monterey-fixed-fixture-diagnostic",
                    "repository":repo, "head_repository":repo}
        self.art = {"id":183, "name":"monterey-fresh-fixed-fixture-originals-NOT-PUBLISHABLE", "expired":False,
                    "workflow_run":{"id":20, "head_sha":"b"*40}}

    def git(self,*args):
        return subprocess.check_output(["git","-C",str(self.core),*args],text=True)

    @staticmethod
    def encode(obj):
        return json.dumps(obj).encode()

    def diagnose(self):
        self.files[m.PROBE] = self.encode(self.ctx)
        raw = self.encode(self.raw)
        self.files[self.stem + ".json"] = raw
        self.review["metadata_sha256"] = m.p.digest(raw)
        with zipfile.ZipFile(self.zip,"w") as z:
            for k,v in self.files.items():
                z.writestr("results/"+k,v)
        self.art["digest"] = "sha256:" + m.p.hash_file(self.zip)
        self.review["artifact_sha256"] = m.p.hash_file(self.zip)
        args = SimpleNamespace(review=self.review_path, run=self.root/"run.json", artifact=self.root/"artifact.json",
                               archive=self.zip, core=self.core,source=self.source)
        for obj,f in ((self.review,args.review),(self.run,args.run),(self.art,args.artifact)):
            f.write_bytes(self.encode(obj))
        return m.diagnose(args)

    def tag(self):
        return self.raw["fixture"]["bottle"]["tags"][m.TARGET]

    def test_standard_fixed_observation_never_admits_relocation_or_pub(self):
        r = self.diagnose()
        self.assertEqual(r["status"],"observed-standard-fixed-cellar-needs-dedicated-review")
        self.assertFalse(r["publication_admitted"])
        self.assertFalse(r["bottle_relocation_authorized"])

    def test_relocatable_observation_points_back_to_unchanged_lane(self):
        self.tag()["cellar"] = ":any_skip_relocation"
        self.assertEqual(self.diagnose()["status"],"observed-relocatable-metadata-keep-existing-normal-lane")

    def test_wrong_cellar_prefix_or_tag_conflict_stays_blocked(self):
        for edit,reason in (({"cellar":"/opt/other/Cellar"},"nonstandard absolute"), ({"prefix":"/usr/local"},"disagrees")):
            old = dict(self.tag())
            self.tag().update(edit)
            with self.assertRaisesRegex(ValueError,reason):
                self.diagnose()
            self.tag().clear()
            self.tag().update(old)
        self.raw["fixture"]["bottle"]["cellar"] = ":any"
        with self.assertRaisesRegex(ValueError,"contradictory"):
            self.diagnose()

    def test_host_must_actually_record_standard_paths_and_no_relocation(self):
        self.ctx["relocation_override_after"] = "1"
        with self.assertRaisesRegex(ValueError,"no-relocation"):
            self.diagnose()
        self.ctx["relocation_override_after"] = None
        self.ctx["cellar_before"] = "/other/Cellar"
        with self.assertRaisesRegex(ValueError,"standard prefix"):
            self.diagnose()

    def test_failed_generic_or_rejected_old_run_never_diagnoses_an_offender(self):
        self.run["conclusion"] = "failure"
        with self.assertRaisesRegex(ValueError,"completed successful"):
            self.diagnose()
        self.run["conclusion"] = "success"
        self.run["path"] = ".github/workflows/monterey-closed-cohort.yml"
        with self.assertRaisesRegex(ValueError,"fresh successful named"):
            self.diagnose()
        self.review["rejected_run_id"] = 20
        with self.assertRaisesRegex(ValueError,"fresh later"):
            self.diagnose()

    def test_wrong_source_or_other_bottle_scope_refused(self):
        self.source.write_bytes(b"wrong archive")
        with self.assertRaisesRegex(ValueError,"primary source bytes differ"):
            self.diagnose()
        self.source.write_bytes(b"exact upstream source fixture")
        self.files["other--1.0.arm64_monterey.bottle.tar.gz"] = b"unexpected"
        with self.assertRaisesRegex(ValueError,"another bottle"):
            self.diagnose()

    def test_bottle_bytes_must_equal_original_metadata_and_execution_pin(self):
        self.files[self.stem+".tar.gz"] += b"tamper"
        with self.assertRaisesRegex(ValueError,"original archive SHA differs"):
            self.diagnose()


if __name__ == "__main__":
    unittest.main()
