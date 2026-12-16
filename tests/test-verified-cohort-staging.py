import hashlib
import importlib.util
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"


def load(name):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / (name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


gate = load("verified-cohort-staging")
stage = load("stage-bottles")
resolver = load("resolve-batch")


class ExactReuseTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.temp = Path(temp.name)
        self.head, self.core = "a" * 40, "b" * 40
        self.tag = "monterey-arm64-batch-123"
        self.run = {"id": 123, "status": "completed", "conclusion": "success",
                    "head_sha": self.head, "repository": {"full_name": gate.REPO},
                    "head_repository": {"full_name": gate.REPO}}
        self.members, self.records, self.bottles, self.pins = {}, {}, {}, {}
        self.plan = {"schema": 1, "target": gate.public.TARGET, "status": "pilot-plan-only",
                     "core_revision": self.core, "counts": {"build": 3, "official": 0, "staged": 0},
                     "jobs": []}
        for name, deps in (("parent", []), ("child", ["parent"]), ("unrelated", [])):
            stem = f"{name}--1.0.arm64_monterey.bottle"
            payload = f"archive for {name}".encode()
            sha = gate.public.digest(payload)
            row = {"version": "1.0", "sha256": sha, "dependencies": {
                d: self.pins[d]["sha256"] for d in deps}}
            self.pins[name] = row
            self.records[name] = {"action": "build", **row}
            self.bottles[name] = {**row, "filename": f"{name}-1.0.arm64_monterey.bottle.tar.gz"}
            meta = {name: {"formula": {"name": name, "pkg_version": "1.0"}, "bottle": {
                "tags": {"arm64_monterey": {"sha256": sha, "cellar": "any",
                                           "local_filename": stem + ".tar.gz"}}}}}
            self.members[f"results/{stem}.json"] = self.encode(meta)
            self.members[f"results/{stem}.tar.gz"] = payload
            self.plan["jobs"].append({"name": name, "version": "1.0", "action": "build",
                                      "dependencies": deps, "host_tools": []})
        self.archive = self.temp / "approved.zip"
        self.entry = {"baseline": "cohort", "target": gate.public.TARGET, "label": "ci-verified",
                      "public_release": gate.public.PAGE + self.tag, "packages": list(self.pins)}
        self.evidence = {"schema": 1, "events": [self.entry], "baselines": {"cohort": self.pins}}

    @staticmethod
    def encode(value):
        return json.dumps(value).encode()

    def create_zip(self):
        manifest = {"schema": 1, "target": gate.public.TARGET, "core_revision": self.core,
                    "run_id": self.run["id"], "release_root_url": gate.public.DOWNLOAD + self.tag,
                    "bottles": self.bottles}
        raw = self.encode(manifest)
        self.entry["release_manifest_sha256"] = gate.public.digest(raw)
        self.members["release-layout/assets/manifest.json"] = raw
        self.members["results/plan.json"] = self.encode(self.plan)
        self.members["results/execution.json"] = self.encode(self.records)
        with zipfile.ZipFile(self.archive, "w") as z:
            for p, data in self.members.items():
                z.writestr(p, data)
        self.sha = gate.public.hash_file(self.archive)
        self.artifact = {"id": 789, "digest": "sha256:" + self.sha,
                         "workflow_run": {"id": 123, "head_sha": self.head}}

    def admit(self):
        self.out = self.temp / "admitted"
        return gate.materialize(self.evidence, "cohort", self.archive, self.run, self.artifact,
                                self.out, ["child"], artifact_id=789,
                                artifact_digest=self.sha, workflow_head=self.head)

    def test_original_metadata_admits_exact_recursive_closure_and_existing_stager(self):
        self.create_zip()
        lock = self.admit()
        self.assertEqual(set(lock["sources"][0]["bottles"]), {"child", "parent"})
        key = "results/child--1.0.arm64_monterey.bottle.json"
        self.assertEqual((self.out / "original" / Path(key).name).read_bytes(), self.members[key])
        dest = self.temp / "final-stage"
        stage.prepare(self.out / "staging-lock.json", self.out, dest)
        stage.verify(self.out / "staging-lock.json", dest)
        self.assertEqual(len(list(dest.iterdir())), 5)

    def test_reject_partial_attempt_even_if_archive_digest_matches(self):
        self.create_zip()
        self.run["conclusion"] = "failure"
        with self.assertRaisesRegex(ValueError, "completed successful"):
            self.admit()

    def test_public_archive_is_not_original_homebrew_evidence(self):
        self.members.pop("results/child--1.0.arm64_monterey.bottle.json")
        self.create_zip()
        with self.assertRaises(KeyError):
            self.admit()
        self.assertFalse(self.out.exists())

    def test_execution_dependency_drift_rejected(self):
        self.records["child"]["dependencies"] = {}
        self.create_zip()
        with self.assertRaisesRegex(ValueError, "recursive closure"):
            self.admit()

    def test_exact_zip_change_rejected(self):
        self.create_zip()
        with self.archive.open("ab") as f:
            f.write(b"changed zip")
        with self.assertRaisesRegex(ValueError, "ZIP hash mismatch"):
            self.admit()

    def test_zip_traversal_rejected_even_for_pinned_artifact(self):
        self.members["results/../unexpected"] = b"not used"
        self.create_zip()
        with self.assertRaisesRegex(ValueError, "unsafe"):
            self.admit()

    def test_optimized_legacy_stager_cannot_accept_rehashed_fabricated_metadata(self):
        self.create_zip()
        lock = self.admit()
        target = self.temp / "final-stage"
        lock_path = self.out / "staging-lock.json"
        stage.prepare(lock_path, self.out, target)
        digest = lock["sources"][0]["bottles"]["child"]["sha256"]
        file = target / (digest + ".json")
        file.write_bytes(file.read_bytes() + b"\n")
        manifest = target / "manifest.json"
        data = json.loads(manifest.read_text())
        data["bottles"]["child"]["metadata_sha256"] = gate.public.hash_file(file)
        manifest.write_text(json.dumps(data))
        result = subprocess.run([sys.executable, "-O", str(SCRIPTS / "stage-bottles.py"),
                                  "verify", str(lock_path), str(target)], capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("original JSON hash mismatch", result.stderr)

    def test_stripping_reuse_policy_does_not_fall_back_to_legacy(self):
        self.create_zip()
        lock = self.admit()
        lock.pop("reuse_policy")
        dest = self.temp / "final-stage"
        lock_path = self.out / "staging-lock.json"
        lock_path.write_text(json.dumps(lock))
        with self.assertRaisesRegex(ValueError, "downgraded"):
            stage.prepare(lock_path, self.out, dest)
        self.assertFalse(dest.exists())

    def test_live_resolver_cannot_erase_staged_runtime_edges(self):
        self.create_zip()
        lock = self.admit()
        data = {"formulae": [{"name": n, "full_name": n, "tap": "homebrew/core",
                              "versions": {"stable": "1.0"}, "revision": 0}
                             for n in ("child", "parent")]}
        good = resolver.planner.plan(data, ["child"])
        # A repeatable fixture: metadata does not declare the anchored parent.
        with self.assertRaisesRegex(ValueError, "runtime edges changed"):
            resolver.classify(data, good, lock, self.core, [], [])
        data["formulae"][0]["dependencies"] = ["parent"]
        good = resolver.planner.plan(data, ["child"])
        plan = resolver.classify(data, good, lock, self.core, [], [])
        self.assertEqual([j["name"] for j in plan["jobs"]], ["parent", "child"])


if __name__ == "__main__":
    unittest.main()
