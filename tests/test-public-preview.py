#!/usr/bin/env python3
import copy
import importlib.util
import hashlib
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "public_gate", Path(__file__).resolve().parents[1] / "scripts/check-public-preview.py")
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


class PreviewTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.r = Path(folder.name)
        self.tag = "monterey-arm64-batch-123"
        self.m = {"schema":1,"target":"arm64_monterey","status":"ci-only-candidate-layout",
                  "release_root_url":gate.ROOT + self.tag, "bottles":{}}
        for n, ch in (("app","a"),("lib","b")):
            self.m["bottles"][n] = {
                "version":"1.0","filename":f"{n}-1.0.arm64_monterey.bottle.tar.gz",
                "sha256":ch*64,"release_recipe_sha256":"c"*64,"dependencies":{}}
        self.m["bottles"]["app"]["dependencies"] = {"lib":"b"*64}
        self.lock={"schema":1,"target":"arm64_monterey","releases":[
            {"tag":self.tag,"recipes":{"app":"Formula/a/app.rb","lib":"Formula/lib/lib.rb"}}]}
        self.persist()

    def persist(self):
        p = self.r / f"{self.tag}.json"
        p.write_text(json.dumps(self.m))
        self.lock["releases"][0]["manifest_sha256"] = gate.sha(p)

    def test_correct_deps_and_lib_directory(self):
        rows = gate.records(self.lock,self.r)
        self.assertEqual(rows["lib"]["path"],"Formula/lib/lib.rb")
        self.assertEqual(rows["app"]["dependencies"],{"lib":"b"*64})

    def test_fixed_cellar_rows_require_their_separate_gate(self):
        self.m["bottles"]["lib"]["bottle_constraints"] = {
            "mode":"fixed-cellar", "prefix":"/opt/homebrew",
            "cellar":"/opt/homebrew/Cellar", "relocation_allowed":False}
        self.persist()
        with self.assertRaisesRegex(ValueError, "explicit cellar constraint needs separate proof"):
            gate.records(self.lock, self.r)

    def test_fails_wrong_dependency_hash(self):
        self.m["bottles"]["app"]["dependencies"]["lib"] = "e"*64
        self.persist()
        with self.assertRaisesRegex(ValueError, "incorrect runtime dependency"):
            gate.records(self.lock,self.r)

    def test_fails_root_mismatch(self):
        self.m["release_root_url"] += "/changed"
        self.persist()
        with self.assertRaisesRegex(ValueError, "Unexpected manifest identity"):
            gate.records(self.lock,self.r)

    def test_fails_already_selected_duplicate(self):
        self.lock["releases"].append(copy.deepcopy(self.lock["releases"][0]))
        with self.assertRaisesRegex(ValueError, "repeated recipe"):
            gate.records(self.lock,self.r)

    def test_fails_manifest_changed_after_review(self):
        (self.r / f"{self.tag}.json").write_text("{}")
        with self.assertRaisesRegex(ValueError, "Manifest digest mismatch"):
            gate.records(self.lock,self.r)


class ExternalPreviewTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.scratch = Path(temporary.name)
        self.records_dir = self.scratch / "manifests"
        self.records_dir.mkdir()
        self.core = self.scratch / "git"
        self.core.mkdir()
        self.external_tag = "monterey-arm64-batch-100"
        self.new_tag = "monterey-arm64-batch-200"
        self.b = {"gmp": b"exact existing GMP recipe", "base": b"exact existing base recipe",
                  "unrelated": b"not selected", "mpfr": b"exact new MPFR recipe"}
        self.paths = {n: f"Formula/{n[0]}/{n}.rb" for n in self.b}

        def bottle(name, ch, deps):
            return {"version": "1.0", "filename": f"{name}-1.0.arm64_monterey.bottle.tar.gz",
                    "sha256": ch*64, "release_recipe_sha256": hashlib.sha256(self.b[name]).hexdigest(),
                    "dependencies": deps}

        self.external = {"schema": 1, "target": "arm64_monterey", "status": "ci-only-candidate-layout",
                         "release_root_url": gate.ROOT + self.external_tag, "run_id": 100,
                         "core_revision": "1" * 40, "bottles": {
                             "gmp": bottle("gmp", "a", {"base": "b"*64}),
                             "base": bottle("base", "b", {}),
                             "unrelated": bottle("unrelated", "c", {}),
                         }}
        self.new = {"schema": 1, "target": "arm64_monterey", "status": "ci-only-candidate-layout",
                    "release_root_url": gate.ROOT + self.new_tag,
                    "bottles": {"mpfr": bottle("mpfr", "d", {"gmp": "a"*64})}}
        self.lock = {"schema": 1, "target": "arm64_monterey",
                     "releases": [{"tag": self.new_tag, "recipes": {"mpfr": self.paths["mpfr"]}}],
                     "external_releases": [{"baseline": "released-foundation", "tag": self.external_tag,
                                            "roots": {"gmp": "a"*64},
                                            "recipes": {n: self.paths[n] for n in ("gmp", "base")}}]}
        self.evidence = {"schema": 1, "baselines": {"released-foundation": {
            n: {k: copy.deepcopy(row[k]) for k in ("version", "sha256", "dependencies")}
            for n, row in self.external["bottles"].items()}},
            "events": [{"baseline": "released-foundation", "target": "arm64_monterey",
                        "label": "ci-verified", "packages": sorted(self.external["bottles"]),
                        "public_release": "https://github.com/sclsj/homebrew-12/releases/tag/" + self.external_tag}]}
        self.persist()

    def persist(self, *, update_evidence=True):
        first = self.records_dir / f"{self.external_tag}.json"
        second = self.records_dir / f"{self.new_tag}.json"
        first.write_text(json.dumps(self.external))
        second.write_text(json.dumps(self.new))
        self.lock["external_releases"][0]["manifest_sha256"] = gate.sha(first)
        self.lock["releases"][0]["manifest_sha256"] = gate.sha(second)
        if update_evidence:
            self.evidence["events"][0]["release_manifest_sha256"] = gate.sha(first)

    def rows(self):
        return gate.records(self.lock, self.records_dir, self.evidence)

    def write(self, key, data):
        p = self.core / self.paths[key]
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.core), *args], text=True).strip()

    def commit(self):
        self.git("add", ".")
        self.git("-c", "user.name=Tester", "-c", "user.email=test@example.invalid",
                 "commit", "-qm", "fixture snapshot")
        return self.git("rev-parse", "HEAD")

    def checkout(self, *, replaced_baseline=False, changed_external=False):
        self.git("init", "-q")
        self.write("gmp", (b"replaced GMP at baseline" if replaced_baseline else self.b["gmp"]))
        self.write("base", self.b["base"])
        self.lock["baseline"] = self.commit()
        self.write("mpfr", self.b["mpfr"])
        if changed_external:
            self.write("gmp", b"new GMP change in preview")
        self.lock["core_sha"] = self.commit()

    def test_exact_recursive_subset_keeps_parent_recipes_and_only_changes_mpfr(self):
        rows = self.rows()
        self.assertEqual(set(rows), {"mpfr", "gmp", "base"})
        self.assertFalse(rows["mpfr"]["external"])
        self.assertTrue(rows["gmp"]["external"] and rows["base"]["external"])
        self.assertEqual(rows["gmp"]["release_root"], gate.ROOT + self.external_tag)
        self.checkout()
        gate.verify_recipes(self.lock, rows, self.core)

    def test_external_worktree_or_parent_blob_cannot_be_replaced(self):
        rows = self.rows()
        self.checkout(replaced_baseline=True)
        self.write("gmp", self.b["gmp"])  # Forged worktree cannot hide Git blob drift.
        with self.assertRaisesRegex(ValueError, "External baseline recipe bytes differ"):
            gate.verify_recipes(self.lock, rows, self.core)

    def test_external_recipe_cannot_become_a_diff(self):
        rows = self.rows()
        self.checkout(changed_external=True)
        with self.assertRaisesRegex(ValueError, "external recipes must be unchanged"):
            gate.verify_recipes(self.lock, rows, self.core)

    def test_independent_public_manifest_and_root_pins(self):
        self.external["bottles"]["gmp"]["release_recipe_sha256"] = "7" * 64
        self.persist(update_evidence=False)
        with self.assertRaisesRegex(ValueError, "independently recorded prior release"):
            self.rows()
        self.persist()
        self.lock["external_releases"][0]["roots"]["gmp"] = "8" * 64
        with self.assertRaisesRegex(ValueError, "External root digest mismatch"):
            self.rows()

    def test_missing_recursive_and_unrelated_external_rows_are_refused(self):
        extra = self.lock["external_releases"][0]
        extra["recipes"].pop("base")
        with self.assertRaisesRegex(ValueError, "exactly the recursive closure"):
            self.rows()
        extra["recipes"]["base"] = self.paths["base"]
        extra["roots"]["unrelated"] = "c" * 64
        extra["recipes"]["unrelated"] = self.paths["unrelated"]
        with self.assertRaisesRegex(ValueError, "exactly the dependencies used"):
            self.rows()

    def test_external_and_changed_scope_may_not_overlap(self):
        self.new["bottles"]["gmp"] = copy.deepcopy(self.external["bottles"]["gmp"])
        self.lock["releases"][0]["recipes"]["gmp"] = self.paths["gmp"]
        self.persist()
        with self.assertRaisesRegex(ValueError, "repeated recipe"):
            self.rows()

    def test_edited_external_manifest_not_accepted_when_rehashed(self):
        self.external["bottles"]["gmp"]["dependencies"]["base"] = "f" * 64
        self.persist()
        with self.assertRaisesRegex(ValueError, "public dependencies differs"):
            self.rows()


if __name__ == "__main__":
    unittest.main()
