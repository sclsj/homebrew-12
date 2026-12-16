#!/usr/bin/env python3
import copy
import importlib.util
import json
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


if __name__ == "__main__":
    unittest.main()
