#!/usr/bin/env python3
import copy
import importlib.util
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "evidence", Path(__file__).resolve().parents[1] / "scripts/classify-monterey-evidence.py")
evidence = importlib.util.module_from_spec(spec)
spec.loader.exec_module(evidence)


def bottle(char, dependencies=None):
    return {"sha256": char * 64, "dependencies": dependencies or {}}


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        names = {"app": bottle("a", {"middle": "b" * 64}),
                 "middle": bottle("b", {"lib": "c" * 64}), "lib": bottle("c"),
                 "other": bottle("e")}
        self.manifest = {"target": "arm64_monterey", "bottles": copy.deepcopy(names)}
        self.event = {"target": "arm64_monterey", "baseline": "fixture", "packages": ["app"],
                      "label": "native-runtime-verified", "scope": "smoke test",
                      "source": "fixture", "os_build": "21G651"}
        self.catalog = {"schema": 1, "events": [self.event], "baselines": {"fixture": names}}

    def test_exact_closure_matches_and_unrelated_change_does_not_invalidate(self):
        self.manifest["bottles"]["other"] = bottle("f")
        self.assertEqual(evidence.classify(self.manifest, self.catalog)["app"][0]["label"],
                         "native-runtime-verified")

    def test_same_main_archive_but_new_transitive_hash_loses_label(self):
        self.manifest["bottles"]["lib"] = bottle("d")
        self.manifest["bottles"]["middle"]["dependencies"]["lib"] = "d" * 64
        self.assertEqual(evidence.classify(self.manifest, self.catalog)["app"], [])

    def test_new_primary_artifact_does_not_inherit(self):
        self.manifest["bottles"]["app"]["sha256"] = "f" * 64
        self.assertEqual(evidence.classify(self.manifest, self.catalog)["app"], [])

    def test_missing_dependency_fails_closed(self):
        del self.manifest["bottles"]["lib"]
        with self.assertRaisesRegex(ValueError, "Incomplete"):
            evidence.classify(self.manifest, self.catalog)

    def test_incomplete_macho_checks_never_mean_abi_verified(self):
        self.event.update(label="monterey-abi-verified", unresolved=0,
                          sdk_sha256="a" * 64, export_database_sha256="b" * 64,
                          report_sha256="c" * 64, coverage=["mandatory-imports"])
        self.assertEqual(evidence.classify(self.manifest, self.catalog)["app"], [])
        self.event["coverage"] = list(evidence.ABI_FIELDS)
        self.assertEqual(evidence.classify(self.manifest, self.catalog)["app"][0]["label"],
                         "monterey-abi-verified")
        self.event["unresolved"] = 1
        self.assertEqual(evidence.classify(self.manifest, self.catalog)["app"], [])


class ExternalEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.app = {**bottle("a", {"dep":"b"*64}), "version":"2.0"}
        self.dep = {**bottle("b"), "version":"1.0"}
        self.catalog={"schema":1,"baselines":{"new":{"app":self.app},"old":{"dep":self.dep}},"events":[
            {"target":"arm64_monterey","baseline":"old","packages":["dep"],"label":"ci-verified",
             "scope":"tested","source":"release", "public_release":"https://github.com/sclsj/homebrew-12/releases/tag/monterey-arm64-batch-123",
             "release_manifest_sha256":"d"*64},
            {"target":"arm64_monterey","baseline":"new","packages":["app"],"label":"ci-verified",
             "scope":"tested","source":"release", "dependency_baselines":{"dep":"old"}}]}
        name="dep-1.0.arm64_monterey.bottle.tar.gz"
        self.manifest={"target":"arm64_monterey","bottles":{"app":copy.deepcopy(self.app)},
          "external_dependencies":{"dep":{**self.dep, "release_baseline":"old",
            "release_tag":"monterey-arm64-batch-123","release_manifest_sha256":"d"*64,
            "filename":name,"public_url":"https://github.com/sclsj/homebrew-12/releases/download/monterey-arm64-batch-123/"+name,
            "release_recipe_sha256":"e"*64}}}

    def test_external_pin_supplies_closure_but_is_not_counted_as_new(self):
        labels=evidence.classify(self.manifest,self.catalog)
        self.assertEqual(list(labels),["app"])
        self.assertEqual(labels["app"][0]["label"],"ci-verified")
        self.assertEqual(set(evidence.closure(evidence.manifest_graph(self.manifest,self.catalog),"app")),{"app","dep"})

    def test_external_pin_drift_or_no_public_evidence_fails(self):
        self.manifest["external_dependencies"]["dep"]["release_manifest_sha256"]="f"*64
        with self.assertRaisesRegex(ValueError, "Unpinned"):
            evidence.classify(self.manifest,self.catalog)
        self.manifest["external_dependencies"]["dep"]["release_manifest_sha256"]="d"*64
        del self.catalog["events"][0]["public_release"]
        with self.assertRaisesRegex(ValueError, "Missing independently"):
            evidence.classify(self.manifest,self.catalog)

    def test_incomplete_event_cannot_certify_external_release(self):
        self.catalog["events"][1]["dependency_baselines"]={}
        with self.assertRaisesRegex(ValueError, "Incomplete or extra external evidence pins"):
            evidence.classify(self.manifest,self.catalog)


if __name__ == "__main__":
    unittest.main()
