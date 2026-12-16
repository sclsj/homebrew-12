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


if __name__ == "__main__":
    unittest.main()
