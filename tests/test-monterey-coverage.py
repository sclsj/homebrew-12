#!/usr/bin/env python3
import copy
import importlib.util
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "coverage", Path(__file__).resolve().parents[1] / "scripts/report-monterey-coverage.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class CoverageTests(unittest.TestCase):
    def setUp(self):
        self.rev = "0" * 40
        self.inventory = {"schema": 1, "core_revision": self.rev, "formula_count": 3,
                          "formulae": [{"formula": n} for n in ("p", "q", "r")]}
        self.manifest = {"target": "arm64_monterey", "core_revision": self.rev, "bottles": {
            n: {"version": "1", "sha256": ch * 64, "dependencies": {}}
            for n, ch in (("p", "a"), ("q", "b"))}}
        self.catalog = {"schema": 1, "baselines": {"sample": self.manifest["bottles"]}, "events": [
            {"label": t, "baseline": "sample", "target": "arm64_monterey", "scope": "fixture only",
             "source": "fixture", "os_build": "test", "packages": ["p"]}
            for t in ("ci-verified", "native-runtime-verified")]}

    def test_distinguishes_unlisted_and_unproven_and_labels_are_nonexclusive(self):
        d = module.report(self.inventory, [self.manifest, self.manifest], self.catalog)
        self.assertEqual(d["listed_in_manifests"], 2)
        self.assertEqual(d["no_selected_manifest"], 1)
        self.assertEqual(d["listed_but_without_matching_evidence"], 1)
        self.assertEqual(d["label_counts"], {"ci-verified": 1, "monterey-abi-verified": 0,
                                            "native-runtime-verified": 1})

    def test_refuses_conflicting_same_name_even_if_version_same(self):
        other = copy.deepcopy(self.manifest)
        other["bottles"]["p"]["sha256"] = "c"*64
        with self.assertRaisesRegex(ValueError, "Conflicting selected manifests"):
            module.report(self.inventory, [self.manifest, other], self.catalog)

    def test_different_core_revision_refused(self):
        other = copy.deepcopy(self.manifest)
        other["core_revision"] = "1"*40
        with self.assertRaisesRegex(ValueError, "different core revisions"):
            module.report(self.inventory, [other], self.catalog)

    def test_rejects_package_not_in_inventory(self):
        self.manifest["bottles"]["s"] = {"version": "1", "sha256": "c"*64, "dependencies": {}}
        with self.assertRaisesRegex(ValueError, "missing from inventory"):
            module.report(self.inventory, [self.manifest], self.catalog)


if __name__ == "__main__":
    unittest.main()
