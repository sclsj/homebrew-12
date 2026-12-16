#!/usr/bin/env python3
import copy
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location("r", Path(__file__).resolve().parents[1] / "scripts/record-libedit-system-ncurses.py")
r = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r)


class Recorder(unittest.TestCase):
    def test_exact_baseline_plus_own_version_only(self):
        before = ["zlib/1"]
        good = ["libedit/" + r.a.VERSION, "zlib/1"]
        self.assertEqual(r.compare_inventory(before, good, True), {"new_kegs": good[:1]})
        self.assertEqual(r.compare_inventory(before, before, False), {"new_kegs": []})
        for bad in (["libedit/2024", "zlib/1"], sorted(good + ["ncurses/6.6"]), good[:1]):
            with self.subTest(seen=bad), self.assertRaisesRegex(ValueError, "inventory"):
                r.compare_inventory(before, bad, True)

    def test_exact_build_and_pour_receipts_and_no_fallback(self):
        raw = {"built_as_bottle": True, "poured_from_bottle": False, "runtime_dependencies": [],
               "source": {"tap": "homebrew/core", "tap_git_head": r.a.CORE, "spec": "stable", "versions": {"stable": r.a.VERSION}}}
        r.receipt(raw, False)
        r.receipt({**raw, "poured_from_bottle": True}, True)
        for bad, poured in ((raw, True), ({**raw, "runtime_dependencies": [{"full_name":"ncurses"}]}, False),
                             ({**raw, "source": {**raw["source"], "tap": "someone/else"}}, False),
                             ({**raw, "relocated_build_prefix": "/tmp/elsewhere"}, False)):
            with self.subTest(receipt=bad), self.assertRaisesRegex(ValueError, "receipt"):
                r.receipt(bad, poured)

    def test_exact_original_brew_schema_and_bottle_bytes(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / f"libedit--{r.a.VERSION}.{r.TARGET}.bottle.tar.gz"
            p.write_bytes(b"synthetic fixture: no actual executable")
            row = {"formula": {"name": "libedit", "pkg_version": r.a.VERSION,
                               "path": "Library/Taps/homebrew/homebrew-core/" + r.a.RECIPE,
                               "tap_git_path":r.a.RECIPE, "tap_git_revision":r.a.CORE,
                               "tap_git_remote":"https://github.com/sclsj/homebrew-core.git"},
                   "bottle": {"cellar":"/opt/homebrew/Cellar","rebuild":0,
                              "tags": {r.TARGET: {"sha256": r.a.sha(p)}}}}
            for cellar in ("/opt/homebrew/Cellar", "any", "any_skip_relocation"):
                row["bottle"]["cellar"] = cellar
                self.assertEqual(r.bottle({"libedit":row}, p)["cellar"], cellar)
            wrong = copy.deepcopy(row)
            wrong["bottle"]["cellar"] = "/tmp/alternate/Cellar"
            with self.assertRaisesRegex(ValueError, "Cellar"):
                r.bottle({"libedit":wrong}, p)
            wrong = copy.deepcopy(row)
            wrong["formula"]["tap_git_revision"] = "c" * 40
            with self.assertRaisesRegex(ValueError, "provenance"):
                r.bottle({"libedit":wrong}, p)
            p.write_bytes(b"edited bottle")
            with self.assertRaisesRegex(ValueError, "exact bottle"):
                r.bottle({"libedit":row}, p)

    def test_outcome_refuses_missing_evidence_and_does_not_claim_abi(self):
        with tempfile.TemporaryDirectory() as d:
            e = Path(d)
            raw = {"archive_sha256": "f" * 64, "cellar": "any"}
            meta = e / "m.json"
            meta.write_text("{}")
            argv = (raw, meta, e, "4", "2", "b"*40)
            with self.assertRaisesRegex(ValueError, "evidence"):
                r.outcome(*argv)
            for n in ("validated-target-metadata.json", "rechecked-target-metadata.json", "validated-original-source.json", "host.json",
                      "source-inspect.json", "poured-inspect.json", "source-keg.json", "poured-keg.json",
                      "source-receipt.json", "poured-receipt.json", "source-inventory.json", "poured-inventory.json",
                      "caller-static.json", "caller-dyld.json"):
                (e/n).write_text(json.dumps({"synthetic":n}))
            output = r.outcome(*argv)
            self.assertFalse(output["release_or_cache_admitted"])
            self.assertFalse(output["monterey_abi_verified"])
            self.assertFalse(output["monterey_native_runtime_verified"])


if __name__ == "__main__":
    unittest.main()
