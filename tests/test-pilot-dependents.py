#!/usr/bin/env python3
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "dependents", Path(__file__).resolve().parents[1] / "scripts/report-pilot-dependents.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class ReceiptTests(unittest.TestCase):
    def test_historical_and_active_dependents_and_incomplete_inventory(self):
        with tempfile.TemporaryDirectory() as d:
            prefix = Path(d)
            (prefix / "opt").mkdir()
            def receipt(key, names):
                path = prefix / "Cellar" / key
                path.mkdir(parents=True)
                if names is not None:
                    (path / "INSTALL_RECEIPT.json").write_text(json.dumps({
                        "runtime_dependencies": [{"full_name": n} for n in names]}))
                return path
            receipt("xz/1", [])
            receipt("zstd/1", ["xz"])
            receipt("consumer/1", ["homebrew/core/xz"])
            active = receipt("consumer/2", ["zstd", "other/tap/other"])
            (prefix / "opt/consumer").symlink_to(active)
            receipt("custom/1", ["owner/tap/xz"])
            receipt("unknown/1", None)
            result = module.report(prefix)
            self.assertEqual(result["kegs_checked"], 6)
            self.assertEqual(result["missing_or_unusable_receipts"], ["unknown/1"])
            self.assertEqual(result["receipt_matches"], [
                {"keg": "consumer/1", "active_opt": False, "uses": ["xz"]},
                {"keg": "consumer/2", "active_opt": True, "uses": ["zstd"]},
            ])


if __name__ == "__main__":
    unittest.main()
