#!/usr/bin/env python3
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

CHECK = Path(__file__).resolve().parents[1] / "scripts/check-upgrade-kegs.py"


class KegTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.prefix = self.root / "sandbox"
        (self.prefix / "opt").mkdir(parents=True)
        self.old, self.new = self.root / "old.json", self.root / "new.json"
        self.old.write_text(json.dumps({n: {"version": "1"} for n in ("xz", "jq", "brotli")}))
        self.new.write_text(json.dumps({"schema": 1, "bottles": {
            n: {"version": "2"} for n in ("xz", "jq", "brotli")}}))
        for n in ("xz", "jq", "brotli"):
            self.pour(n, "1")

    def pour(self, name, version):
        path = self.prefix / "Cellar" / name / version
        path.mkdir(parents=True)
        (path / "INSTALL_RECEIPT.json").write_text(json.dumps({"poured_from_bottle": True}))
        (path / "payload").write_text(version)
        self.link(name, version)
        return path

    def link(self, name, version):
        link = self.prefix / "opt" / name
        link.unlink(missing_ok=True)
        link.symlink_to(self.prefix / "Cellar" / name / version)

    def check(self, phase, expected_error=None):
        p = subprocess.run([sys.executable, "-O", str(CHECK), phase, "--prefix", str(self.prefix),
                            "--baseline", str(self.old), "--candidate", str(self.new),
                            "--evidence", str(self.root / "evidence")], capture_output=True, text=True)
        if expected_error:
            self.assertNotEqual(p.returncode, 0, p.stdout)
            self.assertIn(expected_error, p.stderr)
        else:
            self.assertEqual(p.returncode, 0, p.stderr)

    def test_history_and_exact_rollback(self):
        self.check("before")
        self.pour("xz", "2")
        self.check("partial")
        self.pour("jq", "2")
        self.check("observed-auto-dependents")
        self.pour("brotli", "2")
        self.check("after")
        for n in ("xz", "jq", "brotli"):
            self.link(n, "1")
        self.check("rollback")
        for n in ("xz", "jq", "brotli"):
            self.link(n, "2")
        self.check("restore")

    def test_payload_changes_fail_even_with_python_optimization(self):
        self.check("before")
        self.pour("xz", "2")
        (self.prefix / "Cellar/xz/1/payload").write_text("changed")
        self.check("partial", "Historical payload changed")

    def test_deterministic_partial_still_rejects_auto_upgraded_dependents(self):
        self.check("before")
        self.pour("xz", "2")
        self.pour("jq", "2")
        self.check("partial", "active link resolves")
        self.check("observed-auto-dependents")
        self.check("after", "expected keg 2 is missing")

    def test_source_receipt_rejected(self):
        (self.prefix / "Cellar/xz/1/INSTALL_RECEIPT.json").write_text(
            json.dumps({"poured_from_bottle": False}))
        self.check("before", "Not poured from a bottle")


if __name__ == "__main__":
    unittest.main()
