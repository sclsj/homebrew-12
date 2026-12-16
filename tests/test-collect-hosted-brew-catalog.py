#!/usr/bin/env python3
import importlib.util
import json
import os
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
s = importlib.util.spec_from_file_location("catalog", ROOT / "scripts/collect-hosted-brew-catalog.py")
m = importlib.util.module_from_spec(s)
s.loader.exec_module(m)


class Catalog(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.lock = json.loads((ROOT / "tests/fixtures/monterey-catalog-sample.json").read_text())
        self.rev = self.lock["core_revision"]

    def row(self, n, **kw):
        recipe = self.lock["recipes"][n]
        f = {"full_name": n, "name": n, "tap": "homebrew/core", "tap_git_head": self.rev,
             "ruby_source_path": recipe["path"], "ruby_source_checksum": {"sha256": recipe["sha256"]},
             "disabled": False, "deprecated": False, "revision": 0, "versions": {"stable": "1.0"}}
        f.update({k: [] for k in m.FIELDS})
        f.update(kw)
        return json.dumps({"formulae": [f], "casks": []}).encode()

    def test_bounded_real_query_argv_and_failed_unsupported_rows_are_reported(self):
        seen = []
        def brew(args, **kwargs):
            self.assertEqual(args[:3], [str(self.root / "bin/brew"), "info", "--json=v2"])
            self.assertEqual(kwargs["timeout"], 45)
            n = args[-1].removeprefix("homebrew/core/")
            seen.append(n)
            if n == "libidn":
                return subprocess.CompletedProcess(args, 1, b"", b"Brew error")
            if n == "libffi":
                return subprocess.CompletedProcess(args, 0, self.row(n, tap_git_head="f"*40), b"")
            if n == "libyaml":
                raise subprocess.TimeoutExpired(args, timeout=45)
            raw = self.row(n, disabled=n == "guile")
            return subprocess.CompletedProcess(args, 0, raw, b"")
        data = m.collect(self.lock, self.root, self.lock["roots"], 3141, "d"*40, self.root / "logs", execute=brew)
        self.assertEqual(seen, self.lock["roots"])
        self.assertEqual([f["name"] for f in data["formulae"]], ["cpio", "guile"])
        self.assertEqual({n: r["state"] for n, r in data["outcomes"].items()},
            {"cpio": "metadata-measured", "libidn": "metadata-invocation-failed",
             "libffi": "unsupported-or-invalid-metadata", "libyaml": "metadata-invocation-timeout",
             "guile": "measured-disabled-or-deprecated"})
        self.assertEqual((self.root / "logs/cpio.brew-info.json").read_bytes(), self.row("cpio"))
        self.assertFalse((self.root / "logs/libffi.brew-info.json").exists())

    def test_wrong_recipe_tap_core_or_multiple_rows_never_admitted(self):
        spec = self.lock["recipes"]["cpio"]
        for opts in ({"ruby_source_checksum": {"sha256": "e"*64}}, {"tap": "other/tap"},
                     {"ruby_source_path": "Formula/c/other.rb"}):
            with self.subTest(opts=opts), self.assertRaisesRegex(ValueError, "reviewed formula recipe"):
                m.archive_payload(self.row("cpio", **opts), "cpio", spec, self.rev)
        raw = json.loads(self.row("cpio"))
        raw["formulae"] *= 2
        with self.assertRaises(ValueError):
            m.archive_payload(json.dumps(raw).encode(), "cpio", spec, self.rev)

    def test_unreviewed_or_duplicate_roots_refused_before_git(self):
        self.lock["roots"].append("other")
        with self.assertRaisesRegex(ValueError, "exact reviewed roots"):
            m.reviewed(self.lock, self.root, self.root)
        self.lock["roots"][-1] = "cpio"
        with self.assertRaisesRegex(ValueError, "exact reviewed roots"):
            m.reviewed(self.lock, self.root, self.root)

    def test_requires_hosted_not_a_local_mac(self):
        with patch.dict(os.environ, {"GITHUB_ACTIONS": "false"}, clear=True):
            with self.assertRaisesRegex(ValueError, "disposable hosted ARM64"):
                m.strict_host()


if __name__ == "__main__":
    unittest.main()
