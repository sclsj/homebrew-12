#!/usr/bin/env python3
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

s = importlib.util.spec_from_file_location("proof",
    Path(__file__).resolve().parents[1] / "scripts/prove-fixed-chibi-legacy.py")
m = importlib.util.module_from_spec(s)
s.loader.exec_module(m)


class ChibiProof(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = Path(td.name)
        self.fixture = b"synthetic original bottle for local verification only"
        self.sha = m.p.digest(self.fixture)
        pin = patch.dict(m.APPROVED, {"archive_sha256": self.sha})
        pin.start()
        self.addCleanup(pin.stop)

    def test_only_exact_fixed_stanza_substituted_no_test_or_source_mutation(self):
        raw = (b'class ChibiScheme < Formula\n  url "https://example.test/current.tar.gz"\n\n'
               b'  bottle do\n    sha256 arm64_sonoma: "ignored"\n  end\n\n'
               b'  deny_network_access!\n\n  test do\n    assert true\n  end\nend\n')
        recipe = self.root / "chibi-scheme.rb"
        recipe.write_bytes(raw)
        metadata = self.root / (m.c.STEM + ".json")
        metadata.write_text(json.dumps({m.c.FORMULA: {"formula": {"name": m.c.FORMULA, "pkg_version": m.c.VERSION},
            "bottle": {"tags": {m.d.TARGET: {"cellar": m.d.CELLAR, "sha256": self.sha,
               "local_filename": m.c.STEM + ".tar.gz", "filename": m.FILENAME}}}}}))
        (self.root / (m.c.STEM + ".tar.gz")).write_bytes(self.fixture)
        with self.assertRaisesRegex(ValueError, "Unexpected cellar"):
            m.legacy.generate(recipe, metadata, self.root, m.ROOT)
        text = m.legacy._generate(recipe, metadata, self.root, m.ROOT, reviewed_fixed_cellar=m.d.CELLAR).encode()
        m.safe_render(raw, text, self.sha)
        self.assertEqual((self.root / "serve" / m.FILENAME).read_bytes(), self.fixture)
        for mutant in (text.replace(b"assert true", b"assert false"), text.replace(b'"/opt/homebrew/Cellar"', b":any"),
                       text.replace(b"127.0.0.1:8765", b"127.0.0.1:9999")):
            with self.assertRaisesRegex(ValueError, "changed more than the bottle stanza"):
                m.safe_render(raw, mutant, self.sha)

    def probe(self, name, pref, cell, eligible):
        f = {"formula": m.c.FORMULA, "version": m.c.VERSION, "prefix": pref, "cellar": cell,
             "archive_sha256": self.sha, "url": m.URL, "metadata_cellar": m.d.CELLAR, "bottle_eligible": eligible}
        (self.root / (name + ".json")).write_text(json.dumps(f))

    def test_independent_location_controls_required_and_no_false_fallback(self):
        self.probe("standard", m.d.PREFIX, m.d.CELLAR, True)
        self.probe("wrong-cellar", m.d.PREFIX, "/tmp/alternate/Cellar", False)
        self.probe("wrong-prefix", "/tmp/wrong-prefix", m.d.CELLAR, False)
        self.probe("wrong-both", "/tmp/alternate", "/tmp/alternate/Cellar", False)
        self.assertEqual(len(m.validate_selectors(self.root)), 4)
        self.probe("wrong-cellar", "/tmp/wrong-prefix", "/tmp/alternate/Cellar", False)
        with self.assertRaisesRegex(ValueError, "independently exercise"):
            m.validate_selectors(self.root)
        self.probe("wrong-cellar", m.d.PREFIX, "/tmp/alternate/Cellar", True)
        with self.assertRaisesRegex(ValueError, "decision"):
            m.validate_selectors(self.root)

    def test_resolved_version_url_fixed_cellar_and_dependency_set_match(self):
        item = {"url": m.URL, "sha256": self.sha, "cellar": m.d.CELLAR}
        f = {"name": m.c.FORMULA, "versions": {"stable": m.c.VERSION}, "revision": 0, "dependencies": [],
             "recommended_dependencies": [], "bottle": {"stable": {"root_url": m.ROOT,
                           "files": {m.d.TARGET: item}}}}
        m.metadata({"formulae": [f]})
        item["cellar"] = ":any"
        with self.assertRaisesRegex(ValueError, "exact fixed location"):
            m.metadata({"formulae": [f]})

    def test_pour_requires_named_receipt_and_exact_loopback_cache_bytes(self):
        downloads = self.root / "downloads"
        downloads.mkdir()
        cached = downloads / (m.p.digest(m.URL.encode()) + "--" + m.FILENAME)
        cached.write_bytes(self.fixture)
        receipt = {"poured_from_bottle": True, "loaded_from_api": False, "runtime_dependencies": [],
                   "installed_on_request": True, "installed_as_dependency": False}
        log = f'127.0.0.1 "GET /{m.FILENAME} HTTP/1.1" 200 -'
        m.verify_pour(self.root, receipt, log)
        with self.assertRaisesRegex(ValueError, "named bottle receipt"):
            m.verify_pour(self.root, dict(receipt, poured_from_bottle=False), log)
        with self.assertRaisesRegex(ValueError, "successful exact loopback"):
            m.verify_pour(self.root, receipt, log.replace(" 200", " 404"))
        cached.write_bytes(b"replaced bottle")
        with self.assertRaisesRegex(ValueError, "local file SHA differs"):
            m.verify_pour(self.root, receipt, log)
        cached.rename(downloads / ("f"*64 + "--" + m.FILENAME))
        with self.assertRaisesRegex(ValueError, "URL-keyed"):
            m.verify_pour(self.root, receipt, log)


if __name__ == "__main__":
    unittest.main()
