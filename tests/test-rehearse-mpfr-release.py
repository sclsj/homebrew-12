#!/usr/bin/env python3
import copy
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

p = Path(__file__).resolve().parents[1] / "scripts/rehearse-mpfr-release.py"
s = importlib.util.spec_from_file_location("rehearse", p)
r = importlib.util.module_from_spec(s)
s.loader.exec_module(r)


class Rehearsal(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.cellar = self.root / "Cellar"
        self.downloads = self.root / "cache/downloads"
        self.downloads.mkdir(parents=True)
        self.cellar.mkdir()
        self.rows = {}
        self.metadata = {"formulae": []}
        for n, version, root in (("gmp", "6.3.0", "https://github.com/sclsj/homebrew-12/releases/download/foundation"),
                                 ("mpfr", "4.2.2", r.LOCAL)):
            filename = f"{n}-{version}.arm64_monterey.bottle.tar.gz"
            blob = n.encode()
            url = root + "/" + filename
            sha = r.public.digest(blob)
            deps = {"gmp": self.rows["gmp"][0]["sha256"]} if n == "mpfr" else {}
            self.rows[n] = {"version": version, "sha256": sha, "filename": filename,
                            "dependencies": deps}, url
            receipt = self.cellar / n / version / "INSTALL_RECEIPT.json"
            receipt.parent.mkdir(parents=True)
            r.write(receipt, {"poured_from_bottle": True, "installed_as_dependency": n == "gmp",
                              "loaded_from_api": False, "installed_on_request": n == "mpfr",
                              "runtime_dependencies": [{"full_name": "gmp", "pkg_version": "6.3.0",
                                                        "declared_directly": True}] if deps else []})
            (self.downloads / (r.public.digest(url.encode()) + "--" + filename)).write_bytes(blob)
            self.metadata["formulae"].append({"name": n, "revision": 0, "versions": {"stable": version},
                "dependencies": list(deps), "recommended_dependencies": [],
                "bottle": {"stable": {"root_url": root, "files": {"arm64_monterey": {"url": url, "sha256": sha}}}}})
        self.http = f'"GET /{r.exporter.MPFR_FILENAME} HTTP/1.1" 200 -'

    def pours(self, before=None, http=None):
        return r.verify_pours(self.rows, self.cellar, self.downloads.parent, before or {},
                              self.http if http is None else http)

    def test_exact_url_hashes_dependency_receipts_and_metadata(self):
        r.verify_metadata(self.metadata, self.rows)
        self.assertEqual(set(self.pours()), {"gmp", "mpfr"})

    def test_refuses_cached_gmp_from_loopback_or_other_url(self):
        row, url = self.rows["gmp"]
        stale = self.downloads / (r.public.digest(url.encode()) + "--" + row["filename"])
        stale.rename(self.downloads / (r.public.digest((r.LOCAL + "/" + row["filename"]).encode()) +
                                      "--" + row["filename"]))
        with self.assertRaisesRegex(ValueError, "exact Brew download URL"):
            self.pours()

    def test_refuses_identically_named_gmp_with_different_bytes(self):
        row, url = self.rows["gmp"]
        (self.downloads / (r.public.digest(url.encode()) + "--" + row["filename"])).write_bytes(b"foreign")
        with self.assertRaisesRegex(ValueError, "exact Brew download URL"):
            self.pours()

    def test_refuses_gmp_also_requested_or_source_fallback(self):
        p = self.cellar / "gmp/6.3.0/INSTALL_RECEIPT.json"
        original = r.read(p)
        for key, value in (("installed_on_request", True), ("poured_from_bottle", False)):
            with self.subTest(key=key):
                r.write(p, dict(original, **{key: value}))
                with self.assertRaisesRegex(ValueError, "install/pour origin"):
                    self.pours()

    def test_refuses_bad_receipt_missing_exact_direct_dependency(self):
        p = self.cellar / "mpfr/4.2.2/INSTALL_RECEIPT.json"
        v = r.read(p)
        v["runtime_dependencies"][0]["pkg_version"] = "6.2.1"
        r.write(p, v)
        with self.assertRaisesRegex(ValueError, "runtime dependency receipt"):
            self.pours()

    def test_refuses_collateral_change_or_preexisting_package(self):
        with self.assertRaisesRegex(ValueError, "before installation"):
            self.pours({"gmp": {}})
        (self.cellar / "bystander/1.0").mkdir(parents=True)
        with self.assertRaisesRegex(ValueError, "Collateral"):
            self.pours()

    def test_refuses_metadata_gmp_redirection_and_loopback_gmp(self):
        m = copy.deepcopy(self.metadata)
        m["formulae"][0]["bottle"]["stable"]["files"]["arm64_monterey"]["url"] = "https://mirror.test/gmp"
        with self.assertRaisesRegex(ValueError, "Wrong Brew metadata or URL"):
            r.verify_metadata(m, self.rows)
        with self.assertRaisesRegex(ValueError, "Loopback"):
            self.pours(http=self.http + '\n"GET /gmp-bottle HTTP/1.1" 200 -')


if __name__ == "__main__":
    unittest.main()
