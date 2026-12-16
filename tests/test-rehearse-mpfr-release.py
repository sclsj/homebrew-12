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


PINNED_ORIGINAL_TEST = b'  test do\n    (testpath/"test.c").write <<~C\n      #include <mpfr.h>\n      #include <math.h>\n      #include <stdlib.h>\n      #include <string.h>\n\n      int main() {\n        mpfr_t x, y;\n        mpfr_inits2 (256, x, y, NULL);\n        mpfr_set_ui (x, 2, MPFR_RNDN);\n        mpfr_rootn_ui (y, x, 2, MPFR_RNDN);\n        mpfr_pow_si (x, y, 4, MPFR_RNDN);\n        mpfr_add_si (y, x, -4, MPFR_RNDN);\n        mpfr_abs (y, y, MPFR_RNDN);\n        if (fabs(mpfr_get_d (y, MPFR_RNDN)) > 1.e-30) abort();\n        if (strcmp("#{version}", mpfr_get_version())) abort();\n        return 0;\n      }\n    C\n    system ENV.cc, "test.c", "-L#{lib}", "-L#{formula_opt_lib("gmp")}",\n                   "-lgmp", "-lmpfr", "-o", "test"\n    system "./test"\n  end\nend\n'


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

    def test_legacy_test_translation_preserves_entire_original_assertions_and_link_args(self):
        source = b"class Mpfr < Formula\n" + PINNED_ORIGINAL_TEST
        candidate = b"class Mpfr < Formula\n  bottle do\n  end\n" + PINNED_ORIGINAL_TEST
        translated = r.legacy_test_recipe(source, candidate)
        self.assertEqual(translated.replace(r.LEGACY_LINK_ARGUMENT, r.MODERN_LINK_ARGUMENT), candidate)
        self.assertIn(b'Formula["gmp"].opt_lib', translated)
        self.assertNotIn(b'formula_opt_lib', translated)

    def test_refuses_source_test_drift_candidate_test_drift_or_duplicate_helpers(self):
        source = b"class Mpfr < Formula\n" + PINNED_ORIGINAL_TEST
        changed = source.replace(b"1.e-30", b"1.e-10")
        for origin, candidate in ((changed, source), (source, changed), (changed, changed),
                                   (source, r.MODERN_LINK_ARGUMENT + source)):
            with self.subTest(origin=origin[:20], candidate=candidate[:20]):
                with self.assertRaisesRegex(ValueError, "reviewed GMP link helper differs"):
                    r.legacy_test_recipe(origin, candidate)

    def test_exact_url_hashes_dependency_receipts_and_metadata(self):
        r.verify_metadata(self.metadata, self.rows)
        self.assertEqual(set(self.pours()), {"gmp", "mpfr"})

    def test_refuses_candidate_dependency_drift_or_preadmission(self):
        external = dict(self.rows["gmp"][0], release_recipe_sha256=r.BASE_GMP)
        row = dict(self.rows["mpfr"][0], source_archive_sha256=r.mixed.MPFR_SOURCE,
                   source_recipe_sha256=r.mixed.RECIPES["mpfr"][1],
                   rendered_recipe_sha256="a"*64, original_metadata_sha256="b"*64)
        contract = {"schema": 1, "target": r.public.TARGET, "core_revision": r.mixed.REVISION,
                    "status": "cross-release-review-candidate-not-publishable",
                    "proposed_release_root_not_published": r.exporter.EXPECTED_ROOT,
                    "release_admitted": False, "monterey_abi_or_native_admitted": False,
                    "existing_public_dependencies_not_rebundled": {"gmp": external},
                    "proof": {"run_id": r.exporter.PROOF_RUN, "workflow_head": r.exporter.PROOF_HEAD,
                              "artifact_id": r.exporter.PROOF_ARTIFACT_ID,
                              "artifact_sha256": r.exporter.PROOF_ARTIFACT_SHA},
                    "new_bottles": {"mpfr": row}}
        self.assertEqual(r.candidate_row(contract, external), row)
        changed = copy.deepcopy(contract)
        changed["new_bottles"]["mpfr"]["dependencies"]["gmp"] = "c"*64
        with self.assertRaisesRegex(ValueError, "identity or edge"):
            r.candidate_row(changed, external)
        with self.assertRaisesRegex(ValueError, "Candidate contract"):
            r.candidate_row(dict(contract, release_admitted=True), external)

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
