import copy
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/resolve-mpfr-staged-cohort.py"
spec = importlib.util.spec_from_file_location("mpfr_plan", SCRIPT)
mpfr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mpfr)


class MpfrPlanTest(unittest.TestCase):
    def setUp(self):
        self.lock = {"schema": 1, "target": "arm64_monterey", "core_revision": mpfr.REVISION,
                     "reuse_policy": mpfr.strict.POLICY, "official_dependencies": {},
                     "sources": [{**mpfr.GMP_EVIDENCE, "directory": "original",
                                  "bottles": {"gmp": {"version": "6.3.0", "sha256": mpfr.GMP_DIGEST,
                                                      "metadata_sha256": "a" * 64, "dependencies": {}}}}]}
        host = sorted(mpfr.HOST_TOOLS)
        self.metadata = {"formulae": [
            {"full_name": "gmp", "name": "gmp", "tap": "homebrew/core", "versions": {"stable": "6.3.0"},
             "revision": 0, "build_dependencies": host.copy(), "uses_from_macos": [{"m4": "build"}]},
            {"full_name": "mpfr", "name": "mpfr", "tap": "homebrew/core", "versions": {"stable": "4.2.2"},
             "revision": 0, "build_dependencies": host.copy(), "dependencies": ["gmp"]},
        ]}

    def plan(self):
        graph = mpfr.resolver.planner.plan(self.metadata, ["mpfr"])
        return mpfr.resolve(self.lock, self.metadata, graph)

    def test_admits_gmp_staged_then_mpfr_build_with_m4_review(self):
        before = copy.deepcopy(self.lock)
        plan = self.plan()
        self.assertEqual(self.lock, before)
        self.assertEqual(plan["reviewed_system_build_tools"], {"gmp": ["m4"]})
        self.assertEqual([(j["name"], j["action"]) for j in plan["jobs"]],
                         [("gmp", "staged"), ("mpfr", "build")])

    def test_refuses_a_missing_or_runtime_m4_exception(self):
        for bad in ([], [{"m4": "runtime"}], [{"m4": "build"}, {"other": "build"}]):
            self.metadata["formulae"][0]["uses_from_macos"] = bad
            with self.assertRaisesRegex(ValueError, "manual review|Unapproved"):
                self.plan()

    def test_refuses_ventura_only_host_tool_in_monterey(self):
        self.metadata["formulae"][1]["build_dependencies"].append("texinfo")
        with self.assertRaisesRegex(ValueError, "Unapproved host"):
            self.plan()

    def test_refuses_substituted_gmp(self):
        self.lock["sources"][0]["bottles"]["gmp"]["sha256"] = "f" * 64
        with self.assertRaisesRegex(ValueError, "Unexpected GMP pin"):
            self.plan()

    def test_refuses_missing_runtime_edge(self):
        self.metadata["formulae"][1]["dependencies"] = []
        with self.assertRaisesRegex(ValueError, "Unexpected MPFR/GMP resolved cohort"):
            self.plan()

    def test_verifies_output_archive_metadata_and_audits_but_not_release(self):
        plan = self.plan()
        with tempfile.TemporaryDirectory() as folder:
            out = Path(folder)
            blob = b"mpfr staged output"
            sha = mpfr.public.digest(blob)
            stem = "mpfr--4.2.2.arm64_monterey.bottle"
            (out / (stem + ".tar.gz")).write_bytes(blob)
            meta = {"mpfr": {"formula": {"name": "mpfr", "pkg_version": "4.2.2"},
                            "bottle": {"tags": {"arm64_monterey": {
                                "sha256": sha, "cellar": ":any", "local_filename": stem + ".tar.gz"}}}}}
            (out / (stem + ".json")).write_text(json.dumps(meta))
            records = {"gmp": {"action": "staged", "version": "6.3.0", "sha256": mpfr.GMP_DIGEST,
                               "dependencies": {}},
                       "mpfr": {"action": "build", "version": "4.2.2", "sha256": sha,
                                "dependencies": {"gmp": mpfr.GMP_DIGEST}}}
            (out / "execution.json").write_text(json.dumps(records))
            audits = [("gmp", "poured"), ("mpfr", "source"), ("mpfr", "poured")]
            for name, phase in audits:
                (out / f"{name}-{phase}-audit.json").write_text(json.dumps(
                    {"formula": name, "errors": [], "files": [{"path": "library.dylib"}]}))
            report = mpfr.verify_build(plan, out)
            self.assertEqual(report["runtime_dependency_bottles"], {"gmp": mpfr.GMP_DIGEST})
            self.assertFalse(report["release_admitted"])
            records["mpfr"]["dependencies"]["gmp"] = "f" * 64
            (out / "execution.json").write_text(json.dumps(records))
            with self.assertRaisesRegex(ValueError, "exact staged GMP"):
                mpfr.verify_build(plan, out)


if __name__ == "__main__":
    unittest.main()
