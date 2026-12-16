import copy
import importlib.util
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location("resolve", Path(__file__).resolve().parents[1] / "scripts/resolve-batch.py")
resolve = importlib.util.module_from_spec(spec)
spec.loader.exec_module(resolve)

def formula(name, deps=(), build=(), bottle=None, revision=0, **extra):
    return {"name": name, "full_name": name, "tap": "homebrew/core",
            "versions": {"stable": "1.0"}, "revision": revision,
            "aliases": [], "dependencies": list(deps), "build_dependencies": list(build),
            "bottle": bottle or {}, **extra}

class ResolveTests(unittest.TestCase):
    def setUp(self):
        self.rev = "pinned-core"
        self.data = {"formulae": [
            formula("old", bottle={"stable": {"files": {"arm64_monterey": {"sha256": "1"*64}}}}),
            formula("lib"),
            formula("app", ["lib", "old"], ["cmake"])]}
        self.lock = {"schema": 1, "target": "arm64_monterey", "core_revision": self.rev,
                     "sources": [{"run_id": 123, "bottles": {"lib": {"version": "1.0", "sha256": "2"*64}}}],
                     "official_dependencies": {"old": {"version": "1.0", "sha256": "1"*64}}}

    def result(self, allow_build=("app",), allow_host=("cmake",), revision=None):
        graph = resolve.planner.plan(self.data, ["app"])
        return resolve.classify(self.data, graph, self.lock, revision or self.rev, allow_build, allow_host)

    def test_three_source_types(self):
        result = self.result()
        self.assertEqual(result["counts"], {"staged": 1, "official": 1, "build": 1})
        self.assertEqual([j["name"] for j in result["jobs"]], ["lib", "old", "app"])

    def test_core_revision_mismatch(self):
        with self.assertRaises(ValueError):
            self.result(revision="changed")

    def test_official_digest_mismatch(self):
        self.lock["official_dependencies"]["old"]["sha256"] = "9"*64
        with self.assertRaises(ValueError):
            self.result()

    def test_revision_mismatch(self):
        self.data["formulae"][1]["revision"] = 1
        with self.assertRaises(ValueError):
            self.result()

    def test_missing_build_approval(self):
        with self.assertRaises(ValueError):
            self.result(allow_build=())

    def test_host_tool_approval(self):
        with self.assertRaises(ValueError):
            self.result(allow_host=())

    def test_dual_role_blocked(self):
        self.data["formulae"][2]["build_dependencies"].append("lib")
        with self.assertRaises(ValueError):
            self.result(allow_host=("cmake", "lib"))

    def test_unresolved_graph(self):
        self.data["formulae"][2]["dependencies"].append("missing")
        with self.assertRaises(ValueError):
            self.result()

    def test_staged_closure_mismatch(self):
        self.data["formulae"].append(formula("new"))
        self.data["formulae"][1]["dependencies"].append("new")
        with self.assertRaises(ValueError):
            self.result(allow_build=("new", "app"))

    def test_manual_requirements(self):
        self.data["formulae"][2]["requirements"] = [{"name": "macos"}]
        with self.assertRaises(ValueError):
            self.result()

    def test_reviewed_system_m4_is_build_only_and_pinned(self):
        self.data["formulae"][2]["uses_from_macos"] = [{"m4": "build"}]
        self.data["formulae"][2]["uses_from_macos_bounds"] = [{}]
        with self.assertRaisesRegex(ValueError, "manual review"):
            self.result(allow_host=("cmake","m4"))
        self.lock["reviewed_system_build_tools"] = {"app":["m4"]}
        result = self.result(allow_host=("cmake","m4"))
        self.assertEqual(result["reviewed_system_build_tools"], {"app":["m4"]})
        self.assertNotIn("m4", result["jobs"][-1]["dependencies"])

    def test_review_never_includes_runtime_or_version_bounds(self):
        self.lock["reviewed_system_build_tools"] = {"app":["m4"]}
        f = self.data["formulae"][2]
        f["uses_from_macos"] = ["m4"]
        with self.assertRaisesRegex(ValueError, "Unapproved"):
            self.result(allow_host=("cmake","m4"))
        f["uses_from_macos"] = [{"m4":"build"}]
        f["uses_from_macos_bounds"] = [{"since":"ventura"}]
        with self.assertRaisesRegex(ValueError, "Unapproved"):
            self.result(allow_host=("cmake","m4"))

if __name__ == "__main__":
    unittest.main()
