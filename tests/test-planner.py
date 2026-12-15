import importlib.util
import unittest
from pathlib import Path

path = Path(__file__).resolve().parents[1] / "scripts" / "plan-dependencies.py"
spec = importlib.util.spec_from_file_location("planner", path)
planner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(planner)

def formula(name, deps=(), build=(), aliases=(), **extra):
    return {"name": name, "full_name": name, "dependencies": list(deps),
            "build_dependencies": list(build), "aliases": list(aliases), **extra}

class PlannerTests(unittest.TestCase):
    def test_layers_and_shared_dependency(self):
        data = {"formulae": [formula("a"), formula("b", ["a"]), formula("c", ["a"]),
                             formula("d", ["b", "c"], ["cmake"])]}
        result = planner.plan(data, ["d"])
        self.assertEqual(result["layers"], [["a"], ["b", "c"], ["d"]])
        self.assertEqual(result["target_count"], 4)
        self.assertEqual(result["host_tool_candidates"], ["cmake"])
        self.assertFalse(result["blocked_by_cycles_or_missing_metadata"])

    def test_missing_runtime_dependency_blocks_downstream(self):
        data = {"formulae": [formula("app", ["lib"]), formula("lib", ["missing"]),
                             formula("independent")]}
        result = planner.plan(data, ["app", "independent"])
        self.assertEqual(result["layers"], [["independent"]])
        self.assertEqual(result["missing_runtime_metadata"], ["missing"])
        self.assertEqual(set(result["blocked_by_cycles_or_missing_metadata"]), {"app", "lib"})

    def test_cycle_is_not_scheduled(self):
        data = {"formulae": [formula("a", ["b"]), formula("b", ["a"]),
                             formula("c", ["a"]), formula("d")]}
        result = planner.plan(data, ["c", "d"])
        self.assertEqual(result["layers"], [["d"]])
        self.assertEqual(set(result["blocked_by_cycles_or_missing_metadata"]), {"a", "b", "c"})
        self.assertFalse(result["missing_runtime_metadata"])

    def test_alias_and_dual_role(self):
        data = {"formulae": [formula("lib", aliases=["alias"]),
                             formula("app", ["homebrew/core/alias"], ["lib"])]}
        result = planner.plan(data, ["homebrew/core/app"])
        self.assertEqual(result["layers"], [["lib"], ["app"]])
        self.assertEqual(result["dual_role_candidates"], ["lib"])

    def test_manual_review_and_recommended(self):
        data = {"formulae": [formula("lib"), formula("app", recommended_dependencies=["lib"],
                  optional_dependencies=["other"], requirements=[{"name": "macos"}])]}
        result = planner.plan(data, ["app"])
        self.assertEqual(result["layers"], [["lib"], ["app"]])
        self.assertEqual(result["manual_review"]["app"]["optional_dependencies"], ["other"])

    def test_missing_root(self):
        result = planner.plan({"formulae": []}, ["unknown"])
        self.assertEqual(result["missing_runtime_metadata"], ["unknown"])

    def test_duplicate_identity(self):
        with self.assertRaises(ValueError):
            planner.plan({"formulae": [formula("a"), formula("a")]}, ["a"])

if __name__ == "__main__":
    unittest.main()
