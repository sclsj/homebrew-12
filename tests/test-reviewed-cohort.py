import hashlib
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

path = Path(__file__).resolve().parents[1] / "scripts/resolve-reviewed-cohort.py"
spec = importlib.util.spec_from_file_location("reviewed", path)
reviewed = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reviewed)
REV = "a" * 40


class ReviewedCohort(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.core = Path(root.name)
        self.recipe = self.core / "Formula/l/leaf.rb"
        self.recipe.parent.mkdir(parents=True)
        self.recipe.write_bytes(b"reviewed recipe\n")
        self.record = dict(path="Formula/l/leaf.rb", version="1.0",
                           sha256=hashlib.sha256(self.recipe.read_bytes()).hexdigest(),
                           dependencies=[], host_tools=[])
        self.lock = dict(schema=1, target="arm64_monterey", core_revision=REV,
                         sources=[], official_dependencies={},
                         reviewed_system_build_tools={}, roots=["leaf"],
                         formulas={"leaf": self.record})
        self.job = dict(name="leaf", action="build", version="1.0",
                        dependencies=[], host_tools=[])
        self.plan = dict(counts=dict(build=1, staged=0, official=0), jobs=[self.job])

    def test_positive(self):
        self.assertEqual(reviewed.verify_lock(self.lock, self.core, REV), ({"leaf"}, set()))
        reviewed.verify_plan(self.lock, self.plan)

    def test_changed_recipe(self):
        self.recipe.write_bytes(b"changed recipe\n")
        with self.assertRaisesRegex(ValueError, "hash"):
            reviewed.verify_lock(self.lock, self.core, REV)

    def test_wrong_core(self):
        with self.assertRaisesRegex(ValueError, "pinned"):
            reviewed.verify_lock(self.lock, self.core, "b" * 40)

    def test_external_pin_rejected(self):
        self.lock["sources"] = [{"bottles": {"stale": {}}}]
        with self.assertRaisesRegex(ValueError, "source-only"):
            reviewed.verify_lock(self.lock, self.core, REV)

    def test_unreviewed_dependency(self):
        self.record["dependencies"] = ["different"]
        with self.assertRaisesRegex(ValueError, "runtime dependency"):
            reviewed.verify_lock(self.lock, self.core, REV)

    def test_unreviewed_host_tool(self):
        self.record["host_tools"] = ["different"]
        with self.assertRaisesRegex(ValueError, "host tool"):
            reviewed.verify_lock(self.lock, self.core, REV)

    def test_changed_resolved_plan(self):
        for field, value in (("dependencies", ["new"]), ("version", "1.1"),
                             ("host_tools", ["pkgconf"]), ("action", "official")):
            with self.subTest(field=field):
                old = self.job[field]
                self.job[field] = value
                with self.assertRaisesRegex(ValueError, "observed"):
                    reviewed.verify_plan(self.lock, self.plan)
                self.job[field] = old

    def test_extra_resolved_job(self):
        self.plan["jobs"].append({**self.job, "name": "extra"})
        with self.assertRaisesRegex(ValueError, "resolved build set"):
            reviewed.verify_plan(self.lock, self.plan)

    def test_duplicate_keys_rejected(self):
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            json.loads('{"roots":[],"roots":["leaf"]}', object_pairs_hook=reviewed.unique)


if __name__ == "__main__":
    unittest.main()
