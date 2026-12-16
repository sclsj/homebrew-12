import hashlib
import importlib.util
import tempfile
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location("incremental", Path(__file__).resolve().parents[1] /
                                              "scripts" / "plan-incremental.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


class PlannerTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.blobs = Path(temp.name)
        jobs = [{"name": n, "version": "1.0", "action": a, "dependencies": d, "host_tools": []}
                for n, a, d in [("liba", "official", []), ("libb", "build", ["liba"]),
                                ("cli", "build", ["libb"]), ("example", "build", [])]]
        jobs[0]["sha256"] = "a" * 64
        self.plan = {"schema": 1, "target": "arm64_monterey", "core_revision": "f" * 40,
                     "status": "pilot-plan-only", "jobs": jobs}
        self.pins = {n: {"recipe_sha256": "1" * 64, "build_policy_sha256": "2" * 64,
                         "toolchain_sha256": "3" * 64, "brew_revision": "4" * 40,
                         "compiler": "clang", "sdk": "macOS12", "host_os": "macOS15",
                         "host_tools": {}, "source_artifacts": {"source": "5" * 64}}
                     for n in ("libb", "cli", "example")}
        self.index = {}

    def jobs(self):
        return mod.next_pass(self.plan, self.pins, self.index, self.blobs)["jobs"]

    def put(self, row, payload):
        digest = hashlib.sha256(payload).hexdigest()
        path = self.blobs / f"{digest}.tar.gz"
        path.write_bytes(payload)
        mod.cache.register(self.index, row["inputs"], path, digest)
        return path

    def test_layered_reuse_waits_and_then_verifies(self):
        first = self.jobs()
        self.assertEqual([r["state"] for r in first],
                         ["external-pin", "build-ready", "awaiting-dependency-digests", "build-ready"])
        self.put(first[1], b"built libb")
        second = self.jobs()
        self.assertEqual(second[1]["state"], "cache-verified")
        self.assertEqual(set(second[2]["inputs"]["runtime_bottles"]), {"liba", "libb"})
        self.put(second[2], b"built cli")
        self.assertEqual(self.jobs()[2]["state"], "cache-verified")

    def test_transitive_artifact_hash_change_invalidates_dependents(self):
        self.put(self.jobs()[1], b"libb unchanged")
        old_cli = self.jobs()[2]
        self.put(old_cli, b"cli")
        self.plan["jobs"][0]["sha256"] = "b" * 64
        states = self.jobs()
        self.assertEqual(states[1]["state"], "build-ready")
        self.assertEqual(states[2]["state"], "awaiting-dependency-digests")
        self.put(states[1], b"libb unchanged")
        new_cli = self.jobs()[2]
        self.assertEqual(new_cli["state"], "build-ready")
        self.assertNotEqual(old_cli["build_key"], new_cli["build_key"])

    def test_source_patch_toolchain_and_recipe_change_the_key(self):
        original = self.jobs()[1]["build_key"]
        for key, value in [("source_artifacts", {"source": "5" * 64, "patch": "6" * 64}),
                           ("toolchain_sha256", "6" * 64), ("recipe_sha256", "6" * 64)]:
            previous = self.pins["libb"][key]
            self.pins["libb"][key] = value
            self.assertNotEqual(original, self.jobs()[1]["build_key"])
            self.pins["libb"][key] = previous

    def test_corrupt_hit_fails_instead_of_becoming_a_build(self):
        archive = self.put(self.jobs()[1], b"expected")
        archive.write_bytes(b"modified")
        with self.assertRaisesRegex(ValueError, "Cached blob corrupted"):
            self.jobs()
        archive.unlink()
        with self.assertRaisesRegex(ValueError, "Cached blob missing"):
            self.jobs()

    def test_missing_host_fingerprint_fails_even_for_waiting_job(self):
        self.plan["jobs"][2]["host_tools"] = ["cmake"]
        with self.assertRaisesRegex(ValueError, "Host-tool closure differs"):
            self.jobs()

    def test_invalid_order_duplicate_and_unpinned_external_closure(self):
        root, parent, child, independent = self.plan["jobs"]
        self.plan["jobs"] = [root, child, parent, independent]
        with self.assertRaisesRegex(ValueError, "Non-topological"):
            self.jobs()
        self.plan["jobs"] = [root, parent, child, independent, parent]
        with self.assertRaisesRegex(ValueError, "repeated job"):
            self.jobs()
        self.plan["jobs"] = [root, parent, dict(child, action="staged", sha256="a" * 64), independent]
        with self.assertRaisesRegex(ValueError, "External pin closure"):
            self.jobs()


if __name__ == "__main__":
    unittest.main()
