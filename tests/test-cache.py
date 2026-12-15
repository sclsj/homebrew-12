import copy
import hashlib
import importlib.util
import tempfile
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location("cache", Path(__file__).resolve().parents[1] / "scripts/bottle-cache.py")
cache = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cache)

class CacheTests(unittest.TestCase):
    def setUp(self):
        self.inputs = {"formula": "zstd", "version": "1.6.0",
                       "recipe_sha256": "1" * 64, "build_policy_sha256": "2" * 64,
                       "target": "arm64_monterey", "prefix": "/opt/homebrew",
                       "brew_revision": "pinned-revision", "compiler": "clang test",
                       "sdk": "15.5-test", "host_os": "15-test",
                       "host_tools": {"cmake": "3" * 64},
                       "runtime_bottles": {"lz4": "4" * 64, "xz": "5" * 64}}
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.archive = Path(self.directory.name) / "test.tar.gz"
        self.archive.write_bytes(b"fixture")
        self.sha = hashlib.sha256(b"fixture").hexdigest()

    def test_canonical_order(self):
        other = dict(reversed(list(self.inputs.items())))
        other["runtime_bottles"] = dict(reversed(list(other["runtime_bottles"].items())))
        self.assertEqual(cache.build_key(self.inputs), cache.build_key(other))

    def test_every_input_invalidates(self):
        for field in self.inputs:
            with self.subTest(field=field):
                other = copy.deepcopy(self.inputs)
                if field in ("target", "prefix"):
                    other[field] = "invalid"
                    with self.assertRaises(ValueError):
                        cache.build_key(other)
                    continue
                if isinstance(other[field], dict):
                    other[field]["additional"] = "9" * 64
                elif field.endswith("sha256"):
                    other[field] = "9" * 64
                else:
                    other[field] += "-changed"
                self.assertNotEqual(cache.build_key(self.inputs), cache.build_key(other))

    def test_hit_and_miss(self):
        index = {}
        self.assertFalse(cache.verify(index, self.inputs, self.archive))
        cache.register(index, self.inputs, self.archive, self.sha)
        self.assertTrue(cache.verify(index, self.inputs, self.archive))

    def test_corruption(self):
        index = {}
        cache.register(index, self.inputs, self.archive, self.sha)
        self.archive.write_bytes(b"garbage")
        with self.assertRaises(ValueError):
            cache.verify(index, self.inputs, self.archive)

    def test_conflicting_build(self):
        index = {}
        key = cache.register(index, self.inputs, self.archive, self.sha)
        self.archive.write_bytes(b"another output")
        with self.assertRaises(ValueError):
            cache.register(index, self.inputs, self.archive, cache.sha256_file(self.archive))
        self.assertEqual(index[key]["sha256"], self.sha)

    def test_wrong_checksum(self):
        with self.assertRaises(ValueError):
            cache.register({}, self.inputs, self.archive, "0" * 64)

    def test_unpinned_dep(self):
        self.inputs["runtime_bottles"]["xz"] = "5.8.5"
        with self.assertRaises(ValueError):
            cache.build_key(self.inputs)

    def test_input_snapshot(self):
        index = {}
        key = cache.register(index, self.inputs, self.archive, self.sha)
        self.inputs["runtime_bottles"]["xz"] = "9" * 64
        self.assertEqual(index[key]["inputs"]["runtime_bottles"]["xz"], "5" * 64)

if __name__ == "__main__":
    unittest.main()
