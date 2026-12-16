import hashlib
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "public_cache", Path(__file__).resolve().parents[1] / "scripts" / "cache-public-bottles.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


class PublishedCacheTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.cache = Path(temp.name) / "cache"
        self.tag = "monterey-arm64-batch-100"
        self.root = mod.DOWNLOAD + self.tag
        evidence = {"schema": 1, "events": [], "baselines": {"cohort": {}}}
        self.pins = evidence["baselines"]["cohort"]
        self.evidence = evidence
        bottles = {}
        self.objects, self.calls = {}, []
        for name, data, deps in (("base", b"base archive", {}),
                                 ("middle", b"middle archive", {"base": "base"}),
                                 ("child", b"child archive", {"middle": "middle"}),
                                 ("independent", b"independent archive", {})):
            d = hashlib.sha256(data).hexdigest()
            row = {"sha256": d, "version": "1.1", "dependencies": {
                k: self.pins[v]["sha256"] for k, v in deps.items()}}
            self.pins[name] = row
            filename = f"{name}-1.1.arm64_monterey.bottle.tar.gz"
            self.objects[filename] = data
            bottles[name] = {**row, "filename": filename}
        self.manifest = {"schema": 1, "target": mod.TARGET, "release_root_url": self.root,
                         "run_id": 100, "core_revision": "a" * 40, "bottles": bottles}
        self.event = {"baseline": "cohort", "target": mod.TARGET, "label": "ci-verified",
                      "public_release": mod.PAGE + self.tag, "packages": list(self.pins)}
        evidence["events"].append(self.event)
        self.refresh()

    def refresh(self):
        raw = json.dumps(self.manifest).encode()
        self.objects["manifest.json"] = raw
        self.event["release_manifest_sha256"] = hashlib.sha256(raw).hexdigest()

    def fetch(self, url, output, limit):
        self.assertTrue(url.startswith(self.root + "/"))
        name = url[len(self.root) + 1:]
        self.calls.append(name)
        data = self.objects[name]
        self.assertLessEqual(len(data), limit)
        output.write_bytes(data)

    def cache_it(self, roots=None):
        return mod.materialize(self.evidence, "cohort", roots or ["child"], self.cache, self.fetch)

    def test_cache_transitive_closure_then_reuse_without_upstream(self):
        proof = self.cache_it()
        self.assertEqual(list(proof["bottles"]), ["base", "middle", "child"])
        self.assertEqual(self.calls, ["manifest.json"] + [
            self.manifest["bottles"][name]["filename"] for name in ("base", "middle", "child")])
        for item in proof["bottles"].values():
            path = self.cache / item["blob"]
            self.assertEqual(path.stat().st_mode & 0o222, 0)
        self.calls.clear()
        self.assertEqual(self.cache_it(), proof)
        self.assertEqual(self.calls, [])
        for unsafe in ("build_key_admitted", "executor_staging_compatible", "abi_or_native_admitted"):
            self.assertFalse(proof[unsafe])

    def test_location_constrained_release_never_downloads_a_bottle(self):
        for constraints in ({"mode": "fixed-cellar", "prefix": "/opt/homebrew",
                             "cellar": "/opt/homebrew/Cellar", "relocation_allowed": False}, None, {}):
            with self.subTest(constraints=constraints):
                self.manifest["bottles"]["base"]["bottle_constraints"] = constraints
                self.refresh()
                self.calls.clear()
                with self.assertRaisesRegex(ValueError, "separate fixed-location"):
                    self.cache_it()
                self.assertEqual(self.calls, ["manifest.json"])
                self.assertFalse((self.cache / "blobs").exists())

    def test_unpublished_ci_output_rejected_before_fetch(self):
        self.event.pop("public_release")
        with self.assertRaisesRegex(ValueError, "recorded public CI release"):
            self.cache_it()
        self.assertEqual(self.calls, [])

    def test_manifest_digest_mismatch_not_installed(self):
        self.objects["manifest.json"] += b" "
        with self.assertRaisesRegex(ValueError, "Content hash mismatch: manifest"):
            self.cache_it()
        self.assertEqual(list((self.cache / "manifests").iterdir()), [])

    def test_correctly_hashed_manifest_still_cannot_change_expected_version(self):
        self.manifest["bottles"]["child"]["version"] = "different"
        self.refresh()
        with self.assertRaisesRegex(ValueError, "public version differs"):
            self.cache_it()
        self.assertEqual(self.calls, ["manifest.json"])
        self.assertEqual(list((self.cache / "manifests").iterdir()), [])

    def test_inconsistent_transitive_pin_fails_before_fetch(self):
        self.pins["child"]["dependencies"]["middle"] = "e" * 64
        with self.assertRaisesRegex(ValueError, "Unresolved dependency pin"):
            self.cache_it()
        self.assertEqual(self.calls, [])

    def test_cycle_refused_as_dependency_closure(self):
        self.pins["base"]["dependencies"]["child"] = self.pins["child"]["sha256"]
        with self.assertRaisesRegex(ValueError, "Dependency cycle"):
            self.cache_it()
        self.assertEqual(self.calls, [])

    def test_corrupt_download_not_added_or_rewritten(self):
        middle = self.manifest["bottles"]["middle"]["filename"]
        self.objects[middle] = b"corrupt"
        with self.assertRaisesRegex(ValueError, "Content hash mismatch"):
            self.cache_it()
        target = self.cache / "blobs" / (self.pins["middle"]["sha256"] + ".tar.gz")
        self.assertFalse(target.exists())
        target.write_bytes(b"corrupt pre-existing entry")
        self.calls.clear()
        with self.assertRaisesRegex(ValueError, "Content hash mismatch"):
            self.cache_it()
        self.assertEqual(target.read_bytes(), b"corrupt pre-existing entry")
        self.assertEqual(self.calls, [])

    def test_existing_writable_object_is_not_immutable_cache_evidence(self):
        proof = self.cache_it()
        blob = self.cache / proof["bottles"]["base"]["blob"]
        blob.chmod(0o644)
        with self.assertRaisesRegex(ValueError, "Stored cache object is writable"):
            self.cache_it()

    def test_existing_symlink_is_never_used_as_a_blob(self):
        self.cache_it()
        actual = self.cache / "blobs" / (self.pins["base"]["sha256"] + ".tar.gz")
        moved = actual.with_suffix(".elsewhere")
        actual.rename(moved)
        actual.symlink_to(moved)
        with self.assertRaisesRegex(ValueError, "regular file"):
            self.cache_it()


if __name__ == "__main__":
    unittest.main()
