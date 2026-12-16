#!/usr/bin/env python3
import importlib.util
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

s = importlib.util.spec_from_file_location("umbrella",
    Path(__file__).resolve().parents[1] / "scripts/cache-published-closure.py")
m = importlib.util.module_from_spec(s)
s.loader.exec_module(m)
p = m.public


class Umbrella(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.core = self.root / "core"
        self.core.mkdir()
        self.git("init", "-q")
        self.git("config", "user.name", "Fixture")
        self.git("config", "user.email", "fixture@example.test")
        self.git("remote", "add", "origin", m.CORE_REPO)
        self.names = ("gmp", "mpfr", "mpc")
        self.rows, self.spec, self.manifests, self.urls = {}, {}, {}, {}
        self.evidence = {"schema": 1, "baselines": {}, "events": []}
        self.lock = {"schema": 1, "target": p.TARGET, "mode": "exact-published-cross-release-closure-v1",
                     "core_repo": m.CORE_REPO, "releases": [], "roots": {}, "recipes": {}}
        for i, (n, version) in enumerate(zip(self.names, ("6.3.0", "4.2.2", "1.3.1")), 1):
            rel = f"Formula/{n[0]}/{n}.rb"
            dest = self.core / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            recipe, bottle = f"released recipe for {n}\n".encode(), f"actual bottle for {n}\n".encode()
            dest.write_bytes(recipe)
            self.lock["recipes"][n] = rel
            baseline, tag = f"closed-cohort-{i}", f"monterey-arm64-batch-{i}"
            self.spec[n] = {"baseline": baseline, "tag": tag, "root": p.DOWNLOAD + tag, "run_id": i}
            row = {"filename": f"{n}-{version}.{p.TARGET}.bottle.tar.gz",
                   "version": version, "sha256": p.digest(bottle),
                   "release_recipe_sha256": p.digest(recipe), "source_recipe_sha256": "f"*64,
                   "dependencies": {x: self.rows[x]["sha256"] for x in self.names[:i-1]}}
            self.rows[n] = row
            self.manifests[n] = {"schema": 1, "target": p.TARGET,
                "status": "ci-only-candidate-layout", "release_root_url": self.spec[n]["root"], "run_id": i,
                "core_revision": f"{i}" * 40, "bottles": {n: row},
                "external_dependencies": {x: m.exact_external(self.spec[x], self.rows[x]) for x in self.names[:i-1]}}
            self.urls[self.spec[n]["root"] + "/" + row["filename"]] = bottle
            self.record(n)
        self.lock["roots"]["mpc"] = self.rows["mpc"]["sha256"]
        self.git("add", ".")
        self.git("commit", "-qm", "subscribed recipes")
        self.lock["core_baseline"] = self.git("rev-parse", "HEAD").strip()
        self.git("commit", "--allow-empty", "-qm", "consumer work")
        self.lock["core_consumer"] = self.git("rev-parse", "HEAD").strip()
        self.fetch_urls = []

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.core), *args], text=True)

    def record(self, n):
        spec = self.spec[n]
        raw = json.dumps(self.manifests[n], sort_keys=True).encode()
        spec["manifest_sha256"] = p.digest(raw)
        self.urls[spec["root"] + "/manifest.json"] = raw
        baseline = spec["baseline"]
        self.evidence["baselines"][baseline] = {n: {k: self.rows[n][k] for k in
                                                   ("version", "sha256", "dependencies")}}
        self.evidence["events"] = [e for e in self.evidence["events"] if e["baseline"] != baseline]
        self.evidence["events"].append({"baseline": baseline, "target": p.TARGET,
                                      "label": "ci-verified", "public_release": p.PAGE + spec["tag"],
                                      "release_manifest_sha256": spec["manifest_sha256"], "packages": [n]})
        self.lock["releases"] = [r for r in self.lock["releases"] if r["baseline"] != baseline]
        self.lock["releases"].append({k: spec[k] for k in ("baseline", "tag", "manifest_sha256")})

    def materialize(self):
        def fetch(url, path, limit):
            self.fetch_urls.append(url)
            path.write_bytes(self.urls[url])
        return m.materialize(self.lock, self.evidence, self.root / "cache", self.core, fetch=fetch)

    def test_fixed_location_dependency_refused_before_any_archive(self):
        self.rows["gmp"]["bottle_constraints"] = {"mode": "fixed-cellar", "prefix": "/opt/homebrew",
                                                 "cellar": "/opt/homebrew/Cellar", "relocation_allowed": False}
        self.record("gmp")
        with self.assertRaisesRegex(ValueError, "separate fixed-location"):
            self.materialize()
        self.assertTrue(self.fetch_urls)
        self.assertTrue(all(url.endswith("/manifest.json") for url in self.fetch_urls))
        self.assertFalse((self.root / "cache" / "blobs").exists())
        with self.assertRaisesRegex(ValueError, "separate fixed-location"):
            m.exact_external(self.spec["gmp"], self.rows["gmp"])

    def test_three_level_exact_closure_and_second_pass_cache(self):
        result = self.materialize()
        self.assertEqual(result["order"], list(self.names))
        self.assertFalse(result["executor_staging_compatible"])
        self.assertFalse(result["abi_or_native_admitted"])
        self.assertEqual(result["bottles"]["mpfr"]["release_manifest_sha256"],
                         self.spec["mpfr"]["manifest_sha256"])
        self.assertEqual(len(self.fetch_urls), 6)
        self.assertEqual(self.materialize(), result)
        self.assertEqual(len(self.fetch_urls), 6)

    def test_stale_cross_release_bottle_hash_even_if_independently_recorded(self):
        self.rows["mpfr"]["dependencies"]["gmp"] = "0"*64
        self.record("mpfr")
        with self.assertRaisesRegex(ValueError, "stale cross-release digest"):
            self.materialize()
        self.assertTrue(all(u.endswith("manifest.json") for u in self.fetch_urls))

    def test_manifest_references_exact_prior_manifest_and_recipe(self):
        self.manifests["mpfr"]["external_dependencies"]["gmp"]["release_manifest_sha256"] = "0"*64
        self.record("mpfr")
        with self.assertRaisesRegex(ValueError, "External dependency metadata"):
            self.materialize()

    def test_consumer_worktree_recipe_drift_refused(self):
        (self.core / self.lock["recipes"]["gmp"]).write_text("different content")
        with self.assertRaisesRegex(ValueError, "Working tree recipe"):
            self.materialize()

    def test_tracked_baseline_drift_refused_even_with_correct_consumer_and_worktree(self):
        base = self.lock["core_baseline"]
        f = self.core / self.lock["recipes"]["gmp"]
        orig = f.read_bytes()
        self.git("checkout", "--detach", base)
        f.write_text("other baseline recipe")
        self.git("commit", "-qam", "older incorrect recipe")
        self.lock["core_baseline"] = self.git("rev-parse", "HEAD").strip()
        f.write_bytes(orig)
        self.git("commit", "-qam", "restored exact current recipe")
        self.lock["core_consumer"] = self.git("rev-parse", "HEAD").strip()
        with self.assertRaisesRegex(ValueError, "Tracked recipe differs for gmp"):
            self.materialize()

    def test_unrelated_release_selection_refused(self):
        self.lock["roots"] = {"mpfr": self.rows["mpfr"]["sha256"]}
        with self.assertRaisesRegex(ValueError, "unrelated release"):
            self.materialize()

    def test_cached_blob_tampering_rejected(self):
        result = self.materialize()
        blob = self.root / "cache" / result["bottles"]["gmp"]["blob"]
        blob.chmod(0o644)
        blob.write_bytes(b"changed")
        blob.chmod(0o444)
        with self.assertRaisesRegex(ValueError, "Content hash mismatch"):
            self.materialize()


if __name__ == "__main__":
    unittest.main()
