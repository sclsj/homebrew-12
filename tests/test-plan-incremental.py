import hashlib
import importlib.util
import json
import subprocess
import sys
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

    def approved(self, **outputs):
        return {"schema": 1, "mode": "exact-incremental-cache-outputs-v1",
                "core_revision": self.plan["core_revision"], "outputs": outputs}

    def saved_output(self, row, payload):
        sha = hashlib.sha256(payload).hexdigest()
        path = self.blobs / f"{sha}.tar.gz"
        path.write_bytes(payload)
        return {"build_key": row["build_key"], "sha256": sha}, path

    def proposal(self, approved):
        return mod.propose_index(self.plan, self.pins, self.index, self.blobs, approved)

    def test_propose_outputs_then_plan_next_layer_and_replay_idempotently(self):
        _, parent, _, independent = self.jobs()
        par, _ = self.saved_output(parent, b"libb")
        extra, _ = self.saved_output(independent, b"independent")
        approved = self.approved(libb=par, example=extra)
        proposal = self.proposal(approved)
        self.assertEqual(self.index, {})
        self.assertEqual(set(proposal), {parent["build_key"], independent["build_key"]})
        self.index = proposal
        _, parent, child, independent = self.jobs()
        self.assertEqual((parent["state"], child["state"], independent["state"]),
                         ("cache-verified", "build-ready", "cache-verified"))
        self.assertEqual(child["inputs"]["runtime_bottles"]["libb"], par["sha256"])
        self.assertEqual(self.proposal(approved), proposal)

    def test_proposal_rejects_replayed_or_misplaced_approval(self):
        _, parent, _, _ = self.jobs()
        par, _ = self.saved_output(parent, b"libb")
        wrong = self.approved(libb=par)
        wrong["core_revision"] = "e" * 40
        with self.assertRaisesRegex(ValueError, "Unexpected"):
            self.proposal(wrong)
        with self.assertRaisesRegex(ValueError, "build key differs"):
            self.proposal(self.approved(example=par))
        self.plan["jobs"][0]["sha256"] = "b" * 64
        with self.assertRaisesRegex(ValueError, "build key differs"):
            self.proposal(self.approved(libb=par))

    def test_external_unknown_and_waiting_rows_cannot_be_approved(self):
        _, parent, _, _ = self.jobs()
        par, _ = self.saved_output(parent, b"libb")
        for name in ("liba", "cli", "unknown"):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "not an eligible build row"):
                self.proposal(self.approved(libb=par, **{name: par}))
            self.assertEqual(self.index, {})

    def test_proposal_is_not_partial_for_bad_bytes_missing_blob_or_symlink(self):
        _, parent, _, independent = self.jobs()
        par, path = self.saved_output(parent, b"libb")
        extra, extra_path = self.saved_output(independent, b"independent")
        approved = self.approved(libb=par, example=extra)
        path.write_bytes(b"wrong")
        with self.assertRaisesRegex(ValueError, "Archive checksum mismatch"):
            self.proposal(approved)
        self.assertEqual(self.index, {})
        path.unlink()
        with self.assertRaisesRegex(ValueError, "Cached blob missing"):
            self.proposal(approved)
        path.symlink_to(extra_path)
        with self.assertRaisesRegex(ValueError, "not regular"):
            self.proposal(approved)
        self.assertEqual(self.index, {})

    def test_proposal_refuses_conflicting_output_for_existing_build_key(self):
        _, parent, _, _ = self.jobs()
        self.put(parent, b"existing valid libb")
        replacement, _ = self.saved_output(parent, b"different valid libb")
        with self.assertRaisesRegex(ValueError, "conflicts with existing"):
            self.proposal(self.approved(libb=replacement))

    def test_cli_prints_only_a_complete_proposal_and_leaves_index_untouched(self):
        _, parent, _, independent = self.jobs()
        par, _ = self.saved_output(parent, b"libb")
        extra, extra_path = self.saved_output(independent, b"example")
        values = [self.plan, self.pins, self.index, self.approved(libb=par, example=extra)]
        paths = [self.blobs / name for name in ("plan.json", "pins.json", "index.json", "approved.json")]
        for path, value in zip(paths, values):
            path.write_text(json.dumps(value), encoding="utf-8")
        args = [sys.executable, spec.origin, *map(str, paths[:3]), str(self.blobs),
                "--approved-outputs", str(paths[3])]
        success = subprocess.run(args, text=True, capture_output=True, check=True)
        self.assertEqual(set(json.loads(success.stdout)), {par["build_key"], extra["build_key"]})
        extra_path.write_bytes(b"corrupt")
        failure = subprocess.run(args, text=True, capture_output=True, check=False)
        self.assertNotEqual(failure.returncode, 0)
        self.assertEqual(failure.stdout, "")
        self.assertEqual(paths[2].read_text(encoding="utf-8"), "{}")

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
