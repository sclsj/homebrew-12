#!/usr/bin/env python3
import copy
import importlib.util
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/plan-build-waves.py"
s = importlib.util.spec_from_file_location("waves", SCRIPT)
m = importlib.util.module_from_spec(s)
s.loader.exec_module(m)


class Waves(unittest.TestCase):
    def setUp(self):
        self.rev, self.brew = "a"*40, "b"*40
        self.inv = {"schema": 1, "core_revision": self.rev, "formula_count": 0, "formulae": []}
        self.catalog = {"schema": 1, "status": "measured-brew-info-catalog", "core_revision": self.rev,
                        "brew_sha": self.brew, "measurement_run_id": 123,
                        "formulae": [], "invocation": {"command": "brew info --json=v2", "host_os": "macOS",
                        "host_arch": "arm64", "fake_macos": "12.0", "deploy_target": "12.0",
                        "no_install_from_api": True, "clean_pinned_checkouts": True}}
        self.lock = {"schema": 1, "target": m.p.TARGET, "mode": "offline-reviewed-build-waves-v1",
                     "core_revision": self.rev, "brew_sha": self.brew, "catalog_run_id": 123, "roots": [],
                     "max_group_size": 2, "max_parallel_groups": 2, "reviewed_host_closures": {}}
        self.evidence = {"schema": 1, "events": [], "baselines": {}}
        self.quarantine = {"schema": 1, "observations": []}

    def formula(self, n, *, deps=None, build=None, aliases=None, unmeasured=False, **kwargs):
        path = f"Formula/{n[0]}/{n}.rb"
        self.inv["formulae"].append({"formula": n, "path": path})
        self.inv["formula_count"] += 1
        if not unmeasured:
            f = {"full_name": n, "name": n, "tap": "homebrew/core", "tap_git_head": self.rev,
                 "ruby_source_path": path, "ruby_source_checksum": {"sha256": m.p.digest(n.encode())},
                 "versions": {"stable": "1.0"}, "revision": 0, "disabled": False, "deprecated": False,
                 "aliases": aliases or []}
            f.update({k: [] for k in m.META_FIELDS})
            f.update(dependencies=deps or [], build_dependencies=build or [])
            f.update(kwargs)
            self.catalog["formulae"].append(f)

    def release(self, n, version="1.0", deps=None, run=123):
        baseline = f"ci-cohort-{run}"
        self.evidence["baselines"][baseline] = {n: {"version": version, "sha256": m.p.digest(n.encode()),
                                                    "dependencies": deps or {}}}
        self.evidence["events"].append({"label": "ci-verified", "target": m.p.TARGET, "baseline": baseline,
            "public_release": m.p.PAGE + "monterey-arm64-batch-" + str(run),
            "release_manifest_sha256": "e"*64, "packages": [n]})

    def plan(self, *roots, shortlist=None):
        self.lock["roots"] = list(roots)
        return m.plan(self.lock, self.inv, self.catalog, self.evidence, self.quarantine, shortlist)

    @staticmethod
    def wave_sets(output):
        return [[g["formulas"] for g in w["groups"]] for w in output["waves"]]

    def test_batches_layers_bounds_and_prerequisite_drafts(self):
        for n in ("a", "b", "c", "d", "e"):
            self.formula(n)
        self.formula("f", deps=["a", "b"], recommended_dependencies=["e"])
        self.formula("g", deps=["f"])
        out = self.plan("g", "c", "d")
        self.assertEqual(self.wave_sets(out), [[["a", "b"], ["c", "d"]], [["e"]], [["f"]], [["g"]]])
        self.assertEqual(out["source_candidates"]["g"]["requires_prior_draft_success_and_exact_artifacts"], ["f"])
        self.assertEqual(out["source_candidates"]["f"]["target_dependencies"], ["a", "b", "e"])
        self.assertFalse(out["build_or_release_authorized"])

    def test_missing_required_inventory_and_catalog_dependencies_block_transitively(self):
        self.formula("a", deps=["absent", "unknown"])
        self.formula("absent", unmeasured=True)
        self.formula("z", deps=["a"])
        out = self.plan("z")
        self.assertEqual(out["waves"], [])
        states = out["resolved_input_states"]
        self.assertEqual(states["absent"]["category"], "missing-measured-metadata")
        self.assertEqual(states["unknown"]["category"], "missing-inventory-dependency")
        self.assertEqual(states["z"]["category"], "unresolved-required-dependency")

    def test_cycles_and_cycle_dependants_are_not_scheduled(self):
        self.formula("a", deps=["b"])
        self.formula("b", deps=["a"])
        self.formula("c", deps=["a"])
        self.formula("d")
        out = self.plan("c", "d")
        self.assertEqual(self.wave_sets(out), [[["d"]]])
        self.assertEqual(out["resolved_input_states"]["c"]["category"], "cycle-or-cycle-dependant")

    def test_pinned_exact_releases_and_stale_cross_release_edges(self):
        self.formula("gmp")
        self.formula("mpfr", deps=["gmp"])
        self.formula("mpc", deps=["mpfr"])
        self.release("gmp", run=100)
        self.release("mpfr", deps={"gmp": m.p.digest(b"gmp")}, run=101)
        self.assertEqual(self.plan("mpc")["waves"], [])
        self.evidence["events"][-1]["dependency_baselines"] = {"gmp": "ci-cohort-100"}
        out = self.plan("mpc")
        self.assertEqual(self.wave_sets(out), [[["mpc"]]])
        self.assertEqual(set(out["source_candidates"]["mpc"]
            ["requires_independent_release_and_original_stage_validation"]), {"mpfr", "gmp"})
        self.evidence["baselines"]["ci-cohort-101"]["mpfr"]["dependencies"]["gmp"] = "f"*64
        out = self.plan("mpc")
        self.assertEqual(out["waves"], [])
        self.assertEqual(out["resolved_input_states"]["mpfr"]["category"], "stale-recorded-runtime-closure")

    def test_quarantine_and_advanced_requirements_remain_unresolved(self):
        self.formula("q")
        self.formula("x", deps=["q"])
        self.formula("t", optional_dependencies=["beta"])
        self.quarantine["observations"].append({"target": m.p.TARGET, "formula": "q", "version": "0.9",
            "state": "quarantined-fixture", "core_revision": self.rev, "source_sha256": "f"*64})
        out = self.plan("x", "t")
        self.assertEqual(out["waves"], [])
        self.assertEqual(out["resolved_input_states"]["q"]["category"], "quarantine-review")
        self.assertEqual(out["resolved_input_states"]["t"]["category"], "advanced-requirement-review")

    def test_host_role_collision_blocks_closure_and_partitions_independent_groups(self):
        self.formula("tool")
        self.formula("reader", build=["tool"])
        self.formula("wrong", deps=["tool"], build=["tool"])
        self.formula("nested", deps=["wrong"])
        self.lock["reviewed_host_closures"] = {"tool": ["tool"]}
        out = self.plan("reader", "tool", "nested")
        self.assertEqual(self.wave_sets(out), [[["reader"], ["tool"]]])
        self.assertEqual(out["resolved_input_states"]["wrong"]["category"], "host-target-role-collision")
        self.assertEqual(out["resolved_input_states"]["nested"]["category"], "unresolved-required-dependency")

    def test_exact_release_affinity_saves_duplicate_per_runner_preparation_without_admission(self):
        self.formula("one")
        self.formula("two")
        self.release("one", run=100)
        self.release("two", run=101)
        for name, dep in (("alpha", "one"), ("beta", "two"), ("charlie", "one"), ("delta", "two")):
            self.formula(name, deps=[dep])
        baseline = self.plan("alpha", "beta", "charlie", "delta")
        self.assertEqual(self.wave_sets(baseline), [[["alpha", "beta"], ["charlie", "delta"]]])
        self.assertNotIn("release_reference_grouping", baseline)
        self.lock["group_by_exact_release_references"] = True
        out = self.plan("delta", "alpha", "beta", "charlie")
        self.assertEqual(self.wave_sets(out), [[["alpha", "charlie"], ["beta", "delta"]]])
        self.assertEqual(out["source_candidates"], baseline["source_candidates"])
        self.assertEqual(out["resolved_input_states"], baseline["resolved_input_states"])
        stats = out["release_reference_grouping"]
        self.assertEqual(stats["first_fit"]["recorded_manifest_references_per_group_total"], 4)
        self.assertEqual(stats["chosen"]["recorded_manifest_references_per_group_total"], 2)
        self.assertEqual(stats["chosen"]["recorded_bottle_references_per_group_total"], 2)
        self.assertEqual(stats["chosen"]["groups"], stats["first_fit"]["groups"])
        self.assertFalse(stats["cache_reuse_admitted"])
        self.assertTrue(stats["independent_original_stage_validation_required"])
        self.assertFalse(out["build_or_release_authorized"])

    def test_affinity_never_bypasses_host_roles_or_measured_edges(self):
        self.formula("one")
        self.formula("alpha", deps=["one"])
        self.formula("beta", deps=["one"], build=["alpha"])
        self.formula("gamma", deps=["alpha"])
        self.release("one")
        self.lock.update(group_by_exact_release_references=True, reviewed_host_closures={"alpha": ["alpha"]})
        out = self.plan("gamma", "beta")
        self.assertEqual(self.wave_sets(out), [[["alpha"], ["beta"]], [["gamma"]]])
        self.assertEqual(out["source_candidates"]["gamma"]["requires_prior_draft_success_and_exact_artifacts"], ["alpha"])
        self.assertEqual(out["release_reference_grouping"]["improved_topological_layers"], 0)
        with self.assertRaisesRegex(ValueError, "Boolean"):
            self.lock["group_by_exact_release_references"] = "true"
            self.plan("alpha")

    def test_stale_catalog_target_core_and_bytes_refused(self):
        self.formula("a")
        lock = copy.deepcopy(self.lock)
        self.catalog["invocation"]["host_arch"] = "x86_64"
        with self.assertRaisesRegex(ValueError, "wrong-target"):
            self.plan("a")
        self.catalog["invocation"]["host_arch"] = "arm64"
        self.catalog["formulae"][0]["tap_git_head"] = "c"*40
        with self.assertRaisesRegex(ValueError, "measured formula row"):
            self.plan("a")
        self.catalog["formulae"][0]["tap_git_head"] = self.rev
        lock["roots"] = ["a"]
        with tempfile.TemporaryDirectory() as d:
            f = {key: Path(d, key) for key in ("inventory", "catalog", "evidence", "quarantine")}
            for k, data in zip(f, (self.inv, self.catalog, self.evidence, self.quarantine)):
                f[k].write_text(json.dumps(data))
            lock["input_sha256"] = {k: m.p.digest(f[k].read_bytes()) for k in f}
            lock_path = Path(d, "lock")
            lock_path.write_text(json.dumps(lock))
            cmd = ["python3", str(SCRIPT), "--lock", str(lock_path)]
            for k, v in f.items():
                cmd += ["--" + k, str(v)]
            self.assertEqual(subprocess.run(cmd, capture_output=True, text=True).returncode, 0)
            f["catalog"].write_bytes(f["catalog"].read_bytes() + b" ")
            output = subprocess.run(cmd, capture_output=True, text=True)
            self.assertNotEqual(output.returncode, 0)
            self.assertIn("Stale or different catalog bytes", output.stderr)

    def test_lexical_hint_cannot_admit_missing_row(self):
        self.formula("maybe", unmeasured=True)
        hint = {"schema": 1, "status": "static-shortlist-only", "core_revision": self.rev,
                "review_batches": [[{"formula": "maybe", "source": "irrelevant"}]]}
        out = self.plan("maybe", shortlist=hint)
        self.assertEqual(out["waves"], [])
        self.assertEqual(out["resolved_input_states"]["maybe"]["category"], "missing-measured-metadata")


if __name__ == "__main__":
    unittest.main()
