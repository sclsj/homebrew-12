#!/usr/bin/env python3
import importlib.util
import json
import tempfile
import unittest
import zipfile
from pathlib import Path

s = importlib.util.spec_from_file_location("aggregate",
    Path(__file__).resolve().parents[1] / "scripts/report-reviewed-matrix-rehearsals.py")
m = importlib.util.module_from_spec(s)
s.loader.exec_module(m)


class Aggregate(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.lock = {"schema": 1, "mode": "reviewed-matrix-rehearsal-aggregate-v1", "target": m.TARGET, "candidates": []}
        self.items = {}

    def encode(self, obj):
        return json.dumps(obj).encode()

    def candidate(self, n, rehearsal=400, candidate=300, prefix="", attempt=1):
        initial = self.root / str(rehearsal)
        initial.mkdir()
        v = "1.2.3"
        bottle = f"{n}-{v}.{m.TARGET}.bottle.tar.gz"
        archive = f"{n}-{v}-source.tar.xz"
        source_rb = f"{n}-{v}-build-recipe.rb.txt"
        license = n + "-LICENSE.txt"
        upstream = f"https://example.invalid/packages/{n}-{v}.tar.xz"
        data = {bottle: b"synthetic bottle fixture", archive: b"synthetic compressed source fixture",
                license: b"synthetic license fixture"}
        d = m.p.digest
        data[source_rb] = f'  url "{upstream}"\n  sha256 "{d(data[archive])}"\n'.encode()
        manifest = {"schema": 1, "target": m.TARGET, "core_revision": "f"*40,
                    "run_id": candidate, "release_root_url": m.p.DOWNLOAD + f"monterey-arm64-batch-{candidate}",
                    "status": "ci-only-candidate-layout", "bottles": {n: {"filename": bottle, "version": v,
          "dependencies": {}, "sha256": d(data[bottle]), "source_recipe_sha256": d(data[source_rb]),
          "release_recipe_sha256": "b"*64}}}
        src = {"schema": 1, "run_id": candidate, "core_revision": "f"*40,
               "verification": "CI-verified only; not Monterey ABI or native runtime verified",
               "packages": {n: {"source_url": upstream, "source_asset": archive, "source_sha256": d(data[archive]),
                               "build_recipe_asset": source_rb, "license_assets": [license]}}}
        data["manifest.json"] = self.encode(manifest)
        data["SOURCE-PROVENANCE.json"] = self.encode(src)
        pin = {"rehearsal_run_id": rehearsal, "run_attempt": attempt, "workflow_head": "e"*40,
               "candidate_run_id": candidate, "artifact_id": rehearsal+999, "formulas": [n]}
        item = {"pin": pin, "data": data, "folder": initial, "prefix": prefix, "bottle": bottle,
                "license": license, "manifest": manifest, "source": src}
        repo = {"full_name": m.strict.REPO}
        job = {"run_id": rehearsal, "run_attempt": attempt, "status": "completed", "conclusion": "success", "head_sha": "e"*40}
        item["run"] = {**job, "id": rehearsal, "head_branch": "dot/monterey-matrix-rehearsal-fixture",
                       "path": m.WORKFLOW, "repository": repo, "head_repository": repo,
                       "run_started_at": "2026-12-16T12:00:03Z", "updated_at": "2026-12-16T12:03:03Z"}
        item["artifact"] = {"id": pin["artifact_id"], "name": f"reviewed-matrix-leaf-release-ready-{rehearsal}", "expired": False,
                            "created_at": "2026-12-16T12:02:33Z", "updated_at":"2026-12-16T12:02:33Z",
                            "workflow_run": {"id": rehearsal, "head_sha": "e"*40, "head_branch": item["run"]["head_branch"]}}
        item["jobs"] = {"total_count": 2, "jobs": [{**job, "name": "rehearse"}, dict(job)]}
        self.items[rehearsal] = item
        self.lock["candidates"].append(pin)
        self.reseal(item)
        return item

    def reseal(self, item, refresh_index=True):
        pin, data = item["pin"], item["data"]
        if refresh_index:
            data.pop("SHA256SUMS", None)
            data["SHA256SUMS"] = "".join(f"{m.p.digest(data[k])}  {k}\n" for k in sorted(data)).encode()
        pin["manifest_sha256"] = m.p.digest(data["manifest.json"])
        pin["checksum_index_sha256"] = m.p.digest(data["SHA256SUMS"])
        item["jobs"]["jobs"][1]["name"] = ("Rehearsal manifest " + pin["manifest_sha256"] +
                                               " checksums " + pin["checksum_index_sha256"])
        with zipfile.ZipFile(item["folder"] / "candidate.zip", "w") as z:
            for n, value in data.items():
                z.writestr(item["prefix"] + n, value)
        pin["artifact_sha256"] = m.p.hash_file(item["folder"] / "candidate.zip")
        item["artifact"]["digest"] = "sha256:" + pin["artifact_sha256"]
        self.records(item)

    def records(self, item):
        for k in ("run", "artifact", "jobs"):
            (item["folder"] / f"{k}.json").write_bytes(self.encode(item[k]))

    def test_aggregates_independently_reviewed_assets_without_merging_release_roots(self):
        g1 = self.candidate("one")
        self.candidate("two", rehearsal=700, candidate=600, prefix="release-assets/", attempt=2)
        out = m.report(self.lock, self.root)
        self.assertEqual(out["formula_count"], 2)
        groups = out["independent_candidate_root_groups"]
        self.assertEqual([r["release_tag"] for r in groups], ["monterey-arm64-batch-300", "monterey-arm64-batch-600"])
        self.assertEqual(groups[0]["packages"]["one"]["notice_sha256"][g1["license"]], m.p.digest(g1["data"][g1["license"]]))
        self.assertFalse(out["automatic_merge_or_publication_authorized"])

    def test_wrong_attempt_of_checkpoint_or_stale_artifact_is_refused(self):
        item = self.candidate("one", attempt=2)
        item["jobs"]["jobs"][1]["run_attempt"] = 1
        self.records(item)
        with self.assertRaisesRegex(ValueError, "another or unsuccessful attempt"):
            m.report(self.lock, self.root)
        item["jobs"]["jobs"][1]["run_attempt"] = 2
        item["artifact"]["created_at"] = "2026-12-16T11:59:00Z"
        self.records(item)
        with self.assertRaisesRegex(ValueError, "original completed rehearsal attempt"):
            m.report(self.lock, self.root)

    def test_job_artifact_raw_proof_substitution_fails(self):
        item = self.candidate("one")
        item["artifact"]["name"] = "reviewed-matrix-leaf-rehearsal-evidence-400"
        self.records(item)
        with self.assertRaisesRegex(ValueError, "archive name"):
            m.report(self.lock, self.root)
        item["artifact"]["name"] = "reviewed-matrix-leaf-release-ready-400"
        item["jobs"]["jobs"][1]["name"] = "Rehearsal manifest different"
        self.records(item)
        with self.assertRaisesRegex(ValueError, "digest checkpoint"):
            m.report(self.lock, self.root)

    def test_changed_license_bytes_rejected_even_if_current_zip_digest_is_pinned(self):
        item = self.candidate("one")
        item["data"][item["license"]] = b"bad replacement license"
        self.reseal(item, refresh_index=False)
        with self.assertRaisesRegex(ValueError, "Indexed candidate asset SHA differs"):
            m.report(self.lock, self.root)

    def test_extra_asset_rejected_even_if_index_and_provenance_other_bytes_match(self):
        item = self.candidate("one")
        item["data"]["unexpected.txt"] = b"should not be planned"
        self.reseal(item)
        with self.assertRaisesRegex(ValueError, "Extra asset outside"):
            m.report(self.lock, self.root)

    def test_duplicate_candidate_formula_across_runs_refused(self):
        self.candidate("one")
        self.candidate("one", rehearsal=700, candidate=600)
        with self.assertRaisesRegex(ValueError, "Overlapping formulae"):
            m.report(self.lock, self.root)

    def test_wrong_baked_postflight_release_id_refused(self):
        item = self.candidate("one")
        item["manifest"]["release_root_url"] = m.p.DOWNLOAD + "monterey-arm64-batch-400"
        item["data"]["manifest.json"] = self.encode(item["manifest"])
        self.reseal(item)
        with self.assertRaisesRegex(ValueError, "Candidate layout"):
            m.report(self.lock, self.root)


if __name__ == "__main__":
    unittest.main()
