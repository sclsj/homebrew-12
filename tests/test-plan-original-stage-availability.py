import copy
import hashlib
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

s=importlib.util.spec_from_file_location("meta",Path(__file__).resolve().parents[1]/"scripts/plan-original-stage-availability.py")
m=importlib.util.module_from_spec(s);s.loader.exec_module(m)


def dump(d):
    return json.dumps(d,sort_keys=True).encode()


class Plan(unittest.TestCase):
    def setUp(self):
        self.base="closed-cohort-101"; self.core="a"*40
        self.pins={"gmp":{"version":"6.3.0","sha256":"b"*64,"dependencies":{}},
                   "nettle":{"version":"4.0","sha256":"c"*64,"dependencies":{"gmp":"b"*64}}}
        self.tag="monterey-arm64-batch-101"
        self.manifest={"schema":1,"target":m.public.TARGET,"core_revision":self.core,"run_id":101,
                       "release_root_url":m.public.DOWNLOAD+self.tag,"bottles":{
                        n:{**d,"filename":f"{n}-{d['version']}.arm64_monterey.bottle.tar.gz"} for n,d in self.pins.items()}}
        self.release={"schema":1,"baselines":{self.base:self.pins},"events":[{"baseline":self.base,
            "target":m.public.TARGET,"label":"ci-verified","packages":list(self.pins),
            "public_release":m.public.PAGE+self.tag,"release_manifest_sha256":hashlib.sha256(dump(self.manifest)).hexdigest()}]}
        self.head="d"*40
        self.producer={"run_id":101,"run_attempt":1,"workflow_head":self.head,"branch":"dot/monterey-rollback",
                       "artifact_id":22,"artifact_name":"monterey-closed-cohort-evidence","artifact_sha256":"e"*64,
                       "artifact_size":300,"manifest_sha256":self.release["events"][0]["release_manifest_sha256"]}
        self.lock={"schema":1,"mode":m.MODE,"target":m.public.TARGET,"core_revision":self.core,
                   "evidence_sha256":hashlib.sha256(dump(self.release)).hexdigest(),"minimum_hours_remaining":12,
                   "producers":{self.base:self.producer},"groups":{
                    "alpha":{"nettle":{"baseline":self.base,"version":"4.0","sha256":"c"*64}},
                    "beta":{"gmp":{"baseline":self.base,"version":"6.3.0","sha256":"b"*64}}}}
        self.run={"id":101,"status":"completed","conclusion":"success","head_sha":self.head,
                  "repository":{"full_name":m.strict.REPO},"head_repository":{"full_name":m.strict.REPO},
                  "path":m.WORKFLOW,"run_attempt":1,"head_branch":self.producer["branch"]}
        self.art={"id":22,"digest":"sha256:"+"e"*64,"workflow_run":{"id":101,"head_sha":self.head},
                  "name":self.producer["artifact_name"],"expired":False,"expires_at":"2026-12-17T00:00:00Z","size_in_bytes":300}

    def report(self,now="2026-12-16T00:00:00Z"):
        return m.report(self.lock,dump(self.release),lambda _: (dump(self.manifest),self.run,self.art),now)

    def status(self):
        return self.report()["producer_status"][self.base]

    def test_positive_deduped_scope_never_admits_bytes(self):
        doc=self.report()
        self.assertEqual(doc["shared_metadata_packets"][self.base]["groups"],["alpha","beta"])
        self.assertEqual(doc["shared_metadata_packets"][self.base]["formulae"],["gmp","nettle"])
        self.assertEqual(doc["proposed_groups"]["alpha"]["exact_public_closure"],["gmp","nettle"])
        self.assertFalse(doc["original_zip_opened"])
        self.assertFalse(doc["stage_lock_emitted"])
        self.assertFalse(doc["build_or_release_authorized"])

    def test_invalid_and_expiring_artifact_fails_prior_to_guard(self):
        self.assertEqual(self.report("2026-12-16T20:00:00Z")["producer_status"][self.base],"artifact-lifetime-below-reviewed-floor")
        self.art["expired"]=True
        self.assertEqual(self.status(),"original-artifact-expired")
        self.art.update(expired=False,digest="sha256:"+"f"*64)
        self.assertEqual(self.status(),"original-api-metadata-pin-refused")

    def test_wrong_attempt_fork_or_failed_job_does_not_become_eligible(self):
        for mod in ({"run_attempt":2},{"head_repository":{"full_name":"fork/project"}},{"conclusion":"failure"}):
            old=self.run;self.run={**old,**mod}
            self.assertEqual(self.status(),"original-api-metadata-pin-refused")
            self.run=old

    def test_stale_ledger_root_version_and_manifest(self):
        self.lock["groups"]["alpha"]["nettle"]["version"]="9.9"
        self.assertEqual(self.report()["proposed_groups"]["alpha"]["state"],"root-digest-or-version-refused")
        self.manifest["core_revision"]="d"*40
        self.assertEqual(self.status(),"public-manifest-gate-refused")
        self.release["events"].clear()
        with self.assertRaisesRegex(ValueError,"stale"):
            self.report()

    def test_fixed_manifest_refused_even_when_reviewed_digest_is_exact(self):
        self.manifest["bottles"]["nettle"]["bottle_constraints"]={"cellar":"/opt/homebrew/Cellar"}
        pin=hashlib.sha256(dump(self.manifest)).hexdigest()
        self.producer["manifest_sha256"]=pin
        self.release["events"][0]["release_manifest_sha256"]=pin
        self.lock["evidence_sha256"]=hashlib.sha256(dump(self.release)).hexdigest()
        self.assertEqual(self.status(),"public-manifest-gate-refused")

    def test_multiple_producers_never_merge_into_single_original_scope(self):
        other="closed-cohort-102"
        self.lock["producers"][other]={**self.producer,"run_id":102,"artifact_id":23}
        self.lock["groups"]["alpha"]["other"]={"baseline":other,"version":"1.0","sha256":"f"*64}
        doc=self.report()
        self.assertEqual(doc["proposed_groups"]["alpha"]["state"],"requires-separate-multi-producer-review")
        self.assertEqual(doc["shared_metadata_packets"][self.base]["groups"],["beta"])
        self.assertFalse(doc["stage_lock_emitted"])

    def test_api_bundle_must_not_accept_archive_or_link(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);p=root/self.base;p.mkdir()
            for n in ("manifest.json","run.json","artifact.json"):
                (p/n).write_bytes(b"{}")
            (p/"original.zip").write_bytes(b"fixture")
            with self.assertRaisesRegex(ValueError,"three"):
                m.local_records(root,self.base)
            (p/"original.zip").unlink()
            (p/"run.json").unlink()
            (p/"run.json").symlink_to("artifact.json")
            with self.assertRaises(OSError):
                m.local_records(root,self.base)


if __name__=="__main__":
    unittest.main()
