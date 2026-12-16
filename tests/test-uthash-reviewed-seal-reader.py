"""Unit-test the inline no-checkout reader without network or GitHub credentials."""
import copy
import hashlib
import io
import json
from pathlib import Path
import textwrap
import types
import unittest
from unittest.mock import patch
import zipfile

workflow = Path(__file__).resolve().parents[1] / ".github/workflows/monterey-uthash-reviewed-seal-pins.yml"
inline = workflow.read_text().split("<<'PIN_READER'\n", 1)[1].split("\n          PIN_READER\n", 1)[0]
reader = types.ModuleType("uthash_seal_reader")
exec(compile(textwrap.dedent(inline), str(workflow), "exec"), reader.__dict__)

def canonical(obj):
    return (json.dumps(obj, indent=2, sort_keys=True) + "\n").encode()

def evidence():
    src_members = {"uthash-2.3.0/" + member: {"size": 99, "sha256": digest}
                   for member,digest in reader.PUBLIC_PAYLOAD.values()}
    src_members["uthash-2.3.0/LICENSE"]["size"] = 1141
    source = {"formula": "homebrew/core/uthash", "version": "2.3.0", "tap_git_revision": reader.CORE,
              "brew_git_revision": reader.BREW, "recipe_sha256": reader.ORIGINAL_RECIPE,
              "embedded_recipe_sha256": reader.EMBEDDED_RECIPE, "license": "BSD-1-Clause",
              "source_url": reader.SOURCE_URL, "source_commit": reader.SOURCE_COMMIT,
              "source_sha256": reader.SOURCE_SHA, "source_size": 191291, "source_members": src_members}
    bottle_sha, consumer_sha = "b"*64, "c"*64
    raw_meta = canonical({"uthash": {
        "formula": {"pkg_version": "2.3.0", "tap_git_revision": reader.CORE},
        "bottle": {"tags": {"arm64_monterey": {"sha256": bottle_sha, "path_exec_files": [],
                    "local_filename": "uthash--2.3.0.arm64_monterey.bottle.tar.gz",
                    "tab": {"runtime_dependencies": []}}}},
    }})
    rows = [{"path": n, "mode": "0644", "size": 99, "sha256": d, "kind": "payload"}
            for n,(_,d) in sorted(reader.PUBLIC_PAYLOAD.items())]
    for name,digest in ((".brew/uthash.rb", reader.EMBEDDED_RECIPE), ("INSTALL_RECEIPT.json", "d"*64),
                        ("sbom.spdx.json", "e"*64)):
        rows.append({"path": name, "mode": "0644", "size": 99, "sha256": digest, "kind": "brew-metadata"})
    orig = {"files": [r for r in rows if r["path"] != "sbom.spdx.json"], "poured_from_bottle": False}
    bottle = {"files": rows, "tag": "arm64_monterey", "reported_cellar": "any_skip_relocation",
              "archive_size": 56000, "archive_sha256": bottle_sha, "metadata_sha256": reader.sha(raw_meta)}
    poured = {"files": rows, "poured_from_bottle": True}
    result = {"status": "hosted-header-only-consumer-proof", "source": source, "source_install": orig,
              "bottle": bottle, "poured_install": poured, "publication_admitted": False,
              "monterey_abi_admitted": False, "monterey_native_admitted": False}
    docs = {k:b"fixture\n" for k in reader.LOGS}
    docs.update({"source.json": canonical(source), "source-install-files.json": canonical(orig),
                 "bottle-files.json": canonical(bottle), "poured-install-files.json": canonical(poured),
                 "poured-after-tests-files.json": canonical(poured), "result.json": canonical(result),
                 "original-metadata.json": raw_meta,
                 "consumer-source-sha256.txt": f"{reader.CONSUMER_SOURCE_SHA}  probe.c\n".encode(),
                 "consumer-binary-sha256.txt": f"{consumer_sha}  isolated-probe\n".encode(),
                 "consumer-run.txt": b"uthash arm64 macOS 12.0 target, hosted consumer passed\n"})
    seal = {"schema": 1, "kind": "uthash-private-candidate-seal-v1",
            "producer": {"repo": reader.REPO, "id": reader.RUN, "attempt": 1, "head": reader.HEAD,
                         "branch": reader.BRANCH, "workflow": reader.WORKFLOW},
            "prior_success": reader.BASE, "prior_proof_archive_sha256": "a"*64,
            "fresh_archive_sha256": bottle_sha, "fresh_metadata_sha256": reader.sha(raw_meta),
            "current_evidence_sha256": {k: reader.sha(v) for k,v in docs.items()},
            "consumer_binary_sha256": consumer_sha, "consumer_source_sha256": reader.CONSUMER_SOURCE_SHA,
            "source_archive_sha256": reader.SOURCE_SHA, "license_member_sha256": reader.PUBLIC_PAYLOAD["LICENSE"][1],
            "original_recipe_sha256": reader.ORIGINAL_RECIPE, "embedded_recipe_sha256": reader.EMBEDDED_RECIPE,
            "fresh_package_payload": rows, "verified_sdk_scope": "hosted-macos-15-apple-sdk",
            "native_monterey_verified": False, "full_monterey_abi_verified": False, "publication_admitted": False}
    return docs,seal

def add_seal(docs, seal):
    raw = canonical(seal)
    return docs | {reader.SEAL_FILE: raw,
                   reader.SEAL_SUM: f"{reader.sha(raw)}  {reader.SEAL_FILE}\n".encode()}

def zipped(docs):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        for name,data in docs.items():
            z.writestr(name,data)
    return out.getvalue()

class Reader(unittest.TestCase):
    def test_fixed_scope_four_pins_only(self):
        docs,seal = evidence()
        sealed = add_seal(docs,seal)
        self.assertEqual(reader.check(sealed), {
            "seal_sha256": reader.sha(sealed[reader.SEAL_FILE]), "bottle_sha256": "b"*64,
            "original_metadata_sha256": reader.sha(docs["original-metadata.json"]), "consumer_sha256": "c"*64,
        })

    def test_exact_producer_and_artifact_metadata(self):
        repo = {"id": reader.REPO_ID, "full_name": reader.REPO}
        run = {"id": reader.RUN, "run_attempt": 1, "head_sha": reader.HEAD, "head_branch": reader.BRANCH,
               "path": reader.WORKFLOW, "event": "push", "status": "completed", "conclusion": "success",
               "repository": repo, "head_repository": repo}
        asset = {"id": reader.ARTIFACT, "name": reader.ARTIFACT_NAME, "size_in_bytes": reader.ZIP_SIZE,
                 "digest": "sha256:"+reader.ZIP_SHA, "expired": False,
                 "workflow_run": {"id": reader.RUN, "repository_id": reader.REPO_ID,
                                  "head_repository_id": reader.REPO_ID, "head_branch": reader.BRANCH,
                                  "head_sha": reader.HEAD}}
        reader.identity(run,asset)
        for bad in ({"conclusion": "failure"}, {"run_attempt": 2}, {"head_sha": "f"*40}):
            with self.assertRaises(ValueError):
                reader.identity(run | bad, asset)
        for bad in ({"id": 2}, {"digest": "sha256:"+"0"*64}, {"expired": True}):
            with self.assertRaises(ValueError):
                reader.identity(run, asset | bad)

    def test_binds_actual_proof_and_rejects_escalated_claim(self):
        docs,seal = evidence()
        good = add_seal(docs,seal)
        with self.assertRaises(ValueError):
            reader.check(good | {"pour.log": b"tampered content"})
        for injected in ({"publication_admitted": True}, {"native_monterey_verified": True},
                         {"consumer_binary_sha256": "f"*64}, {"fresh_archive_sha256": "d"*64}):
            with self.assertRaises(ValueError):
                reader.check(add_seal(docs, seal | injected))
        bad_source = json.loads(docs["source.json"])
        bad_source["license"] = "MIT"
        wrong = docs | {"source.json": canonical(bad_source)}
        with self.assertRaises(ValueError):
            reader.check(add_seal(wrong, seal | {"current_evidence_sha256": {k:reader.sha(v) for k,v in wrong.items()}}))

    def test_pinned_zip_rejects_drift_raw_bottle_and_unsafe_member(self):
        docs,seal = evidence()
        good = add_seal(docs,seal)
        raw = zipped(good)
        with patch.object(reader,"ZIP_SIZE",len(raw)), patch.object(reader,"ZIP_SHA",hashlib.sha256(raw).hexdigest()):
            self.assertEqual(reader.archive(raw),good)
            with self.assertRaises(ValueError):
                reader.archive(b"X" + raw[1:])
        for member in ("consumer", "uthash--2.3.0.arm64_monterey.bottle.tar.gz", "../bad.txt"):
            altered = zipped(good | {member: b"not allowed"})
            with patch.object(reader,"ZIP_SIZE",len(altered)), patch.object(reader,"ZIP_SHA",hashlib.sha256(altered).hexdigest()):
                with self.assertRaises(ValueError):
                    reader.archive(altered)

if __name__ == "__main__":
    unittest.main(verbosity=2)
