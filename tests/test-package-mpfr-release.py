#!/usr/bin/env python3
import importlib.util
import io
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

here = Path(__file__).resolve()
p = here.parents[1] / "scripts/package-mpfr-release.py"
s = importlib.util.spec_from_file_location("pkg", p)
m = importlib.util.module_from_spec(s)
s.loader.exec_module(m)
r = m.r


class Package(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.payload = self.root / "original"
        self.payload.mkdir()
        self.files = {}
        self.put(m.BOTTLE, b"mpfr bottle")
        # The enclosing artifact is pinned in production. Fixtures substitute only
        # test conveniences and exercise every hash/graph check below.
        test = b'  test do\n    system ENV.cc, "-L#{formula_opt_lib("gmp")}"\n  end\nend\n'
        source = b"class Mpfr < Formula\n" + test
        sha = r.digest(self.payload / m.BOTTLE)
        combo = (f'class Mpfr < Formula\n  bottle do\n    root_url "{m.exporter.EXPECTED_ROOT}"\n'
                 f'    sha256 cellar: :any, {m.public.TARGET}: "{sha}"\n  end\n').encode() + test
        self.patch_attr(r, "ORIGINAL_TEST", m.public.digest(test))
        translated = r.legacy_test_recipe(source, combo)
        for n, b in zip(m.RECIPES, (source, combo, translated)):
            self.put(n, b)
        raw_archive = io.BytesIO()
        with tarfile.open(fileobj=raw_archive, mode="w:xz") as source_tar:
            for n in r.NOTICE_NAMES:
                body = b"fixture notice " + n.encode()
                f = tarfile.TarInfo("mpfr-4.2.2/" + n)
                f.size = len(body)
                source_tar.addfile(f, io.BytesIO(body))
                self.put("sources/notices/" + n, body)
        self.put("sources/" + r.SOURCE_NAME, raw_archive.getvalue())
        source_sha = m.public.digest(raw_archive.getvalue())
        self.patch_attr(m.mixed, "MPFR_SOURCE", source_sha)
        old = dict(m.mixed.RECIPES)
        old["mpfr"] = (r.MPFR_PATH, m.public.digest(source))
        self.patch_attr(m.mixed, "RECIPES", old)
        self.external = {"version": "6.3.0", "release_recipe_sha256": r.BASE_GMP, "dependencies": {},
                         "release_tag": "monterey-arm64-batch-49803756297", "sha256": "a"*64}
        self.row = {"version": "4.2.2", "filename": m.exporter.MPFR_FILENAME, "sha256": sha,
                    "source_archive_sha256": source_sha, "source_recipe_sha256": m.public.digest(source),
                    "rendered_recipe_sha256": m.public.digest(combo), "original_metadata_sha256": "c"*64,
                    "dependencies": {"gmp": self.external["sha256"]}}
        self.contract = {"schema": 1, "target": m.public.TARGET, "core_revision": m.mixed.REVISION,
                         "status": "cross-release-review-candidate-not-publishable",
                         "proposed_release_root_not_published": m.exporter.EXPECTED_ROOT,
                         "release_admitted": False, "monterey_abi_or_native_admitted": False,
                         "existing_public_dependencies_not_rebundled": {"gmp": self.external},
                         "new_bottles": {"mpfr": self.row},
                         "proof": {"run_id": m.exporter.PROOF_RUN, "workflow_head": m.exporter.PROOF_HEAD,
                                   "artifact_id": m.exporter.PROOF_ARTIFACT_ID,
                                   "artifact_sha256": m.exporter.PROOF_ARTIFACT_SHA}}
        r.write(self.payload / "candidate.json", self.contract)
        self.proof = {"schema": 1, "status": "hosted-cross-release-rehearsal-passed-review-before-publication",
                      "candidate_run_id": r.RUN, "candidate_artifact_id": r.ARTIFACT,
                      "candidate_artifact_sha256": r.ARCHIVE,
                      "candidate_contract_sha256": r.digest(self.payload / "candidate.json"),
                      "core_baseline": r.BASE, "brew_sha": r.BREW, "install_requested": ["mpfr"],
                      "runtime_chain": {"mpfr": {"sha256": sha, "dependencies": self.row["dependencies"]},
                                        "gmp": self.external},
                      "source_archive_sha256": source_sha, "source_recipe_sha256": self.row["source_recipe_sha256"],
                      "candidate_rendered_recipe_sha256": self.row["rendered_recipe_sha256"],
                      "release_recipe_sha256": m.public.digest(translated),
                      "notice_sha256": {n: r.digest(self.payload / "sources/notices" / n) for n in r.NOTICE_NAMES},
                      "legacy_test_translation": {"original_test_sha256": r.ORIGINAL_TEST,
                          "original_link_argument": r.MODERN_LINK_ARGUMENT.decode(),
                          "release_link_argument": r.LEGACY_LINK_ARGUMENT.decode()},
                      "ci_verified": True, "monterey_abi_verified": False, "native_runtime_verified": False,
                      "publication_authorized_by_this_artifact": False, "receipt_sha256": {"mpfr": "d"*64, "gmp": "e"*64},
                      "rehearsal_evidence_sha256": {n: "f"*64 for n in m.EVIDENCE}}
        r.write(self.payload / m.HANDOFF, self.proof)

    def patch_attr(self, module, field, value):
        ctx = patch.object(module, field, value)
        ctx.start()
        self.addCleanup(ctx.stop)

    def put(self, n, body):
        p = self.payload / n
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(body)

    def origin(self, extra=None, omit="", corrupt=""):
        archive = self.root / "payload.zip"
        with zipfile.ZipFile(archive, "w") as z:
            z.writestr("SHA256SUMS", "".join(f"{r.digest(self.payload/n)}  {n}\n" for n in sorted(m.INPUT)))
            for n in sorted(m.INPUT - {omit}):
                z.writestr(n, b"broken" if n == corrupt else (self.payload/n).read_bytes())
            if extra:
                z.writestr(extra, b"not permitted")
        return archive

    def test_valid_handoff_and_one_new_asset(self):
        unpacked = self.root / "unpacked"
        m.unpack(self.origin(), unpacked)
        row, proof = m.handoff_check(unpacked, self.external, self.root / "notices")
        manifest = m.assets(self.root / "package", unpacked, row, proof, self.external)
        self.assertEqual(set(manifest["bottles"]), {"mpfr"})
        self.assertEqual(manifest["external_dependencies"], {"gmp": self.external})
        self.assertEqual(manifest["status"], "ci-only-candidate-layout")
        self.assertFalse(manifest["verification"]["native_runtime_verified"])
        self.assertFalse(manifest["verification"]["monterey_abi_verified"])
        self.assertEqual(
            r.digest(self.root / "package/core" / r.MPFR_PATH),
            manifest["bottles"]["mpfr"]["release_recipe_sha256"])
        self.assertEqual({p.name for p in (self.root / "package/assets").iterdir()}, m.ASSETS)

    def test_incomplete_corrupt_and_rebundled_artifacts_rejected(self):
        for opt, expression in [({"omit": m.HANDOFF}, "Unexpected handoff members"),
                                ({"extra": "bottles/gmp.tar.gz"}, "Unexpected handoff members"),
                                ({"extra": "../outside"}, "unsafe"),
                                ({"corrupt": m.BOTTLE}, "checksum mismatch")]:
            with self.subTest(opt=opt), self.assertRaisesRegex(ValueError, expression):
                m.unpack(self.origin(**opt), self.root / "unpacked")

    def test_drifted_source_notice_and_translation_rejected(self):
        p = self.payload / m.RECIPES[2]
        old = p.read_bytes()
        p.write_bytes(old.replace(r.LEGACY_LINK_ARGUMENT, b'"-L/other/path"'))
        with self.assertRaisesRegex(ValueError, "exact reviewed"):
            m.handoff_check(self.payload, self.external, self.root / "notices")
        p.write_bytes(old)
        self.put("sources/notices/COPYING", b"wrong notice")
        with self.assertRaisesRegex(ValueError, "notice altered"):
            m.handoff_check(self.payload, self.external, self.root / "notices")

    def test_false_native_or_missing_formula_test_proof_rejected(self):
        for i, diff in enumerate(({"native_runtime_verified": True},
                                  {"rehearsal_evidence_sha256": {"only": "a"*64}})):
            r.write(self.payload / m.HANDOFF, dict(self.proof, **diff))
            with self.assertRaisesRegex(ValueError, "verification claim|evidence hashes"):
                m.handoff_check(self.payload, self.external, self.root / f"notices{i}")

    def test_stale_failed_and_proof_only_run_identity_rejected(self):
        archive = self.origin()
        digest = r.digest(archive)
        self.patch_attr(m, "REHEARSAL_SHA", digest)
        repo = {"full_name": "sclsj/homebrew-12"}
        run = {"id": m.REHEARSAL_RUN, "head_sha": m.REHEARSAL_HEAD, "status": "completed",
               "conclusion": "success", "repository": repo, "head_repository": repo, "path": m.WORKFLOW,
               "head_branch": "dot/monterey-rollback", "event": "push"}
        art = {"id": m.REHEARSAL_ARTIFACT, "digest": "sha256:" + digest,
               "name": m.ARTIFACT_NAME, "expired": False,
               "workflow_run": {"id": m.REHEARSAL_RUN, "head_sha": m.REHEARSAL_HEAD}}
        m.verify_origin(run, art, archive)
        for run_delta, art_delta in [({"conclusion": "failure"}, {}), ({}, {"expired": True}),
                                     ({}, {"name": "logs-not-release-assets"}), ({"head_sha": "1"*40}, {}),
                                     ({}, {"id": 17011876417})]:
            with self.assertRaisesRegex(ValueError, "exact"):
                m.verify_origin(dict(run, **run_delta), dict(art, **art_delta), archive)


if __name__ == "__main__":
    unittest.main()
