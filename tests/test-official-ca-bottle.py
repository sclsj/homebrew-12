import base64
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
from runpy import run_path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

M=run_path(str(Path(__file__).resolve().parents[1]/"scripts/qualify-official-ca-bottle.py"))


def pem(data):
    return b"-----BEGIN CERTIFICATE-----\n"+base64.b64encode(data)+b"\n-----END CERTIFICATE-----\n"


class OfficialCAQualificationTest(unittest.TestCase):
    def test_pem_envelope_refuses_junk_or_invalid_base64(self):
        self.assertEqual(M["der_certs"](pem(b"public1")+b"\n"+pem(b"public2")),[b"public1",b"public2"])
        for junk in (pem(b"public1")+b"PRIVATE",b"PRIVATE\n"+pem(b"public1"),
                     b"-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----",b""):
            with self.assertRaises(ValueError):
                M["der_certs"](junk)

    def test_expected_public_subset_uniqueness_and_spki_denylist(self):
        public=[f"public-{n}".encode() for n in range(113)]
        host=b"made-up-host-root"
        as_pem=lambda rows: b"".join(pem(b) for b in rows)
        def openssl(args,input,**kw):
            if args[1]=="x509" and "-pubkey" in args:
                return SimpleNamespace(returncode=0,stdout=b"mock-pub/"+input)
            if args[1]=="pkey":
                return SimpleNamespace(returncode=0,stdout=b"mock-spki/"+input)
            return SimpleNamespace(returncode=0,stdout=input)
        with patch.object(M["subprocess"],"run",openssl):
            M["compare_bundles"](as_pem(public),as_pem(public+[host]),Path("/synthetic"))
            for wrong,stage in ((public[1:]+[host],M["Stage"].PUBLIC_SUBSET),
                                (public+[host,host],M["Stage"].MERGED_UNIQUE)):
                with self.assertRaises(M["StageFailure"]) as cm:
                    M["compare_bundles"](as_pem(public),as_pem(wrong),Path("/synthetic"))
                self.assertIs(cm.exception.stage,stage)
            banned=M["sha"](b"mock-spki/mock-pub/"+host)
            with patch.dict(M["compare_bundles"].__globals__,{"MITIGATION":{banned}}):
                with self.assertRaises(M["StageFailure"]) as cm:
                    M["compare_bundles"](as_pem(public),as_pem(public+[host]),Path("/synthetic"))
                self.assertIs(cm.exception.stage,M["Stage"].EXCLUDED)

    def test_receipt_and_system_diagnostics_keep_exact_predicates(self):
        operation=M["inspect_pour"]
        stage=M["Stage"]
        prefix=Path("/synthetic/private")
        recipe=prefix/"Library/Taps/homebrew/homebrew-core/Formula/c/ca-certificates.rb"
        receipt={"source":{"tap":"homebrew/core","tap_git_head":M["CORE"],
                           "versions":{"stable":M["VERSION"]},"path":str(recipe)},
                 "poured_from_bottle":True,"built_as_bottle":True,"runtime_dependencies":[],
                 "arch":"arm64","homebrew_version":"7.0.19-2-g1cb0bdd","installed_on_request":True,"loaded_from_api":False}
        public=b"fake-public"
        post=b"fake-post"
        embedded=b"fake-recipe"
        keg=prefix/M["KEG"]
        files={M["PUBLIC"]:public,M["POST"]:post,M["EMBEDDED"]:embedded}
        def read(p):
            if p==keg/M["RECEIPT"]:
                return json.dumps(receipt).encode(),SimpleNamespace(st_mode=0o644)
            if p==keg/M["SBOM"]:
                return b'{"spdxVersion":"SPDX-2.3"}',SimpleNamespace(st_mode=0o644)
            if p==prefix/M["ETC"]:
                return b"private",SimpleNamespace(st_mode=0o644)
            rel=p.relative_to(keg).as_posix()
            return files[rel],SimpleNamespace(st_mode=0o755 if rel==M["POST"] else 0o644)
        knobs={"canonical_tree":lambda root,paths: None,"read":read,"system_stat_witness":lambda: [[0]],
               "compare_bundles":lambda pub,merged,work: None,"FILES":{n:M["sha"](b) for n,b in files.items()}}
        with patch.dict(operation.__globals__,knobs):
            result=operation(prefix,{"system_keychain_stats":[[0]]},Path("/synthetic"))
            self.assertEqual(set(result),{"dynamic_bundle_sha256","receipt_sha256"})
            cases=(("built_as_bottle",False,stage.RECEIPT_BUILT),("homebrew_version","private",stage.RECEIPT_BREW),
                   ("arch","private",stage.RECEIPT_ARCH),("loaded_from_api",True,stage.RECEIPT_API),
                   ("runtime_dependencies",["private"],stage.RECEIPT_CLOSURE))
            for key,bad,want in cases:
                original=receipt[key]
                receipt[key]=bad
                with self.assertRaises(M["StageFailure"]) as cm:
                    operation(prefix,{"system_keychain_stats":[[0]]},Path("/synthetic"))
                self.assertIs(cm.exception.stage,want)
                receipt[key]=original
            with self.assertRaises(M["StageFailure"]) as cm:
                operation(prefix,{"system_keychain_stats":[[1]]},Path("/synthetic"))
            self.assertIs(cm.exception.stage,stage.SYSTEM)

    def test_each_immutable_file_byte_mode_and_read_class_is_distinct(self):
        op=M["inspect_immutable_files"]
        stage=M["Stage"]
        root=Path("/private/virtual")
        categories=(
            (M["PUBLIC"],stage.PUBLIC_READ,stage.PUBLIC_DIGEST,stage.PUBLIC_MODE),
            (M["POST"],stage.POST_READ,stage.POST_DIGEST,stage.POST_MODE),
            (M["EMBEDDED"],stage.EMBEDDED_READ,stage.EMBEDDED_DIGEST,stage.EMBEDDED_MODE),
        )
        files={cat[0]:b"expected:"+cat[0].encode() for cat in categories}
        fault=None
        def read(p):
            rel=p.relative_to(root).as_posix()
            mode=0o755 if rel==M["POST"] else 0o644
            data=files[rel]
            if fault==(rel,1):
                raise OSError("not for public output")
            if fault==(rel,2):
                data+=b"changed"
            if fault==(rel,3):
                mode^=0o100
            return data, SimpleNamespace(st_mode=mode)
        with patch.dict(op.__globals__,{"read":read,"FILES":{n:M["sha"](d) for n,d in files.items()}}):
            op(root)
            for rel,*checks in categories:
                for kind,wanted in enumerate(checks,1):
                    fault=(rel,kind)
                    with self.assertRaises(M["StageFailure"]) as cm:
                        op(root)
                    self.assertIs(cm.exception.stage,wanted)

    def test_annotation_discards_exception_and_unrecognized_values(self):
        out=io.StringIO()
        with self.assertRaises(M["StageFailure"]) as cm:
            with M["diagnose"](M["Stage"].DER):
                raise OSError("PRIVATE fake certificate digest %0A::notice::injected")
        with redirect_stdout(out):
            M["diagnose_failure"]("after-install",cm.exception.stage)
            M["diagnose_failure"]("after-install","PRIVATE fake certificate digest %0A::notice::injected")
        self.assertEqual(out.getvalue().splitlines(),[
            "::error title=Official CA verification::official-ca-after-install-unverified-generated-private-certificate-der",
            "::error title=Official CA verification::official-ca-after-install-unverified-no-matching-category",
        ])

    def test_canonical_tree_disallows_symlink_or_extra_host_output(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d).resolve()
            (p/"cert.pem").write_bytes(b"fake")
            M["canonical_tree"](p,{"cert.pem"})
            (p/"extra.pem").write_bytes(b"private do not relay")
            with self.assertRaisesRegex(ValueError,"unknown-file"):
                M["canonical_tree"](p,{"cert.pem"})
            (p/"extra.pem").unlink()
            (p/"cert.pem").unlink()
            (p/"cert.pem").symlink_to("/dev/null")
            with self.assertRaisesRegex(ValueError,"linked-or-unknown-file"):
                M["canonical_tree"](p,{"cert.pem"})

    def test_cache_requires_exact_canonical_named_immutable_blob_and_index(self):
        b,i=b"synthetic archive",b"synthetic index"
        sha=M["sha"]
        fake_blob,fake_index=sha(b),sha(i)
        base=M["BASE"]
        url=f"{base}/blobs/sha256:{fake_blob}"
        expected_b=sha(url.encode())+"--"+M["BASENAME"]
        expected_i=sha(f"{base}/manifests/sha256:{fake_index}".encode())+"--ca-certificates-2026-12-03.bottle_manifest.json"
        with tempfile.TemporaryDirectory() as d,patch.dict(M["cache_witness"].__globals__,{
                "INDEX":fake_index,"BLOB":fake_blob,"BLOB_URL":url,
                "verify_archive":lambda data: self.assertEqual(data,b),
                "verify_index":lambda data: self.assertEqual(data,i)}):
            cache=Path(d).resolve()
            downloads=cache/"downloads"
            downloads.mkdir()
            (downloads/expected_b).write_bytes(b)
            (downloads/expected_i).write_bytes(i)
            first=M["cache_witness"](cache)
            self.assertEqual(set(first),{fake_index,fake_blob})
            (downloads/"source-fallback").write_bytes(b)
            with self.assertRaisesRegex(ValueError,"unexpected-cache-entry"):
                M["cache_witness"](cache)
            (downloads/"source-fallback").unlink()
            (downloads/expected_b).unlink()
            (downloads/expected_b).write_bytes(b)
            self.assertNotEqual(first,M["cache_witness"](cache))


if __name__=="__main__":
    unittest.main()
