import base64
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
            for wrong in (public[1:]+[host],public+[host,host]):
                with self.assertRaisesRegex(ValueError,"anchor-preservation"):
                    M["compare_bundles"](as_pem(public),as_pem(wrong),Path("/synthetic"))
            banned=M["sha"](b"mock-spki/mock-pub/"+host)
            with patch.dict(M["compare_bundles"].__globals__,{"MITIGATION":{banned}}):
                with self.assertRaisesRegex(ValueError,"excluded-spki"):
                    M["compare_bundles"](as_pem(public),as_pem(public+[host]),Path("/synthetic"))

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
