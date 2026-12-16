import base64
import json
import os
from pathlib import Path
from runpy import run_path
import tempfile
import unittest
from unittest.mock import patch

M=run_path(str(Path(__file__).resolve().parents[1]/"scripts/check-official-ca-openssl3510-proof.py"))


class OpenSSLHostedProofTest(unittest.TestCase):
    def test_absolute_private_provider_link_and_wrong_link(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d).resolve()
            ca=p/M["CA"]
            ca.parent.mkdir(parents=True)
            ca.write_bytes(b"private fixture")
            ca.chmod(0o644)
            e=p/M["OPENSSL_ETC"]
            e.mkdir()
            (e/"certs").mkdir()
            (e/"openssl.cnf").write_text("fixture")
            link=e/"cert.pem"
            link.symlink_to(ca)
            self.assertEqual(len(M["check_link"](p)),3)
            link.unlink()
            link.symlink_to("../ca-certificates/cert.pem")  # same realpath, wrong stock representation
            with self.assertRaises(ValueError):
                M["check_link"](p)
            link.unlink()
            link.write_bytes(ca.read_bytes())
            with self.assertRaises(ValueError):
                M["check_link"](p)

    def test_ca_provider_bundle_must_be_regular(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d).resolve()
            ca=p/M["CA"]
            ca.parent.mkdir(parents=True)
            fake=p/"fake"
            fake.write_bytes(b"wrong")
            ca.symlink_to(fake)
            e=p/M["OPENSSL_ETC"]
            e.mkdir()
            with self.assertRaises(ValueError):
                M["check_link"](p)

    def test_exact_no_linkage_ca_edges(self):
        f={"name":"openssl@3","full_name":"openssl@3","tap":"homebrew/core","versions":{"stable":"3.5.10"},
           "revision":0,"keg_only":True,"dependencies":["ca-certificates"],"no_linkage_dependencies":["ca-certificates"],
           "urls":{"stable":{"url":M["SOURCE_URL"],"checksum":M["SOURCE_SHA"]}}}
        for n in ("build_dependencies","test_dependencies","optional_dependencies",
                  "recommended_dependencies","uses_from_macos","requirements","patches"):
            f[n]=[]
        raw=lambda: json.dumps({"formulae":[f]}).encode()
        M["closed_selection"](raw())
        f["no_linkage_dependencies"]=[]
        with self.assertRaises(ValueError):
            M["closed_selection"](raw())
        f["no_linkage_dependencies"]=["ca-certificates"]
        f["build_dependencies"]=["undisclosed-perl"]
        with self.assertRaises(ValueError):
            M["closed_selection"](raw())

    def test_only_unique_root_from_exact_public_file(self):
        data=b"fixture DER"
        pem=b"-----BEGIN CERTIFICATE-----\n"+base64.b64encode(data)+b"\n-----END CERTIFICATE-----\n"
        with patch.dict(M["root_fixture"].__globals__,{"CA_PUBLIC_SHA":M["sha"](pem),
                                                      "PUBLIC_ROOT":M["sha"](data)}):
            self.assertEqual(M["root_fixture"](pem),pem)
            with self.assertRaises(ValueError):
                M["root_fixture"](pem+pem)
        with patch.dict(M["root_fixture"].__globals__,{"CA_PUBLIC_SHA":M["sha"](pem+pem),
                                                      "PUBLIC_ROOT":M["sha"](data)}):
            with self.assertRaises(ValueError):
                M["root_fixture"](pem+pem)

    def test_private_original_harness_header_and_selected_suite(self):
        prefix=Path("/private/proof/brew")
        prefix_bytes=os.fsencode(prefix)
        config=b"\n".join([b"2026-12-16",b"",b"perl",b"./Configure",
                           b"--prefix="+prefix_bytes+b"/Cellar/openssl@3/3.5.10",
                           b"--openssldir="+prefix_bytes+b"/etc/openssl@3",b"--libdir=lib",
                           b"no-ssl3",b"no-ssl3-method",b"no-zlib",
                           b"darwin64-arm64-cc",b"enable-ec_nistp_64_gcc_128",b"",b"configured\n"])
        hdr=b"2026-12-16\n\nmake\nHARNESS_JOBS=3\ntest\nTESTS=-test_afalg -test_quic_tserver\n\n"
        canary=b"20-test_app_s_client.t ...... ok\n82-test_ocsp_cert_chain.t .... ok\n"
        summary=canary+b"All tests successful.\nFiles=237, Tests=3100, 10 wallclock secs\nResult: PASS\n"
        M["verify_original_logs"](config,hdr+summary,prefix)
        for bad in (hdr.replace(b"-test_quic_tserver",b"-test_all"),hdr.replace(b"HARNESS_JOBS=3",b"SKIP_TESTS=1")):
            with self.assertRaises(ValueError):
                M["verify_original_logs"](config,bad+summary,prefix)
        with self.assertRaises(ValueError):
            M["verify_original_logs"](config,hdr+summary.replace(b"237",b"2"),prefix)
        with self.assertRaises(ValueError):
            M["verify_original_logs"](config,hdr+summary.replace(b"PASS",b"FAIL"),prefix)
        skipped=summary.replace(b"...... ok",b"...... skipped: needs IPv4")
        with self.assertRaises(ValueError):
            M["verify_original_logs"](config,hdr+skipped,prefix)
        self.assertEqual(M["classify_harness_refusal"](hdr+skipped),"original-suite-loopback-canary-skipped")
        self.assertEqual(M["classify_harness_refusal"](hdr+
            b"Bail out! failed to create local Sieve listener: Operation not permitted\n"),
            "original-suite-explicit-loopback-denial")
        self.assertEqual(M["classify_harness_refusal"](hdr+summary.replace(canary,b"")),
            "original-suite-loopback-canary-not-proven")
        self.assertEqual(M["classify_harness_refusal"](b"failed to create local Sieve listener: Operation not permitted\n"),
            "no-exact-original-upstream-test-log")
        with self.assertRaises(ValueError):
            M["verify_original_logs"](config.replace(b"darwin64-arm64-cc",b"darwin64-x86_64-cc"),hdr+summary,prefix)

    def test_private_linkage_own_opt_vs_ambient_or_escape(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d).resolve()
            keg=p/M["KEG"]
            lib=keg/"lib/libcrypto.3.dylib"
            lib.parent.mkdir(parents=True)
            lib.write_bytes(b"\xcf\xfa\xed\xfe")
            img=keg/"bin/openssl"
            img.parent.mkdir()
            opt=p/"opt/openssl@3"
            opt.parent.mkdir()
            opt.symlink_to(keg)
            cls=M["classify_reference"]
            self.assertEqual(cls(os.fsencode(opt/"lib/libcrypto.3.dylib"),img,keg,opt),"pinned-private-self")
            self.assertEqual(cls(b"@loader_path/../lib/libcrypto.3.dylib",img,keg,opt),"pinned-private-self")
            self.assertEqual(cls(b"/usr/lib/libSystem.B.dylib",img,keg,opt),"system")
            for bad in (b"/opt/homebrew/opt/openssl@3/lib/libcrypto.3.dylib",b"@rpath/libcrypto.3.dylib",
                        b"@loader_path/../../../../lib/libcrypto.3.dylib"):
                with self.assertRaises(ValueError):
                    cls(bad,img,keg,opt)


if __name__=="__main__":
    unittest.main()
