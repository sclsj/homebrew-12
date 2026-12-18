#!/usr/bin/env python3
from contextlib import redirect_stderr, redirect_stdout
import gzip
import importlib.util
import io
import json
from pathlib import Path
import tarfile
import unittest
from unittest.mock import patch

sp=importlib.util.spec_from_file_location("entr_named",Path(__file__).resolve().parents[1]/"scripts/prove-entr-named-legacy-candidate.py")
g=importlib.util.module_from_spec(sp)
sp.loader.exec_module(g)

def j(v):
    return json.dumps(v).encode()

def pack(root, paths):
    buf=io.BytesIO()
    with tarfile.open(fileobj=buf,mode="w") as t:
        for n,d in paths.items():
            m=tarfile.TarInfo(root+"/"+n)
            m.size=len(d)
            t.addfile(m,io.BytesIO(d))
    return gzip.compress(buf.getvalue())

def samples():
    public={"LICENSE":b"ISC fixture\n","README.md":b"upstream readme\n","entr.1":b"upstream manual\n"}
    src=pack("entr-5.9",public)
    r=b"class Entr < Formula\n  bottle do\n    sha256 arm64_example: \"0\"\n  end\nend\n"
    embedded=b"class Entr < Formula\nend\n"
    binary=b"\xcf\xfa\xed\xfe\x0c\x00\x00\x01"+b"fixture; standard gate checks real executable"
    sbom={"SPDXID":"SPDXRef-DOCUMENT","name":"SBOM-SPDX-entr-5.9","packages":[
        {"SPDXID":"SPDXRef-Archive-entr-src","licenseConcluded":"ISC","downloadLocation":g.SOURCE_URL,
         "checksums":[{"algorithm":"SHA256","checksumValue":g.sha(src)}]}]}
    files={"bin/entr":binary,"LICENSE":public["LICENSE"],"README.md":public["README.md"],".brew/entr.rb":embedded,
           "share/man/man1/entr.1.gz":gzip.compress(public["entr.1"]),
           "INSTALL_RECEIPT.json":j({"runtime_dependencies":[],"poured_from_bottle":False}),"sbom.spdx.json":j(sbom)}
    return public,src,r,binary,files

class EntrNamed(unittest.TestCase):
    def payload(self, change=None):
        public,src,r,binary,files=samples()
        if change:
            files=change(files)
        with patch.object(g,"SOURCE",g.sha(src)),patch.object(g,"SOURCE_SIZE",len(src)), \
             patch.object(g,"NOTICE",g.sha(public["LICENSE"])),patch.object(g,"NOTICE_SIZE",len(public["LICENSE"])), \
             patch.object(g,"RECIPE_SHA",g.sha(r)):
            return g.public_payload(pack("entr/5.9",files),src,r,binary)

    def test_only_redistributable_public_package_members(self):
        self.assertEqual(self.payload(),g.sha(samples()[3]))
        for extra in ("private.log","SDK/usr/lib/libSystem.dylib","token","bin/other"):
            with self.subTest(extra=extra),self.assertRaisesRegex(ValueError,"unlisted-or-missing"):
                self.payload(lambda f:f|{extra:b"unapproved"})
        for file, contents, reason in (("README.md",b"private log","not-upstream-public"),
                                        ("share/man/man1/entr.1.gz",gzip.compress(b"altered"),"manpage"),
                                        ("bin/entr",b"\xcf\xfa\xed\xfe\x0c\x00\x00\x01replaced","audited-arm64"),
                                        (".brew/entr.rb",b"modified formula","embedded-source-recipe")):
            with self.subTest(file=file), self.assertRaisesRegex(ValueError,reason):
                self.payload(lambda f:f|{file:contents})
        with self.assertRaisesRegex(ValueError,"credential-pattern"):
            self.payload(lambda f:f|{"INSTALL_RECEIPT.json":j({"runtime_dependencies":[],"poured_from_bottle":False,
                                                              "extra":"-----BEGIN PRIVATE KEY-----"})})

    def test_legacy_named_selection_get_receipt_and_identical_bytes(self):
        bottle,binary,loop=b"same real bottle placeholder",b"same entr executable",b"transport-only fixture recipe"
        dig=g.sha(bottle)
        proof={"bottle_sha256":dig,"binary_sha256":g.sha(binary),"loopback_recipe_sha256":g.sha(loop),
               "cellar":"any_skip_relocation"}
        info={"casks":[],"formulae":[{"name":"entr","license":"ISC","versions":{"stable":"5.9"},
            "dependencies":[],"recommended_dependencies":[],"build_dependencies":[],"bottle":{"stable":{
             "root_url":g.LOOPBACK,"files":{"arm64_monterey":{
               "url":g.LOOPBACK+"/"+g.FILENAME,"sha256":dig,"cellar":":any_skip_relocation"}}}}}]}
        passed={"info":info,"receipt":{"poured_from_bottle":True,"runtime_dependencies":[]},"loopback_recipe":loop,
                "served":bottle,"cache_bottle":bottle,"binary":binary,
                "http_log":f'127.0.0.1 - - "GET /{g.FILENAME} HTTP/1.1" 200 -\n'.encode(),
                "test_log":b"==> Testing entr\n"}
        g.verify_named(passed,proof)
        colored=b"noise\r\n\x1b[32m==>\x1b[0m \x1b[1mTesting entr\x1b[0m\n"
        g.verify_named(passed|{"test_log":colored},proof)
        for invalid in (
            b"prefix \x1b[1mTesting entr\x1b[0m",
            b"==> \x1b[1mTesting entr\x1b[0m suffix",
            b"==> Testing entr-other",
            b"==> Testing\tentr",
            b"==> Te\x1b[1msting entr",
            b"==> Testing entr\x1b[?25l",
            b"==> Testing entr\x00",
            b"==> Testing \x1b[1mhomebrew/core/ent\x1b[0m",
            b"==> Testing entr\n" + b"x"*1_000_000,
        ):
            with self.subTest(test_log=invalid[:100]),self.assertRaisesRegex(ValueError,"legacy-test-not-observed"):
                g.verify_named(passed|{"test_log":invalid},proof)
        for delta,reason in (
            ({"cache_bottle":b"other byte"},"cache-bottle-bytes-differ"),
            ({"receipt":{"poured_from_bottle":False,"runtime_dependencies":[]}},"not-an-ordinary"),
            ({"http_log":f'"HEAD /{g.FILENAME} HTTP/1.1" 200'.encode()},"missing-exact-loopback-get"),
            ({"test_log":b"Testing another\n"},"legacy-test-not-observed"),
            ({"binary":b"other executable"},"poured-legacy-binary-differs"),
        ):
            with self.subTest(reason=reason),self.assertRaisesRegex(ValueError,reason):
                g.verify_named(passed|delta,proof)
        info["formulae"][0]["bottle"]["stable"]["files"]["all"]={}
        with self.assertRaisesRegex(ValueError,"bottle-selector"):
            g.verify_named(passed,proof)

    def test_native_loopback_denial_binds_exact_fresh_rendered_recipe(self):
        pin="a"*64
        prepared={"loopback_recipe_sha256":pin}
        denied=b"ENTR_NATIVE_LOOPBACK_PERMISSION_DENIED\r\n"
        complete=f"ENTR_NATIVE_NETWORK_CANARY_COMPLETE {pin}\n".encode()
        g.verify_native_test_proof(denied+complete,prepared)
        for bad in (denied,complete,denied+denied+complete,
                    denied+complete.replace(b"a"*64,b"b"*64),
                    denied+complete+b"ENTR_NATIVE_NETWORK_FAIL=control-loopback-network-permitted\n"):
            with self.subTest(log=bad),self.assertRaisesRegex(ValueError,"denial-or-exact"):
                g.verify_native_test_proof(bad,prepared)

    def test_pretest_requires_fresh_pour_checks_without_using_test_log(self):
        prepared={"loopback_recipe_sha256":"a"*64}
        inputs={"receipt":{"poured_from_bottle":True}}
        spec=object()
        with patch.object(g,"checked_named_inputs",return_value=({},None,prepared,inputs)) as fresh:
            with patch.object(g,"verify_named_pour") as pour:
                self.assertEqual(g.pretest(spec),{"status":"fresh-named-legacy-pour-admitted-for-original-test-only",
                                                "loopback_recipe_sha256":"a"*64})
                fresh.assert_called_once_with(spec)
                pour.assert_called_once_with(inputs,prepared)
            with patch.object(g,"verify_named_pour",side_effect=ValueError("wrong freshly poured bottle")):
                with self.assertRaisesRegex(ValueError,"freshly poured bottle"):
                    g.pretest(spec)

    def test_final_refusal_classifies_native_and_test_reads_separately(self):
        private=ValueError("private path /Users/runner/secret and complete error")
        for stage,error,expected in (
            ("candidate-inputs",private,"candidate-input-refused"),
            ("candidate-inputs",ValueError("fresh-candidate-changed-before-proof"),"prepared-candidate-drift"),
            ("native-log",private,"native-control-log-unavailable"),
            ("native-binding",private,"native-control-binding-refused"),
            ("formula-log",private,"original-formula-log-unavailable"),
            ("named-proof",ValueError("ordinary-original-legacy-test-not-observed"),"original-test-marker-absent"),
            ("named-proof",private,"named-pour-recheck-refused"),
            ("retain-output",private,"candidate-output-refused"),
            ("unknown",private,"final-helper-unclassified"),
        ):
            with self.subTest(stage=stage):
                self.assertEqual(g.final_refusal(stage,error),expected)

    def test_complete_cli_fails_and_never_emits_raw_exceptions(self):
        args=["gate","complete","--run-id","99"]
        for n in ("layout","result","prepared","cache","info","receipt","loopback-recipe","served",
                  "legacy-binary","http-log","test-log","native-network-proof","retain"):
            args+=["--"+n,"/synthetic-fixture"]
        def refuse(_args,stage,test_log_observed=None):
            stage("formula-log")
            raise OSError("secret actual location or raw contents")
        stderr,stdout=io.StringIO(),io.StringIO()
        with patch("sys.argv",args),patch.object(g,"complete",side_effect=refuse),redirect_stderr(stderr),redirect_stdout(stdout):
            with self.assertRaises(SystemExit) as denied:
                g.main()
        self.assertEqual(denied.exception.code,1)
        self.assertEqual(stderr.getvalue(),"entr-final-refusal=original-formula-log-unavailable\n")
        self.assertEqual(stdout.getvalue(),"")

    def test_log_format_labels_remain_only_diagnostic(self):
        raw=b"\x1b[32m==>\x1b[0m \x1b[1mTesting entr\x1b[0m\n"
        import re
        self.assertIsNone(re.search(rb"\bTesting (?:homebrew/core/)?entr\b",raw))
        for evidence, label in (
            (raw,"bounded:ansi-wrapped:lf"),
            (b"==> Testing homebrew/core/entr\r\n","bounded:exact:crlf"),
            (b"==> Tes\x1b[1mting entr\r","bounded:ansi-interleaved:cr"),
            (b"[notice] ==> Testing entr","bounded:prefixed:unterminated"),
            (b"==> Testing\tentr\n","bounded:space-variant:lf"),
            (b"private path /Users/foo\r\n==> Testing entr","bounded:exact:crlf-partial"),
            (b"Testing entropic\r", "bounded:other-testing:cr"),
            (b"none now\r\nprivate later\n","bounded:no-match:mixed"),
            (b"\x1b[?25l","bounded:opaque-control:unterminated"),
            (b"\x00","bounded:opaque-control:unterminated"),
            (b"", "empty:unassessed:unassessed"),
            (b"x"*1000001,"oversize:unassessed:unassessed"),
        ):
            with self.subTest(label=label):
                self.assertEqual(g.test_marker_format(evidence),label)

    def test_exact_refusal_only_emits_the_fixed_shape_of_the_observed_bytes(self):
        args=["gate","complete","--run-id","99"]
        for n in ("layout","result","prepared","cache","info","receipt","loopback-recipe","served",
                  "legacy-binary","http-log","test-log","native-network-proof","retain"):
            args+=["--"+n,"/synthetic-fixture"]
        def refuse(_args,stage,test_log_observed):
            stage("formula-log")
            test_log_observed(b"private /hidden/path\n==> \x1b[1mTesting entr\x1b[0m\n")
            stage("named-proof")
            raise ValueError("ordinary-original-legacy-test-not-observed")
        stderr,stdout=io.StringIO(),io.StringIO()
        with patch("sys.argv",args),patch.object(g,"complete",side_effect=refuse),redirect_stderr(stderr),redirect_stdout(stdout):
            with self.assertRaises(SystemExit) as denied:
                g.main()
        self.assertEqual(denied.exception.code,1)
        self.assertEqual(stderr.getvalue(),"entr-final-refusal=original-test-marker-absent\nentr-test-format=bounded:ansi-wrapped:lf\n")
        self.assertEqual(stdout.getvalue(),"")

if __name__=="__main__":
    unittest.main(verbosity=2)
