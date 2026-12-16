from pathlib import Path
from runpy import run_path
import json
import struct
import unittest

M=run_path(str(Path(__file__).resolve().parents[1]/"scripts/check-official-ca-openssl3510-resolver.py"))


class ResolverTest(unittest.TestCase):
    def test_admit_arm64_and_apple_arm64e_but_not_x86(self):
        def thin(cpu,sub):
            return struct.pack("<8I",0xfeedfacf,cpu,sub,2,1,8,0,0)+b"\0"*8
        E=2|0x80000000
        aa=thin(M["ARM64"],0)
        ae=thin(M["ARM64"],E)
        x86=thin(M["X86_64"],3)
        self.assertEqual(M["native_slices"](aa,"arch"),{(M["ARM64"],0)})
        self.assertEqual(M["native_slices"](ae,"arch"),{(M["ARM64"],E)})
        header=struct.pack(">12I",0xcafebabe,2,M["ARM64"],E,48,40,3,M["X86_64"],3,88,40,3)
        self.assertEqual(M["native_slices"](header+ae+x86,"arch"),{(M["ARM64"],E),(M["X86_64"],3)})
        over=struct.pack(">12I",0xcafebabe,2,M["ARM64"],E,48,40,3,M["X86_64"],3,48,40,3)
        for nope in (over+ae+x86,x86,aa[:24]):
            with self.assertRaises(M["Refused"]):
                M["native_slices"](nope,"arch")

    def test_original_CA_only_closure(self):
        f={"name":"openssl@3","full_name":"openssl@3","tap":"homebrew/core","versions":{"stable":"3.5.10"},
           "revision":0,"keg_only":True,"dependencies":["ca-certificates"],"no_linkage_dependencies":["ca-certificates"],
           "urls":{"stable":{"url":M["SOURCE_URL"],"checksum":M["SOURCE"]}}}
        for n in ("build_dependencies","test_dependencies","optional_dependencies",
                  "recommended_dependencies","uses_from_macos","requirements","patches"):
            f[n]=[]
        result=lambda:json.dumps({"formulae":[f]}).encode()
        M["required_closure"](result())
        f["no_linkage_dependencies"]=[]
        with self.assertRaises(M["Refused"]):
            M["required_closure"](result())
        f["no_linkage_dependencies"]=["ca-certificates"]
        f["build_dependencies"]=["perl"]
        with self.assertRaises(M["Refused"]):
            M["required_closure"](result())

    def test_read_only_module_and_perl_requirements_fail_closed(self):
        for p in ("/opt/homebrew/bin/perl","/tmp/perl5.30","/usr/bin/perl/../perl"):
            with self.assertRaises(M["Refused"]) as exc:
                M["check_perl_bin"](p,"entry")
            self.assertEqual(exc.exception.code,"perl-entry-immutable-path")
        def outcome(arch=b"arm64",ver=b"5.30.3",mod=b"1.302204"):
            return b"\n".join([arch,ver,mod,b"one",b"two",b"three",b"four",b"RESOLVER-READY",b""])
        self.assertEqual(M["perl_observation"](outcome()),["one","two","three","four"])
        for data,reason in ((outcome(arch=b"x86_64"),"perl-native-process-output"),
                            (outcome(ver=b"5.8.0"),"perl-below-required-version"),
                            (outcome(mod=b"0.950"),"perl-test-more-version")):
            with self.assertRaises(M["Refused"]) as exc:
                M["perl_observation"](data)
            self.assertEqual(exc.exception.code,reason)


if __name__=="__main__":
    unittest.main()
