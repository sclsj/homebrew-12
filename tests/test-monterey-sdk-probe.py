import json
import tempfile
import hashlib
import importlib.util
import struct
import sys
from pathlib import Path

p=Path(__file__).resolve().parents[1] / "scripts/probe-monterey-sdk.py"
spec=importlib.util.spec_from_file_location("sdk_probe",p)
sdk_probe=importlib.util.module_from_spec(spec)
spec.loader.exec_module(sdk_probe)
from_probe=("verify_diagnostics","output_metadata","verify_link","SDK_SOURCE","POSITIVE","NEGATIVE","Unsupported","sdk_witnesses")
globals().update({k:getattr(sdk_probe,k) for k in from_probe})

import io
import unittest
from types import SimpleNamespace
from unittest.mock import patch

def result(rc=0,out="",err=""):
    return SimpleNamespace(returncode=rc,stdout=out,stderr=err)

def exe(sdk=0x000c0300,minimum=0x000c0000,cpu=0x0100000c):
    build=struct.pack("<6I",0x32,24,1,minimum,sdk,0)
    name=b"/usr/lib/libSystem.B.dylib\0"
    length=(24+len(name)+7)&~7
    dep=struct.pack("<6I",0xc,length,24,0,0,0)+name.ljust(length-24,b"\0")
    return struct.pack("<8I",0xfeedfacf,cpu,0,2,2,len(build+dep),0,0)+build+dep

class SDKProbeTest(unittest.TestCase):
    def test_guarded_and_unguarded_compiler_probes(self):
        seen=[]
        def run(compiler,args,source=None):
            if args==["--version"]:
                return result(out="Apple clang version 17.0.0\n")
            self.assertIn("-Werror=unguarded-availability",args)
            self.assertIn("arm64-apple-macos12.0",args)
            seen.append(source)
            return (result() if "__builtin_available" in source else
                    result(rc=1,err="'fixture_after_monterey' only available in macOS 13.0 [-Werror,-Wunguarded-availability-new]"))
        out=verify_diagnostics("/fake/clang",run)
        self.assertTrue(out["unguarded_fixture_rejected"])
        self.assertEqual(seen,[POSITIVE,NEGATIVE])

    def test_arbitrary_negative_compile_failure_not_credited(self):
        answers=iter([result(out="Apple clang version 17.0.0"),result(),result(rc=1,err="unknown option")])
        with self.assertRaisesRegex(ValueError,"specifically"):
            verify_diagnostics("/fake/clang",lambda *x:next(answers))

    def test_non_apple_compiler_is_not_claimed(self):
        with self.assertRaises(Unsupported):
            verify_diagnostics("clang",lambda *x:result(out="clang version 19.0.0"))

    def test_probe_file_must_carry_exact_metadata(self):
        self.assertEqual(output_metadata(exe()),((1,0x000c0000,0x000c0300),["/usr/lib/libSystem.B.dylib"]))
        with self.assertRaisesRegex(ValueError,"thin ARM64"):
            output_metadata(exe(cpu=0x01000007))
        with self.assertRaises(ValueError):
            output_metadata(exe()[:-1])

    def test_link_trace_and_locked_sdk_version_both_required(self):
        class Output:
            def __init__(self,blob): self.blob=blob
            def is_file(self): return True
            def stat(self): return SimpleNamespace(st_size=len(self.blob))
            def read_bytes(self): return self.blob
            def __str__(self): return "/output/fixture"
        root=Path("/sdk")
        expected=(12,3,0)
        def run(compiler,argv,source=None):
            self.assertIn("-isysroot",argv)
            self.assertIn("/sdk",argv)
            self.assertIs(source,SDK_SOURCE)
            return result(err=". /sdk/usr/include/Availability.h\n")
        with patch.object(Path,"resolve",lambda self,**k:self):
            self.assertTrue(verify_link("clang",root,expected,Output(exe()),run)["linked_libsystem"])
            with self.assertRaisesRegex(ValueError,"LC_BUILD_VERSION"):
                verify_link("clang",root,expected,Output(exe(sdk=0x000f0000)),run)
            with self.assertRaisesRegex(ValueError,"header trace"):
                verify_link("clang",root,expected,Output(exe()),lambda *x:result())

    def test_witness_version_provenance_and_digest(self):
        root=Path("/sdk")
        settings=json.dumps({"Version":"12.3","CanonicalName":"macosx12.3"}).encode()
        files={"SDKSettings.json":settings,"usr/include/Availability.h":b"#define fixture 1",
               "usr/lib/libSystem.tbd":b"this is a test stub"}
        lock={"schema":1,"authorization":"authorized-local-apple-sdk","sdk_version":"12.3",
              "witnesses":{k:hashlib.sha256(v).hexdigest() for k,v in files.items()}}
        def rel(q): return q.relative_to(root).as_posix()
        with patch.object(Path,"exists",lambda q:rel(q) in files), \
             patch.object(Path,"is_symlink",lambda q:False), \
             patch.object(Path,"read_bytes",lambda q:files[rel(q)]), \
             patch.object(sdk_probe,"strict_witness",lambda r,n:r/n), \
             patch.object(sdk_probe,"digest_file",lambda q:hashlib.sha256(files[rel(q)]).hexdigest()):
            self.assertEqual(sdk_witnesses(root,lock)[0],(12,3,0))
            wrong=dict(lock,sdk_version="15.0")
            with self.assertRaises(Unsupported):
                sdk_witnesses(root,wrong)
            files["usr/lib/libSystem.tbd"]+=b"changed"
            with self.assertRaisesRegex(ValueError,"witness hash mismatch"):
                sdk_witnesses(root,lock)


if __name__ == "__main__":
    unittest.main()
