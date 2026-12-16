#!/usr/bin/env python3
import importlib.util
from pathlib import Path
import struct
import types
from unittest.mock import patch
import unittest

spec=importlib.util.spec_from_file_location("main_probe",Path(__file__).resolve().parents[1]/"scripts/probe-libedit-main-exec.py")
gate=importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)
F=str(gate.FRAMEWORK)
A=str(gate.APP)
L=gate.FRAMEWORK.parent/"bin/python3"
UUID=bytes.fromhex("abcdef0123456789abcdef0123456789")
CMD=struct.pack("<2I",0x1b,24)+UUID


class MainExec(unittest.TestCase):
    def test_exact_ns_path_and_main_index_and_unique_address(self):
        self.assertEqual(A,
            "/Applications/Xcode_16.4.app/Contents/Developer/Library/Frameworks/"
            "Python3.framework/Versions/3.9/Resources/Python.app/Contents/MacOS/Python")
        rejected=str(gate.APP.with_name("Python3"))
        rows=((A,0x1000),(F,0x2000))
        self.assertEqual(gate.bind_rows(rows,A,L),0x1000)
        for fixture,path,label in (
            (rows,A+"-alias","main-nsget-path-not-exact"),
            (rows,rejected,"main-nsget-path-not-exact"),
            (((rejected,0x1000),(F,0x2000)),A,"main-dyld-index-address-not-exact"),
            (rows[::-1],A,"main-dyld-index-address-not-exact"),
            (rows+((A,0x3000),),A,"main-dyld-index-address-not-exact"),
            (rows+((str(L),0x3000),),A,"main-dyld-index-address-not-exact"),
            (rows+((str(L)+"-other",0x1000),),A,"main-dyld-index-address-not-exact"),
            (((A,0x1000),),A,"main-dyld-framework-not-exact"),
        ):
            with self.subTest(path=path,label=label), self.assertRaisesRegex(gate.Refused,label):
                gate.bind_rows(fixture,path,L)

    def test_missing_or_symlinked_candidate_never_tries_the_legacy_guess(self):
        class HelperRefused(Exception):
            pass
        h=types.SimpleNamespace(Refused=HelperRefused,ordinary=lambda *_:self.fail("unexpected file read"))
        other=gate.APP.with_name("Python3")
        for resolved in (FileNotFoundError("opaque"),other):
            def resolve(path,*,strict):
                self.assertEqual(path,gate.APP)
                self.assertIs(strict,True)
                if isinstance(resolved,Exception):
                    raise resolved
                return resolved
            with self.subTest(resolved=resolved), patch.object(Path,"resolve",autospec=True,side_effect=resolve), \
                 patch.object(gate.os,"access") as access:
                with self.assertRaisesRegex(gate.Refused,"^main-app-file-not-exact$"):
                    gate.candidate_sample(h)
                access.assert_not_called()

    def test_signed_file_uuid_parse_is_exact_and_unique(self):
        rep=b"Load command 21\n     cmd LC_UUID\n cmdsize 24\n    uuid ABCDEF01-2345-6789-ABCD-EF0123456789\n"
        self.assertEqual(gate.disk_uuid(rep),UUID)
        for bad in (rep+rep,rep.replace(b"24",b"16"),rep.replace(b"ABCDEF01-2345-6789-ABCD-EF0123456789",
                                        b"00000000-0000-0000-0000-000000000000")):
            with self.assertRaisesRegex(gate.Refused,"main-app-arm-uuid-unproven"):
                gate.disk_uuid(bad)

    def test_live_header_is_arm64_mh_execute_and_uuid_unambiguous(self):
        def pk(kind=2,cpu=0x0100000c,n=1,area=24):
            return struct.pack("<8I",0xfeedfacf,cpu,0,kind,n,area,0,0)
        self.assertEqual(gate.live_uuid(pk(),lambda n:CMD),UUID)
        for hdr,b in ((pk(kind=6),CMD),(pk(cpu=0x01000007),CMD),
                      (pk(area=2*1024**2),CMD),(pk(n=2,area=48),CMD+CMD),
                      (pk(),CMD[:-1]),(pk(),CMD[:8]+bytes(16))):
            with self.assertRaisesRegex(gate.Refused,"main-loaded-uuid-not-exact"):
                gate.live_uuid(hdr,lambda n:b)

    def test_signature_failure_does_not_launch_candidate_or_launcher(self):
        class HelperRefused(Exception):
            pass
        def refuse(*_):
            raise HelperRefused("hidden value")
        h=types.SimpleNamespace(Refused=HelperRefused,require_apple_signature=refuse)
        with patch.object(gate,"qualify",return_value=(L,None)), \
             patch.object(gate,"candidate_sample",return_value=("a"*64,b"",())), \
             patch.object(gate.subprocess,"run") as launched:
            with self.assertRaisesRegex(gate.Refused,"^main-app-signature-not-apple$"):
                gate.run(None,h)
            launched.assert_not_called()


if __name__=="__main__":
    unittest.main(verbosity=2)
