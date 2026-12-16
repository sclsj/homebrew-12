import struct
import unittest
from pathlib import Path
from runpy import run_path

_module = run_path(str(Path(__file__).resolve().parents[1] / 'scripts/check-monterey-archive.py'))
audit, AR, THIN, ARM64, MIN_12 = [_module[k] for k in ('audit','AR','THIN','ARM64','MIN_12')]


import unittest

def ar_member(name,content,pad=b"\n"):
    h=name.ljust(16,b" ")+b"0".ljust(12)+b"0".ljust(6)+b"0".ljust(6)
    h+=b"100644".ljust(8)+str(len(content)).encode().ljust(10)+b"\x60\n"
    return h+content+(pad if len(content)%2 else b"")

def macho(cpu=ARM64,minimum=MIN_12,platform=1,build_command=True):
    build=struct.pack("<6I",0x32,24,platform,minimum,0xf0000,0) if build_command else b""
    names=b"\0_required\0_optional\0_tentative\0"
    symoff=32+len(build)+24
    syms=(struct.pack("<IBBHQ",1,1,0,0,0)+struct.pack("<IBBHQ",11,1,0,64,0)
          +struct.pack("<IBBHQ",21,1,0,0,18))
    symtab=struct.pack("<6I",2,24,symoff,3,symoff+len(syms),len(names))
    return (struct.pack("<8I",0xfeedfacf,cpu,0,1,1+bool(build),len(build)+len(symtab),0,0)
            +build+symtab+syms+names)

class ArchiveTest(unittest.TestCase):
    def test_arm64_object_screens_but_remains_unverified(self):
        r=audit(AR+ar_member(b"known.o/",macho()))
        self.assertEqual((r["status"],r["member_screen"]),("unverified","passed"))
        self.assertEqual(r["screened"][0]["mandatory_undefined"],["_required"])
        self.assertEqual(r["screened"][0]["weak_undefined"],["_optional"])

    def test_bsd_long_path_and_symbol_index(self):
        name=b"long-source-name.o\0\0"
        r=audit(AR+ar_member(b"__.SYMDEF",b"abc")
                  +ar_member(b"#1/"+str(len(name)).encode(),name+macho()))
        self.assertEqual(r["screened"][0]["member"],"long-source-name.o")

    def test_gnu_long_path_and_symbol_index(self):
        names=b"long-source-name.o/\n\n"
        r=audit(AR+ar_member(b"/",b"1234")+ar_member(b"//",names)+ar_member(b"/0",macho()))
        self.assertEqual(r["screened"][0]["member"],"long-source-name.o")
        r=audit(AR+ar_member(b"//",names)+ar_member(b"/2",macho()))
        self.assertIn("entry boundary",r["failures"][0]["reason"])

    def test_rejects_x86_new_target_and_other_platform(self):
        for x in (macho(cpu=0x01000007),macho(minimum=0xd0000),macho(platform=2)):
            self.assertEqual(audit(AR+ar_member(b"bad.o/",x))["status"],"fail")

    def test_absent_min_and_bitcode_are_partial(self):
        self.assertEqual(audit(AR+ar_member(b"a.o/",macho(build_command=False)))["member_screen"],"partial")
        self.assertEqual(audit(AR+ar_member(b"lto.o/",b"BC\xc0\xde"))["member_screen"],"partial")

    def test_archive_fails_if_later_member_bad(self):
        r=audit(AR+ar_member(b"ok.o/",macho())+ar_member(b"bad.o/",b"\x7fELF"))
        self.assertEqual(r["status"],"fail")
        self.assertEqual(len(r["screened"]),1)
        self.assertEqual(r["failures"][0]["index"],1)

    def test_truncation_and_padding(self):
        self.assertEqual(audit(AR+ar_member(b"a.o/",macho())[:-4])["status"],"fail")
        self.assertEqual(audit(AR+ar_member(b"/",b"odd",b"x"))["status"],"fail")

    def test_thin_does_not_resolve_members(self):
        r=audit(THIN+ar_member(b"/etc/passwd",macho()))
        self.assertEqual(r["status"],"unverified")
        self.assertFalse(r["screened"])
        self.assertIn("outside",r["unscreened"][0]["reason"])

    def test_malformed_symtab_range(self):
        b=bytearray(macho())
        struct.pack_into("<I",b,32+24+8,0x7fffffff)
        self.assertEqual(audit(AR+ar_member(b"a.o/",b))["status"],"fail")

    def test_mach_o_dylib_in_archive_rejected(self):
        b=bytearray(macho())
        struct.pack_into("<I",b,12,6)
        self.assertEqual(audit(AR+ar_member(b"lib.dylib/",b))["status"],"fail")

if __name__ == '__main__':
    unittest.main()
