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

def option(*args,count=None,after=b""):
    raw=b"".join(x+b"\0" for x in args)+after
    size=(12+len(raw)+7)&~7
    return struct.pack("<III",0x2d,size,len(args) if count is None else count)+raw.ljust(size-12,b"\0")

def macho(cpu=ARM64,minimum=MIN_12,platform=1,build_command=True,options=()):
    build=struct.pack("<6I",0x32,24,platform,minimum,0xf0000,0) if build_command else b""
    build+=b"".join(options)
    names=b"\0_required\0_optional\0_tentative\0"
    symoff=32+len(build)+24
    syms=(struct.pack("<IBBHQ",1,1,0,0,0)+struct.pack("<IBBHQ",11,1,0,64,0)
          +struct.pack("<IBBHQ",21,1,0,0,18))
    symtab=struct.pack("<6I",2,24,symoff,3,symoff+len(syms),len(names))
    return (struct.pack("<8I",0xfeedfacf,cpu,0,1,1+int(build_command)+len(options),len(build)+len(symtab),0,0)
            +build+symtab+syms+names)

class ArchiveTest(unittest.TestCase):
    def test_arm64_autolink_requests_do_not_imply_provider_resolution(self):
        # The undefined names do not mention these libraries/frameworks.
        data=AR+ar_member(b"autolink.o/",macho(options=(
            option(b"-lfixture"),option(b"-needed-lsecondary"),
            option(b"-framework",b"Foundation"),option(b"-needed_framework",b"CoreFoundation"))))
        r=audit(data)
        self.assertEqual((r["status"],r["member_screen"]),("unverified","partial"))
        entry=r["screened"][0]
        self.assertTrue(any("unresolved until final link" in reason for reason in entry["unverified_reasons"]))
        self.assertEqual(entry["weak_undefined"],["_optional"])
        self.assertEqual(entry["mandatory_undefined"],["_required"])
        self.assertEqual(entry["autolink_requests"],[
            {"kind":"library","name":"fixture","needed_flag":False},
            {"kind":"library","name":"secondary","needed_flag":True},
            {"kind":"framework","name":"Foundation","needed_flag":False},
            {"kind":"framework","name":"CoreFoundation","needed_flag":True}])

    def test_malformed_or_unknown_autolink_options_do_not_pass_member_screen(self):
        for bad in (option(b"-lfixture",count=2),option(b"-lfixture",after=b"q")):
            r=audit(AR+ar_member(b"autolink.o/",macho(options=(bad,))))
            self.assertEqual((r["status"],r["member_screen"]),("fail","incompatible"))
            self.assertIn("LC_LINKER_OPTION",r["failures"][0]["reason"])
        unknown=option(b"-unmodeled-option")
        r=audit(AR+ar_member(b"autolink.o/",macho(options=(option(b"-lfixture"),unknown))))
        self.assertEqual((r["status"],r["member_screen"]),("unverified","partial"))
        self.assertEqual(r["screened"][0]["autolink_requests"],
                         [{"kind":"library","name":"fixture","needed_flag":False}])
        self.assertNotIn("unmodeled-option",str(r))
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


FAT32_MAGIC=b"\xca\xfe\xba\xbe"
FAT64_MAGIC=b"\xca\xfe\xba\xbf"
X64=0x01000007
def universal(pairs,wide=False):
    stride=32 if wide else 20
    blob=bytearray((FAT64_MAGIC if wide else FAT32_MAGIC)+struct.pack(">I",len(pairs))+b"\0"*(stride*len(pairs)))
    for i,(cpu,sub,payload) in enumerate(pairs):
        while len(blob)%8:
            blob.append(0)
        offset=len(blob)
        fields=[cpu,sub,offset,len(payload),3]
        if wide:
            fields.append(0)
        struct.pack_into(">IIQQII" if wide else ">5I",blob,8+stride*i,*fields)
        blob.extend(payload)
    return bytes(blob)

def arm_ar(**options):
    return AR+ar_member(b"part.o/",macho(**options))

class UniversalArchiveTest(unittest.TestCase):
    def test_fat32_and_fat64_arm64_archive_preserve_metadata_with_x86_sibling(self):
        for wide in (False,True):
            blob=universal([(X64,3,arm_ar(cpu=X64)),(ARM64,0,arm_ar())],wide=wide)
            r=audit(blob)
            self.assertEqual((r["status"],r["member_screen"]),("unverified","passed"))
            self.assertEqual(r["archive_container"],"FAT64" if wide else "FAT32")
            self.assertEqual(r["screened"][0]["slice_index"],1)
            self.assertEqual(r["screened"][0]["declared_target"],MIN_12)
            self.assertEqual(r["screened"][0]["mandatory_undefined"],["_required"])
            self.assertIn("outside ordinary ARM64",r["slices"][0]["member_screen"])

    def test_fat_target_too_new_or_wrong_cpu_fails(self):
        for bad in (arm_ar(minimum=0xd0000),arm_ar(cpu=X64),arm_ar(platform=2)):
            blob=universal([(X64,3,arm_ar(cpu=X64)),(ARM64,0,bad)])
            r=audit(blob)
            self.assertEqual(r["status"],"fail")
            self.assertEqual(r["failures"][0]["slice_index"],1)

    def test_missing_arm64_or_arm64e_only_stays_unverified(self):
        for cpu,sub in ((X64,3),(ARM64,2)):
            r=audit(universal([(cpu,sub,arm_ar(cpu=cpu))]))
            self.assertEqual((r["status"],r["member_screen"]),("unverified","partial"))
            self.assertIn("no ordinary ARM64",r["unscreened"][0]["reason"])

    def test_overlap_or_truncated_sibling_is_not_ignored(self):
        blob=bytearray(universal([(ARM64,0,arm_ar()),(X64,3,arm_ar(cpu=X64))]))
        first,=struct.unpack_from(">I",blob,16)
        truncated=audit(bytes(blob[:-1]))
        self.assertEqual(truncated["status"],"fail")
        struct.pack_into(">I",blob,36,first)
        r=audit(blob)
        self.assertIn("overlapping universal slices",r["failures"][0]["reason"])

    def test_arch_table_align_padding_and_reserved_errors(self):
        good=universal([(ARM64,0,arm_ar())])
        for bad,msg in (
            (good[:10],"truncated"),
            (good[:24]+struct.pack(">I",64)+good[28:],"alignment"),
            (good[:16]+struct.pack(">I",16)+good[20:],"overlaps tables"),
        ):
            self.assertIn(msg,audit(bad)["failures"][0]["reason"])
        wide=bytearray(universal([(ARM64,0,arm_ar())],wide=True))
        struct.pack_into(">I",wide,36,1)
        self.assertIn("reserved",audit(wide)["failures"][0]["reason"])

    def test_duplicate_headers_are_rejected(self):
        r=audit(universal([(ARM64,0,arm_ar()),(ARM64,0,arm_ar())]))
        self.assertIn("duplicate universal architecture",r["failures"][0]["reason"])

    def test_nested_fat_slice_and_fat_member_keep_coverage_partial(self):
        inner=universal([(ARM64,0,arm_ar())])
        outer=universal([(ARM64,0,inner)])
        self.assertIn("nested universal slice",audit(outer)["unscreened"][0]["reason"])
        ar=AR+ar_member(b"embedded.o/",inner)
        self.assertIn("nested universal object",audit(ar)["unscreened"][0]["reason"])
        corrupt=universal([(ARM64,0,inner[:-1])])
        self.assertEqual(audit(corrupt)["status"],"fail")

    def test_swapped_wrapper_and_mixed_arm_subtypes_never_guess(self):
        good=universal([(ARM64,0,arm_ar()),(ARM64,1,arm_ar())])
        r=audit(good)
        self.assertEqual(len(r["screened"]),2)
        self.assertIn("loader selection",r["unscreened"][0]["reason"])
        swapped=b"\xbe\xba\xfe\xca"+good[4:]
        self.assertEqual(audit(swapped)["status"],"unverified")



    def test_cli_does_not_claim_full_abi_for_a_good_universal_archive(self):
        from contextlib import redirect_stdout
        from io import BytesIO, StringIO
        from unittest.mock import patch
        import sys
        run_main=_module["main"]
        input=universal([(ARM64,0,arm_ar())])
        out=StringIO()
        with patch.object(sys,"argv",["check-monterey-archive.py","fixture.a"]), \
             patch.object(Path,"open",return_value=BytesIO(input)),redirect_stdout(out):
            self.assertEqual(run_main(),2)
        self.assertIn('"status": "unverified"',out.getvalue())


if __name__ == '__main__':
    unittest.main()
