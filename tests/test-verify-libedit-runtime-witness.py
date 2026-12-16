#!/usr/bin/env python3
import importlib.util
import os
import struct
import tempfile
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location("w", Path(__file__).resolve().parents[1]/"scripts/verify-libedit-runtime-witness.py")
w=importlib.util.module_from_spec(spec)
spec.loader.exec_module(w)
D = "a1"*16


def macho(ids=(D,), cpu=w.ARM64, kind=w.DYLIB):
    body=b"".join(struct.pack("<2I", w.LC_UUID,24)+bytes.fromhex(v) for v in ids)
    return struct.pack("<8I",w.MACHO,cpu,0,kind,len(ids), len(body),0,0)+body


def protocol(addr,*images):
    a=[b"LIBEDIT-WITNESS-1",b"A\t"+str(addr).encode().hex().encode()]
    for bound, uid, p in images:
        a.append(f"I\t{bound}\t{uid}\t{str(p).encode().hex()}".encode())
    return b"\n".join(a)+b"\n"


class WitnessTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root=Path(self.tmp.name).resolve()
        self.member=root/"Cellar/libedit/20260512-3.1/lib/libedit.0.2.dylib"
        self.member.parent.mkdir(parents=True)
        self.member.write_bytes(macho())
        self.opt_root=root/"opt/libedit"
        self.opt_root.parent.mkdir()
        self.opt_root.symlink_to(self.member.parent.parent)
        self.opt=self.opt_root/"lib"
        self.alias=self.opt/"libedit.0.dylib"
        self.alias.symlink_to(self.member.name)
        self.stamp=w.same_stamp(self.member.stat())
        self.apple=(0,"b2"*16,w.APPLE)

    def verify(self, addr, *images):
        return w.verify_observation(protocol(addr, *images), self.member,self.opt,self.stamp,D)

    def test_exact_runtime_uuid_and_name_with_real_symlink(self):
        self.assertEqual(w.image_uuid(macho()), D)
        self.assertEqual(self.verify(self.alias,(1,D,self.member),self.apple),
                         "exact-same-process-el-init-and-system-ncurses-hosted-only")

    def test_bad_arch_invalid_header_and_duplicate_uuid(self):
        for data, reason in ((macho(cpu=7),"not-exact-arm64"), (macho(kind=2),"not-exact-arm64"),
                             (macho(ids=(D,D)),"uuid-invalid"),(macho()[:-1],"header-invalid"),
                             (macho(ids=("00"*16,)),"uuid-invalid")):
            with self.subTest(reason=reason), self.assertRaisesRegex(w.Refused,reason):
                w.image_uuid(data)

    def test_wrong_mapping_even_same_bytes_and_post_measure_replacement(self):
        self.alias.unlink()
        self.alias.write_bytes(self.member.read_bytes())
        with self.assertRaisesRegex(w.Refused,"not-pinned"):
            self.verify(self.alias,(1,D,self.member),self.apple)
        self.member.unlink()
        self.member.write_bytes(macho())
        with self.assertRaisesRegex(w.Refused,"file-changed"):
            self.verify(self.member,(1,D,self.member),self.apple)

    def test_no_uuid_or_foreign_fbase_and_conflicting_symbols(self):
        for row in ((1,"c3"*16,self.member),(1,"-",self.member)):
            with self.subTest(row=row), self.assertRaisesRegex(w.Refused,"uuid"):
                self.verify(self.member,row,self.apple)
        with self.assertRaisesRegex(w.Refused,"exact-el-init-address-owner"):
            self.verify(self.member,(0,D,self.member),self.apple)
        with self.assertRaisesRegex(w.Refused,"outside-reviewed"):
            self.verify("/usr/lib/libedit.3.dylib",(1,D,self.member),self.apple)

    def test_independently_requires_system_curses_and_rejects_any_competitor(self):
        for other, reason in (((0,"d4"*16,"/usr/lib/libedit.3.dylib"),"competing-or-opaque"),
                              ((0,"d4"*16,"/opt/homebrew/opt/ncurses/lib/libncurses.6.dylib"),"system-curses"),
                              ((0,"d4"*16,"/opt/foreign/lib/libtinfo.6.dylib"),"system-curses")):
            with self.subTest(other=other), self.assertRaisesRegex(w.Refused,reason):
                self.verify(self.member,(1,D,self.member),self.apple,other)
        for apple in ((), ((0,"d4"*16,"/usr/lib/libncurses.dylib"),)):
            with self.assertRaisesRegex(w.Refused,"system-curses"):
                self.verify(self.member,(1,D,self.member),*apple)

    def test_opaque_path_and_duplicate_runtime_record_fail(self):
        with self.assertRaisesRegex(w.Refused,"opaque"):
            self.verify(self.member,(1,D,self.member),self.apple,(0,"-","/tmp/../x"))
        with self.assertRaisesRegex(w.Refused,"duplicate"):
            self.verify(self.member,(1,D,self.member),self.apple,self.apple)

    def test_pin_archives_must_not_be_symlinks(self):
        with self.assertRaisesRegex(w.Refused,"canonical"):
            w.open_fixed(self.alias)
        fd=w.open_fixed(self.member)
        try:
            data,stamp=w.data_of(fd)
            self.assertEqual((data,stamp),(macho(),self.stamp))
        finally:
            os.close(fd)


if __name__=="__main__":
    unittest.main()
