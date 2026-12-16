import gzip
import importlib.util
import io
import json
import struct
import tarfile
import unittest
from pathlib import Path
from unittest.mock import patch

s=importlib.util.spec_from_file_location("audit",Path(__file__).resolve().parents[1]/"scripts/check-libusb-two-root-candidate-inventory.py")
a=importlib.util.module_from_spec(s);s.loader.exec_module(a)


def archive(files):
    f=io.BytesIO()
    with tarfile.open(fileobj=f,mode="w",format=tarfile.USTAR_FORMAT) as z:
        for rel,body in files.items():
            t=tarfile.TarInfo("dfu-programmer/1.1.0/"+rel)
            t.mode=0o755 if rel.startswith("bin/") else 0o644
            t.size=len(body)
            z.addfile(t,io.BytesIO(body))
    return gzip.compress(f.getvalue())


def macho(lib):
    raw=lib.encode()+b"\0"
    padding=b"\0"*((-(24+len(raw)))%8)
    c=struct.pack("<6I",0xc,24+len(raw)+len(padding),24,0,0,0)+raw+padding
    return struct.pack("<8I",0xfeedfacf,0x0100000c,0,2,1,len(c),0,0)+c


class Candidate(unittest.TestCase):
    def setUp(self):
        self.n="dfu-programmer"
        self.r=a.m.ROOTS[self.n]
        self.files={"bin/dfu-programmer":macho("/opt/homebrew/opt/libusb/lib/libusb-1.0.0.dylib"),
                    "COPYING":b"license","share/man/man1/dfu-programmer.1.gz":gzip.compress(b"manual"),
                    ".brew/dfu-programmer.rb":b"embedded stock",a.RECEIPT:b"{}",a.SBOM:b"{}"}
        self.source={"COPYING":b"license","docs/dfu-programmer.1":b"manual"}

    def metadata(self,raw,cellar="any",rebuild=0):
        return json.dumps({self.n:{"formula":{"name":self.n,"pkg_version":self.r["version"],"tap_git_path":self.r["path"],
                "tap_git_revision":a.m.CORE},"bottle":{"rebuild":rebuild,"tags":{a.m.TARGET:{
                "sha256":a.m.h(raw),"local_filename":"dfu-programmer--1.1.0.arm64_monterey.bottle.tar.gz","cellar":cellar}}}}}).encode()

    def test_independent_privacy_family_refuses_and_fixed_is_not_relocatable(self):
        raw=archive(self.files)
        with patch.object(a,"tab"),patch.object(a,"sbom"):
            self.assertEqual(a.evaluate(raw,self.metadata(raw),self.n,b"embedded stock",self.source),"11111")
            self.assertEqual(a.evaluate(raw,self.metadata(raw,"/opt/homebrew/Cellar"),self.n,b"embedded stock",self.source),"31111")
            self.assertEqual(a.evaluate(raw,self.metadata(raw,rebuild=1),self.n,b"embedded stock",self.source),"51111")
        self.assertEqual(a.evaluate(raw,self.metadata(raw),self.n,b"embedded stock",self.source),"11177")

    def test_unknown_payload_replaced_recipe_and_private_bytes_are_never_admitted(self):
        for edits in ({"bin/extra":b"x"},{".brew/dfu-programmer.rb":b"changed"},{a.RECEIPT:b'{"unknown":"/Users/runner/raw"}'}):
            raw=archive({**self.files,**edits})
            self.assertEqual(a.evaluate(raw,self.metadata(raw),self.n,b"embedded stock",self.source),"17000")

    def test_linkage_rejects_competitor_and_unsafe_exodriver_symlink(self):
        with self.assertRaises(ValueError):
            a.linkage(self.n,{"bin/dfu-programmer":macho("/opt/homebrew/opt/libusb-compat/lib/libusb.dylib")},{})
        with self.assertRaises(ValueError):
            a.linkage("exodriver",{},{"lib/liblabjackusb.dylib":"../../outside"})

if __name__=="__main__":
    unittest.main()
