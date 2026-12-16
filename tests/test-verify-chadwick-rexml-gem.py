#!/usr/bin/env python3
import gzip
import hashlib
import importlib.util
import io
import tarfile
import tempfile
import unittest
from pathlib import Path

s=importlib.util.spec_from_file_location("verify",Path(__file__).resolve().parents[1]/"scripts/verify-chadwick-rexml-gem.py")
m=importlib.util.module_from_spec(s)
s.loader.exec_module(m)


def tar_bytes(files):
    f=io.BytesIO()
    with tarfile.open(fileobj=f,mode="w") as t:
        for n,b in files:
            x=tarfile.TarInfo(n)
            x.size=len(b)
            t.addfile(x,io.BytesIO(b))
    return f.getvalue()


def fixture(entries):
    package=tar_bytes([("metadata.gz",gzip.compress(b"fake metadata")),("data.tar.gz",gzip.compress(tar_bytes(entries)))])
    return package,hashlib.sha256(package).hexdigest()


class GemInventory(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name).resolve()
        self.contents=[(m.DOCUMENT,b"document fixture"),("lib/rexml/source.rb",b"another required member"),
                       ("README.md",b"metadata")]
        for name,body in self.contents:
            p=self.root/name
            p.parent.mkdir(parents=True,exist_ok=True)
            p.write_bytes(body)
        self.raw,self.sha=fixture(self.contents)

    def test_exact_package_and_entire_vendor_lib(self):
        mapped=m.package_lib(self.raw,self.sha)
        self.assertEqual(m.compare_vendor(self.root,mapped),hashlib.sha256(b"document fixture").hexdigest())

    def test_refuse_wrong_checksum_wrong_digest_and_extra_vendor_lib(self):
        with self.assertRaises(ValueError):
            m.package_lib(self.raw,"a"*64)
        mapped=m.package_lib(self.raw,self.sha)
        (self.root/m.DOCUMENT).write_bytes(b"spoofed source")
        with self.assertRaises(ValueError):
            m.compare_vendor(self.root,mapped)
        (self.root/m.DOCUMENT).write_bytes(b"document fixture")
        (self.root/"lib/rexml/unknown.rb").write_bytes(b"foreign source")
        with self.assertRaises(ValueError):
            m.compare_vendor(self.root,mapped)

    def test_reject_traversal_duplicate_or_symlinked_vendor(self):
        for name in ("../lib/rexml/document.rb",m.DOCUMENT):
            bad,h=fixture(self.contents+[(name,b"spoof")])
            with self.assertRaises(ValueError):
                m.package_lib(bad,h)
        mapped=m.package_lib(self.raw,self.sha)
        p=self.root/m.DOCUMENT
        p.unlink()
        p.symlink_to(self.root/"lib/rexml/source.rb")
        with self.assertRaises(ValueError):
            m.compare_vendor(self.root,mapped)


if __name__=="__main__":
    unittest.main()
