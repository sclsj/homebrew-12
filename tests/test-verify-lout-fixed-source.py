#!/usr/bin/env python3
import gzip
import hashlib
import importlib.util
import io
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

s=importlib.util.spec_from_file_location("lout",Path(__file__).resolve().parents[1]/"scripts/verify-lout-fixed-source.py")
l=importlib.util.module_from_spec(s);s.loader.exec_module(l)


def package(entries):
    target=io.BytesIO()
    with tarfile.open(fileobj=target,mode="w") as z:
        for name,value in entries:
            m=tarfile.TarInfo(name)
            if value is None:
                m.type=tarfile.SYMTYPE;m.linkname="elsewhere"
                z.addfile(m)
            else:
                m.size=len(value)
                z.addfile(m,io.BytesIO(value))
    return gzip.compress(target.getvalue())


class SourceProof(unittest.TestCase):
    def setUp(self):
        self.notice=b"test GPL notice bytes only"
        for name,val in (("NOTICE_SIZE",len(self.notice)),("NOTICE_SHA",hashlib.sha256(self.notice).hexdigest())):
            p=patch.object(l,name,val);p.start();self.addCleanup(p.stop)

    def test_exact_notice_only_and_explicit_unsafe_members_rejected(self):
        ok=(l.NOTICE,self.notice)
        self.assertEqual(l.notice_in(package([ok])),self.notice)
        for other in (ok,("../elsewhere",b"x"),(l.TREE+"/share/link",None),("/etc/unrelated",b"x")):
            with self.subTest(member=other[0]), self.assertRaisesRegex(ValueError,"unexpected-source"):
                l.notice_in(package([ok,other]))

    def test_exact_licence_bytes_even_if_member_name_and_size_match(self):
        with self.assertRaisesRegex(ValueError,"copying-notice-digest"):
            l.notice_in(package([(l.NOTICE,b"x"*len(self.notice))]))
        with self.assertRaisesRegex(ValueError,"wrong-original-copying-member"):
            l.notice_in(package([(l.NOTICE,b"x")]))

    def test_compressed_bytes_pinned_before_extraction_and_files_must_be_regular(self):
        raw=package([(l.NOTICE,self.notice)])
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/"source";p.write_bytes(raw)
            with patch.object(l,"SOURCE_SIZE",len(raw)),patch.object(l,"SOURCE_SHA",l.sha(raw)):
                self.assertEqual(l.source_archive(p),raw)
                q=Path(td)/"link";q.symlink_to(p)
                with self.assertRaises(OSError):
                    l.source_archive(q)
                p.write_bytes(raw[:-1]+bytes([raw[-1]^1]))
                with self.assertRaisesRegex(ValueError,"digest-or-identity-drift"):
                    l.source_archive(p)


if __name__=="__main__":
    unittest.main()
