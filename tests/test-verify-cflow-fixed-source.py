#!/usr/bin/env python3
import importlib.util
import io
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest

name = Path(__file__).resolve().parents[1] / "scripts" / "verify-cflow-fixed-source.py"
spec = importlib.util.spec_from_file_location("cflow", name)
s = importlib.util.module_from_spec(spec)
spec.loader.exec_module(s)


def tar(entries):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as a:
        for name, data in entries:
            entry = tarfile.TarInfo(name)
            if data is None:
                entry.type = tarfile.SYMTYPE
                entry.linkname = "COPYING"
                a.addfile(entry)
            else:
                entry.size = len(data)
                a.addfile(entry, io.BytesIO(data))
    return out.getvalue()


class Fixtures(unittest.TestCase):
    bytes = b"known notice\n"
    name = "cflow-1.8/COPYING"

    def check(self, entries, count=1):
        s.verify_members(tar(entries), {"COPYING": (len(self.bytes), s.sha(self.bytes))}, count)

    def test_exact(self):
        self.check([(self.name, self.bytes)])

    def test_wrong_hash(self):
        with self.assertRaisesRegex(ValueError, "source-notice-digest"):
            self.check([(self.name, b"x" * len(self.bytes))])

    def test_other_member_families_fail(self):
        for name in ["/COPYING", "cflow-1.8/../COPYING", "other/COPYING", "cflow-1.8/a\\b"]:
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "source-members"):
                self.check([(self.name, self.bytes), (name, b"unreviewed")], 2)

    def test_duplicates_fail(self):
        with self.assertRaisesRegex(ValueError, "source-members"):
            self.check([(self.name, self.bytes)] * 2, 2)

    def test_symlink_fails(self):
        with self.assertRaisesRegex(ValueError, "source-members"):
            self.check([(self.name, None)])

    def test_missing_notice_fails(self):
        with self.assertRaisesRegex(ValueError, "source-notice-closure"):
            self.check([("cflow-1.8/OTHER", self.bytes)])

    def test_symlink_source_fails(self):
        with tempfile.TemporaryDirectory() as root:
            target = Path(root) / "target"
            target.touch()
            link = Path(root) / "link"
            link.symlink_to(target)
            with self.assertRaises(OSError):
                s.exact_source(link)


if __name__ == "__main__":
    if len(sys.argv) == 2:
        s.verify_members(s.exact_source(Path(sys.argv.pop())))
        print("Exact release source/legal texts: OK")
    unittest.main()
