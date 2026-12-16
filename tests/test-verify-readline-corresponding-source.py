#!/usr/bin/env python3
import gzip
import importlib.util
import io
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    "readline_source_bundle", Path(__file__).resolve().parents[1] / "scripts/verify-readline-corresponding-source.py"
)
reader = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reader)


def recipe_fixture(digests):
    return (f"""class Readline < Formula
  url "https://ftpmirror.gnu.org/readline/{reader.TARBALL}"
  mirror "https://ftp.gnu.org/gnu/readline/{reader.TARBALL}"
  version "{reader.VERSION}"
  sha256 "{digests[0]}"
  license "{reader.LICENSE}"

  # A commented-out template isn't another actual patch declaration.
  # patch_checksum_pairs = %w[
  patch_checksum_pairs = %w[
""" + "\n".join(f"    {i:03d} {d}" for i,d in enumerate(digests[1:], 1)) + """
  ]

  patch_checksum_pairs.each_slice(2) do |p, checksum|
    patch :p0 do
      url "https://ftpmirror.gnu.org/readline/readline-8.3-patches/readline83-#{p}"
      mirror "https://ftp.gnu.org/gnu/readline/readline-8.3-patches/readline83-#{p}"
      sha256 checksum
      type :cherry_pick
    end
  end
end
""").encode()


LICENSE_FIXTURE = b"GNU GENERAL PUBLIC LICENSE\nVersion 3, 29 June 2007\nSynthetic fixture, not a real notice.\n"
PATCHLEVEL = b"# Do not edit -- exists only for use by patch\n\n0\n"

def tar_fixture(files, extras=()):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as z:
        for name,data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            z.addfile(info, io.BytesIO(data))
        for member in extras:
            z.addfile(member)
    return gzip.compress(out.getvalue())

def small_patch():
    return b"""Readline-Release: 8.3
Patch-ID: readline83-001

*** ../readline-8.3/input.c\told
--- input.c\tnew
***************
*** 1,2 ****
  same
! before
--- 1,2 ----
  same
! after
*** ../readline-8.3/patchlevel\told
--- patchlevel\tnew
***************
*** 1,3 ****
  # Do not edit -- exists only for use by patch
  
! 0
--- 1,3 ----
  # Do not edit -- exists only for use by patch
  
! 1
"""


class Verify(unittest.TestCase):
    def parse_fixture(self, raw):
        with patch.object(reader, "RECIPE_SHA256", reader.sha(raw)):
            return reader.parse_recipe(raw)

    def test_exact_literal_recipe_and_order(self):
        raw = recipe_fixture([f"{i:x}"*64 for i in range(7)])
        self.assertEqual([i["name"] for i in self.parse_fixture(raw)],
                         ["readline-8.3.tar.gz"] + [f"readline83-{i:03d}" for i in range(1,7)])
        # Changing recipe bytes fails the independent pin before any interpretation.
        with self.assertRaisesRegex(ValueError,"immutable reviewed"):
            reader.parse_recipe(raw)
        # Even a fixture trusted by the synthetic hash has a constrained data grammar.
        for original,altered,error in (
            (b"    002 ",b"    009 ","patch order"),
            (b"    002 ",b"    001 ","patch order"),
            (b"patch :p0",b"patch :p1","reviewed literal"),
            (b"type :cherry_pick",b"type :other","reviewed literal"),
            (b"GPL-3.0-or-later",b"MIT","notice declaration|license declaration"),
        ):
            with self.subTest(error=error):
                with self.assertRaisesRegex(ValueError,error):
                    self.parse_fixture(raw.replace(original,altered))

    def test_missing_extra_and_swapped_or_tampered_raw_inputs(self):
        files = {reader.TARBALL: b"fake base archive"} | {f"readline83-{i:03d}": str(i).encode() for i in range(1,7)}
        raw = recipe_fixture([reader.sha(v) for v in files.values()])
        with patch.object(reader, "RECIPE_SHA256", reader.sha(raw)):
            with self.assertRaisesRegex(ValueError, "precisely the reviewed"):
                reader.verifies(raw, {k:v for k,v in files.items() if not k.endswith("003")})
            with self.assertRaisesRegex(ValueError, "precisely the reviewed"):
                reader.verifies(raw, files | {"unexpected": b"x"})
            with self.assertRaisesRegex(ValueError, "wrong official bytes: readline83-004"):
                reader.verifies(raw, files | {"readline83-004": b"tampered"})
            with self.assertRaisesRegex(ValueError, "wrong official bytes: readline83-001"):
                reader.verifies(raw, files | {"readline83-001": files["readline83-002"],
                                            "readline83-002": files["readline83-001"]})

    def test_copying_exact_regular_member_only(self):
        good = {reader.NOTICE: LICENSE_FIXTURE}
        with patch.object(reader,"NOTICE_SHA256",reader.sha(LICENSE_FIXTURE)), \
             patch.object(reader,"NOTICE_SIZE",len(LICENSE_FIXTURE)):
            self.assertEqual(reader.checked_archive(tar_fixture(good))[reader.NOTICE],LICENSE_FIXTURE)
            with self.assertRaisesRegex(ValueError, "GNU GPL COPYING"):
                reader.checked_archive(tar_fixture({reader.NOTICE: LICENSE_FIXTURE+b"x"}))
            with self.assertRaisesRegex(ValueError, "GNU GPL COPYING"):
                reader.checked_archive(tar_fixture({reader.PACKAGE+"/readme": b"not COPYING"}))
            for name,error,kind in (
                (reader.NOTICE,"ambiguous",tarfile.REGTYPE),
                (reader.PACKAGE+"/unreviewed","special member",tarfile.SYMTYPE),
                (reader.PACKAGE+"/../escaping","escaping",tarfile.REGTYPE),
            ):
                ti = tarfile.TarInfo(name)
                ti.type = kind
                if kind == tarfile.SYMTYPE:
                    ti.linkname = "/etc/passwd"
                with self.assertRaisesRegex(ValueError,error):
                    reader.checked_archive(tar_fixture(good,[ti]))

    def test_exact_context_no_fuzz_and_patchlevel(self):
        def tree(data):
            return {reader.PACKAGE+"/input.c": data, reader.PACKAGE+"/patchlevel": PATCHLEVEL,
                    reader.NOTICE: LICENSE_FIXTURE}
        source = tree(b"same\nbefore\n")
        raw = small_patch()
        report = reader.apply_patch(source, raw, 1)
        self.assertEqual(report["patch"],"readline83-001")
        self.assertEqual(source[reader.PACKAGE+"/input.c"],b"same\nafter\n")
        self.assertEqual(source[reader.PACKAGE+"/patchlevel"],PATCHLEVEL.removesuffix(b"0\n")+b"1\n")
        self.assertEqual(source[reader.NOTICE],LICENSE_FIXTURE)
        with self.assertRaisesRegex(ValueError,"full preimage"):
            reader.apply_patch(tree(b"context tampered\nbefore\n"),raw,1)
        with self.assertRaisesRegex(ValueError,"full preimage"):
            reader.apply_patch(tree(b"offset\nsame\nbefore\nsame\nbefore\n"),raw,1)
        with self.assertRaisesRegex(ValueError,"report identity"):
            reader.apply_patch(tree(b"same\nbefore\n"),raw,2)
        with self.assertRaisesRegex(ValueError,"did not progress"):
            reader.apply_patch(tree(b"same\nbefore\n"),raw.replace(b"! 1\n",b"! 3\n"),1)

    def test_directory_boundary_and_regular_files(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sources = root / "source"
            sources.mkdir()
            recipe = root / "readline.rb"
            files = {reader.TARBALL: b"fixture"} | {f"readline83-{i:03d}": str(i).encode() for i in range(1,7)}
            recipe.write_bytes(recipe_fixture([reader.sha(v) for v in files.values()]))
            for name,b in files.items():
                (sources/name).write_bytes(b)
            with patch.object(reader,"RECIPE_SHA256",reader.sha(recipe.read_bytes())):
                unexpected = sources/"notes.json"
                unexpected.write_text("not permitted")
                with self.assertRaisesRegex(ValueError,"exactly the seven reviewed"):
                    reader.verify_dir(recipe,sources)
                unexpected.unlink()
                member = sources/"readline83-006"
                member.unlink()
                with self.assertRaisesRegex(ValueError,"exactly the seven reviewed"):
                    reader.verify_dir(recipe,sources)
                member.symlink_to(recipe)
                with self.assertRaises(OSError):
                    reader.verify_dir(recipe,sources)
                member.unlink()
                member.hardlink_to(sources/"readline83-005")
                with self.assertRaisesRegex(ValueError,"single-link regular file"):
                    reader.verify_dir(recipe,sources)


if __name__ == "__main__":
    unittest.main(verbosity=2)
