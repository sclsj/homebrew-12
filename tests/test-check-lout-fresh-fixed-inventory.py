#!/usr/bin/env python3
import gzip
import importlib.util
import io
import json
import tarfile
import unittest
from pathlib import Path

s=importlib.util.spec_from_file_location("inventory", Path(__file__).resolve().parents[1]/"scripts/check-lout-fresh-fixed-inventory.py")
m=importlib.util.module_from_spec(s);s.loader.exec_module(m)

def pack(rows):
    f=io.BytesIO()
    with tarfile.open(fileobj=f,mode="w") as z:
        for name,body in rows:
            item=tarfile.TarInfo(name)
            if body is None:
                item.type=tarfile.SYMTYPE
                item.linkname="/tmp/unapproved"
                z.addfile(item)
            else:
                item.size=len(body)
                z.addfile(item,io.BytesIO(body))
    return gzip.compress(f.getvalue())

K="lout/3.43.5/"
DOC=b"exact synthetic upstream include doc"
ARGS={"include/doc":m.digest(DOC)}
BASE=[(K+"bin/lout",b"\xcf\xfa\xed\xfe\x0c\x00\x00\x01mock"),
      (K+"lib/include/doc",DOC),
      (K+"INSTALL_RECEIPT.json",json.dumps({"runtime_dependencies":[],"poured_from_bottle":False}).encode())]


class Inventory(unittest.TestCase):
    def test_bounded_fresh_families_emit_only_counts_and_shape_digest(self):
        out=m.archive_inventory(pack(BASE),ARGS)
        self.assertEqual(out["state"],"measured-family-review-required")
        self.assertEqual(out["counts"]["library"],1)
        self.assertEqual(out["regular_files_matching_official_source_mapping"],1)
        self.assertFalse(out["publication_admitted"] or out["archive_retention_admitted"])
        self.assertFalse(out["selector_or_legacy_pour_verified"])
        self.assertNotIn("include/doc",json.dumps(out))
        other=m.archive_inventory(pack(BASE+[(K+"future-name",b"new")]),ARGS)
        self.assertEqual(other["state"],"unclassified-family-review-required")
        self.assertEqual(other["counts"]["unclassified"],1)
        self.assertNotEqual(other["path_type_mode_sha256"],out["path_type_mode_sha256"])

    def test_fresh_body_identity_is_separate_from_paths_and_permissions(self):
        one=m.archive_inventory(pack(BASE),ARGS)
        two=m.archive_inventory(pack([(n,b+b"x" if n==K+"bin/lout" else b) for n,b in BASE]),ARGS)
        self.assertEqual(one["path_type_mode_sha256"],two["path_type_mode_sha256"])
        with self.assertRaisesRegex(ValueError,"test-resource"):
            m.archive_inventory(pack([(n,b+b"x" if n==K+"lib/include/doc" else b) for n,b in BASE]),ARGS)

    def test_rejects_credential_special_escaping_duplicate_and_wrong_prefix(self):
        for row,error in (((K+"token",b"-----BEGIN PRIVATE KEY-----"),"credential"),
                          ((K+"unsafe",None),"file-type"),
                          ((K+"../../escape",b"bad"),"bottle-path"),
                          (BASE[0],"bottle-path"),
                          (("foreign/file",b"bad"),"bottle-path")):
            with self.subTest(name=row[0]),self.assertRaisesRegex(ValueError,error):
                m.archive_inventory(pack(BASE+[row]),ARGS)

    def test_refuses_missing_required_lout_resource_or_stale_pour_receipt(self):
        with self.assertRaisesRegex(ValueError,"binary-library-or-receipt-missing"):
            m.archive_inventory(pack(BASE[:1]+BASE[2:]),ARGS)
        data=json.dumps({"runtime_dependencies":[],"poured_from_bottle":True}).encode()
        with self.assertRaisesRegex(ValueError,"embedded-original-receipt"):
            m.archive_inventory(pack(BASE[:2]+[(K+"INSTALL_RECEIPT.json",data)]),ARGS)


if __name__=="__main__":
    unittest.main()
