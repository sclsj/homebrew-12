import gzip
import importlib.util
import io
import tarfile
import unittest
from pathlib import Path

p=Path(__file__).resolve().parents[1]/"scripts/check-qbe-fresh-inventory.py"
s=importlib.util.spec_from_file_location("measure",p); m=importlib.util.module_from_spec(s); s.loader.exec_module(m)


def pack(files):
    b=io.BytesIO()
    with tarfile.open(fileobj=b,mode="w",format=tarfile.USTAR_FORMAT) as z:
        for name,body,mode in files:
            x=tarfile.TarInfo(name)
            x.mode=mode
            if body==b"symlink":
                x.type=tarfile.SYMTYPE
                x.linkname="/tmp/private"
                z.addfile(x)
            else:
                x.size=len(body)
                z.addfile(x,io.BytesIO(body))
    return gzip.compress(b.getvalue())


class Measure(unittest.TestCase):
    def setUp(self):
        self.rows=[
            ("qbe/1.3/bin/qbe",m.ARM64+b"placeholder",0o755),
            ("qbe/1.3/.brew/qbe.rb",b"formula",0o644),
            ("qbe/1.3/LICENSE",b"mit",0o644),
            ("qbe/1.3/README",b"readme",0o644),
            ("qbe/1.3/INSTALL_RECEIPT.json",b'{"poured_from_bottle":false,"runtime_dependencies":[]}',0o644),
            ("qbe/1.3/sbom.spdx.json",b'{"spdxVersion":"SPDX-2.3","packages":[]}',0o644)]
        self.notices={"LICENSE":m.r.sha(b"mit"),"README":m.r.sha(b"readme")}

    def inspect(self, rows):
        return m.measure(pack(rows),self.notices,m.r.sha(b"formula"))

    def test_closed_shape_never_admits_retention(self):
        result=self.inspect(self.rows)
        self.assertEqual(list(result["counts"].values()),[1,1,1,1,1,1,0])
        for key in ("retention_admitted","legacy_verified","publication_admitted"):
            self.assertFalse(result[key])

    def test_drift_and_raw_metadata_do_not_grant_admission(self):
        variant=list(self.rows); variant[-1]=(variant[-1][0],b'{"unexpected":true}',0o644)
        variant.append(("qbe/1.3/secret-data",b"synthetic unrelated extra content",0o644))
        result=self.inspect(variant)
        self.assertEqual(result["counts"]["unknown"],2)
        self.assertNotIn("secret-data",str(result))
        self.assertEqual(result["state"],"observed-shape-review-required")

    def test_traversal_duplicate_links_and_credentials_refuse(self):
        for row in (("qbe/1.3/../escape",b"x",0o600),self.rows[0],
                    ("qbe/1.3/link",b"symlink",0o644),
                    ("qbe/1.3/unsafe",b"-----BEGIN PRIVATE KEY-----",0o600)):
            with self.subTest(row=row[0]),self.assertRaises(ValueError):
                self.inspect(self.rows+[row])

    def test_wrong_arch_or_changed_license_is_not_recognized(self):
        rows=[(n,(b"replaced" if n.endswith(("/qbe","LICENSE")) else b),p) for n,b,p in self.rows]
        result=self.inspect(rows)
        self.assertEqual(result["counts"]["unknown"],2)
        self.assertEqual(result["counts"]["arm64"],0)
        self.assertEqual(result["counts"]["exact-license"],0)


if __name__=="__main__":
    unittest.main()
