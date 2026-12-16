import gzip
import io
from pathlib import Path
from runpy import run_path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

m = run_path(str(Path(__file__).resolve().parents[1]/"scripts/audit-cheapglk-static-bottle.py"))
a = run_path(str(Path(__file__).with_name("test-monterey-archive.py")))


def normal(objects=None, names=m["OBJECTS"]):
    objects = objects or {}
    return a["AR"] + b"".join(a["ar_member"](n.encode()+b"/", objects.get(n, a["macho"]())) for n in names)


def pack(files, extra=None):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.USTAR_FORMAT) as t:
        for name, data in files.items():
            info = tarfile.TarInfo(m["ROOT"]+"/"+name)
            info.mode, info.size = 0o644, len(data)
            t.addfile(info, io.BytesIO(data))
        if extra is not None:
            t.addfile(extra)
    return gzip.compress(out.getvalue(), mtime=0)


class CheapglkStaticProofTest(unittest.TestCase):
    def setUp(self):
        self.expected = {path: b"synthetic text for "+path.encode()+b"\n" for path in m["SOURCE_FILES"]}
        self.pins = {k:m["sha"](v) for k,v in self.expected.items()}
        self.files = self.expected | {m["RECIPE"]:b"# reviewed fake recipe\n", m["RECEIPT"]:b"{}\n", m["LIB"]:normal()}
        self.addCleanup(patch.stopall)
        patch.dict(m["lexical_kind"].__globals__["SOURCE_FILES"], self.pins).start()

    def test_exact_order_min_and_undefined_symbols_still_unverified(self):
        b = normal()
        r = m["object_fingerprint"](b)
        self.assertEqual(r["sha256"], m["sha"](b))
        self.assertEqual(tuple(x["name"] for x in r["members"]), m["OBJECTS"])
        self.assertEqual(r["members"][0]["mandatory_undefined"], ["_required"])
        self.assertEqual(r["members"][0]["weak_undefined"], ["_optional"])
        self.assertIn("unresolved-in-archive", r["undefined_provider_status"])

    def test_wrong_arch_minos_platform_bitcode_and_absent_target(self):
        for obj in (a["macho"](cpu=0x1000007), a["macho"](minimum=0xd0000),
                    a["macho"](platform=2), a["macho"](build_command=False), b"BC\xc0\xde"):
            with self.subTest(obj=obj[:12]), self.assertRaises(ValueError):
                m["object_fingerprint"](normal({m["OBJECTS"][-1]:obj}))

    def test_duplicate_reordered_extra_missing_or_thin_archive(self):
        n = m["OBJECTS"]
        for b in (normal(names=n[::-1]), normal(names=n+(n[0],)), normal(names=n[:-1]),
                  a["THIN"]+normal()[8:]):
            with self.assertRaises(ValueError):
                m["object_fingerprint"](b)

    def test_license_or_hidden_dynamic_payload_rejected(self):
        for mutation in ({"LICENSE":b"not original\n"}, {"lib/no.dylib":b"\xcf\xfa\xed\xfe"}):
            b = pack(self.files | mutation)
            with self.assertRaises(ValueError):
                m["inspect_bottle"](b,m["sha"](b))

    def test_archive_links_refused_even_when_payload_complete(self):
        link=tarfile.TarInfo(m["ROOT"]+"/lib/alias.a")
        link.type=tarfile.SYMTYPE
        link.linkname="libcheapglk.a"
        b=pack(self.files,extra=link)
        with self.assertRaises(ValueError):
            m["inspect_bottle"](b,m["sha"](b))

    def test_bottle_then_poured_archive_exact_bytes(self):
        b=pack(self.files)
        files, report=m["inspect_bottle"](b,m["sha"](b))
        tab=b'{"poured_from_bottle":true,"built_as_bottle":true,"runtime_dependencies":[],"source":{"versions":{"stable":"1.0.7"}}}'
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve()/m["ROOT"]
            for p,data in self.files.items():
                f=root/p
                f.parent.mkdir(parents=True, exist_ok=True)
                f.write_bytes(tab if p == m["RECEIPT"] else data)
            self.assertEqual(m["inspect_pour"](root,files,report),m["sha"](tab))
            with (root/m["LIB"]).open("ab") as f:
                f.write(b"tamper")
            with self.assertRaisesRegex(ValueError,"bytes differ"):
                m["inspect_pour"](root,files,report)

    def test_non_poured_receipt_or_added_dependency_refused(self):
        b=pack(self.files)
        files, report=m["inspect_bottle"](b,m["sha"](b))
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve()/m["ROOT"]
            for p,data in self.files.items():
                f=root/p
                f.parent.mkdir(parents=True, exist_ok=True)
                f.write_bytes(data)
            for tab in (b'{}', b'{"poured_from_bottle":true,"built_as_bottle":true,"runtime_dependencies":["other"],"source":{"versions":{"stable":"1.0.7"}}}'):
                (root/m["RECEIPT"]).write_bytes(tab)
                with self.assertRaisesRegex(ValueError,"receipt not established"):
                    m["inspect_pour"](root,files,report)


if __name__=="__main__":
    unittest.main()
