import gzip
import importlib.util
import io
from pathlib import Path
import tarfile
import unittest

f=Path(__file__).resolve().parents[1]/"scripts"/"classify-cflow-fresh-inventory-v4.py"
s=importlib.util.spec_from_file_location("inv",f)
m=importlib.util.module_from_spec(s)
s.loader.exec_module(m)
REF={n:("fixture "+n).encode() for n in m.EXACT.values()}


def blob(rows):
    stream=io.BytesIO()
    with tarfile.open(mode="w",fileobj=stream) as t:
        for name, data, kind, mode in rows:
            entry=tarfile.TarInfo(m.ROOT+"/"+name)
            entry.type=kind
            entry.mode=mode
            entry.size=len(data)
            if kind==tarfile.SYMTYPE:
                entry.linkname="/outside"
            t.addfile(entry,io.BytesIO(data))
    return gzip.compress(stream.getvalue())


def example(elisp=False):
    d={**m.PROFILE,**m.MANUAL,**m.TRANSLATIONS,**m.DOCUMENTS}
    if elisp:
        d.update(m.ELISP)
    out=[(n,REF[src],tarfile.REGTYPE,0o644) for n,src in d.items()]+[
        (n,b"fixture",tarfile.REGTYPE,0o755 if n=="bin/cflow" else 0o644) for n in m.BOTTLE_FACTS
    ]
    return out


class CflowInventory(unittest.TestCase):
    def test_expected_families_and_optional_emacs_mode(self):
        for elisp in (False,True):
            row=m.classify(blob(example(elisp)),REF)
            self.assertTrue(m.reviewed_source_families(row))
            self.assertEqual(row["elisp"],"source-exact-all" if elisp else "absent")

    def test_bounded_gzip_manual_matches_exact_source(self):
        rows=[(n+".gz",gzip.compress(d),k,p) if n in m.MANUAL else (n,d,k,p)
              for n,d,k,p in example()]
        self.assertTrue(m.reviewed_source_families(m.classify(blob(rows),REF)))
        duplicate=rows+[(next(iter(m.MANUAL)),b"second edition",tarfile.REGTYPE,0o644)]
        self.assertEqual(m.classify(blob(duplicate),REF),{"inventory":"duplicate-logical-member"})

    def test_known_locale_mismatch_and_missing_report_only_enum(self):
        rows=example()
        for n,d,k,p in rows:
            if n in m.TRANSLATIONS:
                broken=[(n2,b"opaque-untrusted-value" if n2==n else d2,k2,p2) for n2,d2,k2,p2 in rows]
                row=m.classify(blob(broken),REF)
                self.assertEqual(row["translations"],"source-difference")
                self.assertFalse(m.reviewed_source_families(row))
                self.assertNotIn(n,str(row))
                partial=m.classify(blob([item for item in rows if item[0]!=n]),REF)
                self.assertEqual(partial["translations"],"source-exact-partial")
                self.assertFalse(m.reviewed_source_families(partial))
                return
        self.fail("missing fixture")

    def test_todo_required_exact_and_0644(self):
        rows = example()
        absent = [entry for entry in rows if entry[0]!=m.TODO]
        for altered in (absent, absent+[(m.TODO,b"wrong bytes",tarfile.REGTYPE,0o644)]):
            outcome = m.classify(blob(altered),REF)
            self.assertEqual(outcome["other_source_docs"],"source-difference")
            self.assertEqual(outcome["inventory"],"known-path-families-only")
            self.assertFalse(m.reviewed_source_families(outcome))
        for mode in (0o600,0o755,0o4644):
            self.assertEqual(m.classify(blob(absent+[(m.TODO,REF[m.TODO],tarfile.REGTYPE,mode)]),REF),
                             {"inventory":"unexpected-known-mode"})
        alias = m.classify(blob(absent+[("todo",REF[m.TODO],tarfile.REGTYPE,0o644)]),REF)
        self.assertEqual(alias["inventory"],"unreviewed-members-present")
        self.assertFalse(m.reviewed_source_families(alias))
        for kind in (tarfile.SYMTYPE,tarfile.LNKTYPE):
            self.assertEqual(m.classify(blob(absent+[(m.TODO,b"",kind,0o644)]),REF),
                             {"inventory":"unsafe-shape"})

    def test_unknown_body_not_parsed_and_name_not_emitted(self):
        rows=example()+[("arbitrary-private-name", b"secret-name",tarfile.REGTYPE,0o644)]
        row=m.classify(blob(rows),REF)
        self.assertEqual(row["inventory"],"unreviewed-members-present")
        self.assertFalse(m.reviewed_source_families(row))
        self.assertNotIn("secret",str(row))
        self.assertNotIn("arbitrary",str(row))

    def test_path_traversal_and_links_not_admitted(self):
        for n,k in (("../escape",tarfile.REGTYPE),("share/alias",tarfile.SYMTYPE)):
            row=m.classify(blob(example()+[(n,b"",k,0o644)]),REF)
            self.assertEqual(row,{"inventory":"unsafe-shape"})
            self.assertFalse(m.reviewed_source_families(row))


if __name__=="__main__":
    unittest.main()
