#!/usr/bin/env python3
import copy
import gzip
import importlib.util
import io
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

s=importlib.util.spec_from_file_location("lout",Path(__file__).resolve().parents[1]/"scripts/prove-fresh-fixed-lout-legacy.py")
m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
A="a"*64
C="b"*64


class FixedProof(unittest.TestCase):
    def fresh(self):
        run={"run_id":11,"attempt":2,"head":"1"*40}
        review={"status":"fixed-standard","cellar":m.r.CELLAR,"prefix":m.r.PREFIX,"retained":False,
                "publication_admitted":False,"source_sha256":m.source.SOURCE_SHA,"recipe_sha256":m.source.RECIPE_SHA,
                "copying_sha256":m.source.NOTICE_SHA,"archive_sha256":A,"metadata_sha256":C}
        inv={**review,"run":run,"scope":"fresh-fixed-lout-archive-inventory-only","state":"unclassified-family-review-required",
             "path_type_mode_sha256":m.inventory.PRIOR_LAYOUT,"prior_layout_relation":"same-observed-layout",
             "counts":m.EXPECTED_COUNTS,"unknown_subtype_counts":m.EXPECTED_SUBTYPES,
             "selector_or_legacy_pour_verified":False,"archive_retention_admitted":False}
        return review,inv,run

    def test_only_exact_same_run_canonical_inventory_and_source_derived_subtypes(self):
        review,inv,run=self.fresh()
        m.inspect_fresh(review,inv,run)
        for change in ({"path_type_mode_sha256":"f"*64},{"run":{**run,"attempt":1}},
                       {"unknown_subtype_counts":{**m.EXPECTED_SUBTYPES,"other-unclassified":1}},
                       {"counts":{**m.EXPECTED_COUNTS,"unclassified":4}},{"archive_retention_admitted":True}):
            with self.subTest(change=change),self.assertRaisesRegex(ValueError,"layout-or-narrow"):
                m.inspect_fresh(review,{**inv,**change},run)
        with self.assertRaisesRegex(ValueError,"binding"):
            m.inspect_fresh({**review,"archive_sha256":"c"*64},inv,run)

    def rows(self):
        good={"standard":(m.r.PREFIX,m.r.CELLAR,True),
              "wrong-prefix":("/tmp/prefix",m.r.CELLAR,False),
              "wrong-cellar":(m.r.PREFIX,"/tmp/repo/Cellar",False),
              "wrong-both":("/tmp/repo","/tmp/repo/Cellar",False)}
        return {k:{"formula":"lout","version":"3.43.5","prefix":prefix,"cellar":cellar,"sha256":A,"url":m.URL,
                "reported-cellar":m.r.CELLAR,"compatible":yes,"eligible":yes} for k,(prefix,cellar,yes) in good.items()}

    def test_requires_all_four_location_predicates_without_aliasing_controls(self):
        m.selector_rows(self.rows(),A)
        for role,change in (("wrong-prefix",{"eligible":True}),("wrong-both",{"prefix":"/tmp/prefix"}),
                            ("wrong-cellar",{"cellar":m.r.CELLAR}),("standard",{"reported-cellar":":any"})):
            rows=self.rows()
            rows[role].update(change)
            with self.subTest(role=role),self.assertRaisesRegex(ValueError,"location"):
                m.selector_rows(rows,A)
        rows=self.rows();del rows["wrong-both"]
        with self.assertRaisesRegex(ValueError,"four"):
            m.selector_rows(rows,A)

    def test_stanza_only_original_source_and_tests_remain_untouched(self):
        raw=(b'class Lout < Formula\n  bottle do\n    sha256 arm64_sonoma: "fixture"\n  end\n\n'
             b'  deny_network_access!\n  test do\n    assert true\n  end\nend\n')
        with patch.object(m.source,"RECIPE_SHA",m.inventory.digest(raw)):
            actual=m.render(raw,A)
            self.assertIn(b'    sha256 cellar: "/opt/homebrew/Cellar", arm64_monterey:',actual)
            self.assertIn(f'root_url "{m.ROOT}"'.encode(),actual)
            self.assertIn(b"assert true",actual)
            self.assertNotIn(b"arm64_sonoma",actual)
            with self.assertRaisesRegex(ValueError,"original-reviewed-recipe"):
                m.render(raw.replace(b"assert true",b"assert false"),A)
            with self.assertRaisesRegex(ValueError,"original-reviewed-recipe"):
                m.render(raw,"not-reviewed-digest")

    def test_legacy_metadata_has_exact_fixed_target_and_empty_closure(self):
        f={"name":"lout","tap":"homebrew/core","versions":{"stable":"3.43.5"},"revision":0,
           "bottle":{"stable":{"root_url":m.ROOT,"files":{m.r.TARGET:{"url":m.URL,"sha256":A,"cellar":m.r.CELLAR}}}}}
        m.metadata({"casks":[],"formulae":[f]},A)
        for mutation in ({"tap":"unapproved/tap"},{"dependencies":["anything"]}):
            with self.assertRaisesRegex(ValueError,"closure"):
                m.metadata({"casks":[],"formulae":[{**f,**mutation}]},A)
        wrong=copy.deepcopy(f);wrong["bottle"]["stable"]["files"][m.r.TARGET]["cellar"]=":any"
        with self.assertRaisesRegex(ValueError,"fixed-bottle"):
            m.metadata({"casks":[],"formulae":[wrong]},A)

    def test_critical_installed_files_have_exact_original_bytes(self):
        with tempfile.TemporaryDirectory() as td:
            work=Path(td).resolve()
            (work/"results").mkdir()
            keg=work/"keg"
            bodies={"bin/lout":b"fresh lout native bytes","bin/prg2lout":b"fresh helper",
                    "lib/include/doc":b"official exact doc"}
            plain=io.BytesIO()
            with tarfile.open(fileobj=plain,mode="w") as tar:
                for name,body in bodies.items():
                    member=tarfile.TarInfo("lout/3.43.5/"+name);member.size=len(body)
                    tar.addfile(member,io.BytesIO(body))
                    disk=keg/name;disk.parent.mkdir(parents=True,exist_ok=True);disk.write_bytes(body)
            raw=gzip.compress(plain.getvalue())
            (work/"results"/(m.r.STEM+".tar.gz")).write_bytes(raw)
            review={"archive_sha256":m.inventory.digest(raw)}
            m.installed_bytes(work,keg,review)
            (keg/"lib/include/doc").write_bytes(b"ambient or changed resource")
            with self.assertRaisesRegex(ValueError,"critical-file-differs"):
                m.installed_bytes(work,keg,review)


if __name__=="__main__":
    unittest.main()
