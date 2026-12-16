#!/usr/bin/env python3
import copy
import hashlib
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

s=importlib.util.spec_from_file_location("cflow_readiness",Path(__file__).resolve().parents[1]/"scripts/check-cflow-fixed-readiness.py")
m=importlib.util.module_from_spec(s);s.loader.exec_module(m)


def raw_metadata(sha):
    return {"cflow":{"formula":{"name":"cflow","pkg_version":"1.8","tap_git_path":m.source.RECIPE,
               "path":"Library/Taps/homebrew/homebrew-core/"+m.source.RECIPE,
               "tap_git_revision":m.source.CORE,"tap_git_remote":"https://github.com/Homebrew/homebrew-core.git"},
            "bottle":{"rebuild":0,"prefix":m.PREFIX,"cellar":m.CELLAR,"tags":{m.TARGET:{"sha256":sha,"cellar":m.CELLAR,
               "local_filename":m.STEM+".tar.gz","filename":m.STEM+".tar.gz"}}}}}


def valid_plan():
    return {"schema":1,"status":"pilot-plan-only","target":m.TARGET,"core_revision":m.source.CORE,"roots":["cflow"],
            "counts":{"build":1,"official":0,"staged":0},"host_tools":[],"reviewed_system_build_tools":{},
            "jobs":[{"name":"cflow","version":m.VERSION,"action":"build","dependencies":[],"host_tools":[]}]}


def report(deps=("/usr/lib/libSystem.B.dylib",)):
    return {"formula":"cflow", "errors":[], "files":[{
        "path":"bin/cflow", "architectures":["arm64"], "rpaths":[], "relative_path_checks":{},
        "linkage":f"{m.CELLAR}/cflow/{m.VERSION}/bin/cflow:\n"+
                  "".join(f"\t{dep} (compatibility version 1.0.0, current version 1.0.0)\n" for dep in deps)
    }]}


class FixedReadiness(unittest.TestCase):
    def test_only_exact_system_linkage(self):
        m.linkage(report())
        m.linkage(report(("/usr/lib/libSystem.B.dylib","/usr/lib/libiconv.2.dylib")))
        for dep in ("/opt/homebrew/opt/gettext/lib/libintl.8.dylib",
                    "/usr/lib/libintl.8.dylib", "@rpath/libintl.8.dylib",
                    "/usr/local/lib/libiconv.2.dylib"):
            with self.assertRaisesRegex(ValueError, "unexpected-cflow-provider"):
                m.linkage(report(("/usr/lib/libSystem.B.dylib",dep)))

    def test_original_explicit_prefix_mandatory(self):
        a="a"*64
        data=raw_metadata(a)
        del data["cflow"]["bottle"]["prefix"]
        with self.assertRaisesRegex(ValueError,"bottle-identity"):
            m.label(data,a)


    def test_gate_is_exact_source_not_previous_or_added_dependency(self):
        good=valid_plan();m.validate_plan(good)
        for wrong in ({**good,"host_tools":["gettext"]},{**good,"counts":{"build":0,"official":1,"staged":0}},
                      {**good,"roots":["cflow","another"]}):
            with self.assertRaisesRegex(ValueError,"single-fresh"):
                m.validate_plan(wrong)

    def test_untouched_modern_metadata_label_and_byte_identity(self):
        a="a"*64
        data=raw_metadata(a)
        self.assertEqual(m.label(data,a),"fixed-standard")
        with self.assertRaisesRegex(ValueError,"bottle-identity"):
            m.label(data,"b"*64)
        for cell,expected in (("any","relocatable-not-fixed"),("/tmp/Cellar","unexpected-cellar-not-admitted")):
            wrong=copy.deepcopy(data)
            wrong["cflow"]["bottle"]["cellar"]=cell
            wrong["cflow"]["bottle"]["tags"][m.TARGET]["cellar"]=cell
            self.assertEqual(m.label(wrong,a),expected)
        data["cflow"]["bottle"]["cellar"]="any"
        with self.assertRaisesRegex(ValueError,"inconsistent-original-cellar"):
            m.label(data,a)

    def test_outcome_requires_same_fresh_bottle_exact_receipt_and_no_retention(self):
        with tempfile.TemporaryDirectory() as td:
            d=Path(td)
            def dump(n,x):
                (d/n).write_text(json.dumps(x))
            content=b"synthetic sealed fresh Cflow bottle"
            arc=d/(m.STEM+".tar.gz");arc.write_bytes(content)
            sha=hashlib.sha256(content).hexdigest()
            dump(m.STEM+".json",raw_metadata(sha))
            dump("plan.json",valid_plan())
            dump("execution.json",{"cflow":{"action":"build","version":m.VERSION,"sha256":sha,"dependencies":{}}})
            for role in ("source","poured"):
                dump(f"cflow-{role}-audit.json",report())
            receipt={"poured_from_bottle":True,"runtime_dependencies":[],"loaded_from_api":False,
                     "source":{"tap":"homebrew/core","versions":{"stable":"1.8"}}}
            dump("receipt.json",receipt)
            result=m.outcome(d,d/"receipt.json")
            self.assertEqual(result["status"],"fixed-standard")
            self.assertFalse(result["legacy_selectors_verified"])
            self.assertFalse(result["retained"])
            self.assertFalse(result["publication_admitted"])
            dump("receipt.json",{**receipt,"runtime_dependencies":["other"]})
            with self.assertRaisesRegex(ValueError,"repour-receipt"):
                m.outcome(d,d/"receipt.json")
            dump("receipt.json",receipt)
            (d/"unrelated.bottle.tar.gz").write_bytes(content)
            with self.assertRaisesRegex(ValueError,"one-original-bottle-pair"):
                m.outcome(d,d/"receipt.json")

    def test_narrow_lock_matches_new_exact_source_recipe(self):
        root=Path(__file__).resolve().parents[1]
        self.assertEqual(m.read(root/"locks/cflow-1.8-fixed-readiness-cohort.json"),m.REVIEW)


if __name__=="__main__":
    unittest.main()
