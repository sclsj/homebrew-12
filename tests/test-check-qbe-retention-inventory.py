import gzip
import importlib.util
import io
import json
import tarfile
import unittest
from pathlib import Path

s=importlib.util.spec_from_file_location("audit",Path(__file__).resolve().parents[1]/"scripts/check-qbe-retention-inventory.py")
m=importlib.util.module_from_spec(s);s.loader.exec_module(m)


def pack(rows):
    f=io.BytesIO()
    with tarfile.open(fileobj=f,mode="w",format=tarfile.USTAR_FORMAT) as z:
        for n,b in rows.items():
            t=tarfile.TarInfo("qbe/1.3/"+n)
            t.mode=0o755 if n=="bin/qbe" else 0o644
            t.size=len(b)
            z.addfile(t,io.BytesIO(b))
    return gzip.compress(f.getvalue())


class Review(unittest.TestCase):
    def setUp(self):
        self.recipe=b'class Qbe < Formula\n  bottle do\n    x\n  end\n\n  deny_network_access!\n  test do\n  end\nend\n'
        self.embed=m.embedded_recipe(self.recipe,m.h(self.recipe))
        self.rows={"bin/qbe":b"\xcf\xfa\xed\xfe\x0c\x00\x00\x01fixture",m.RECIPE_ROW:self.embed,
                   "README":b"readme","LICENSE":b"mit",m.RECEIPT:b'{"sample":true}',m.SBOM:b'{"sample":true}'}
        self.notices={"README":b"readme","LICENSE":b"mit"}

    def test_transformation_only_removes_one_bottle_stanza(self):
        self.assertEqual(self.embed,b"class Qbe < Formula\n  deny_network_access!\n  test do\n  end\nend\n")
        for recipe,sha in ((self.recipe+" ".encode(),m.h(self.recipe)),(self.embed,m.h(self.embed))):
            with self.assertRaises(ValueError):
                m.embedded_recipe(recipe,sha)

    def test_exact_shape_and_rejects_unknown_or_private_data(self):
        self.assertEqual(m.check_archive(pack(self.rows),self.embed,self.notices),self.rows)
        for patch in ({m.RECIPE_ROW:self.recipe},{"share/man/qbe.1":b"unreviewed"},
                      {m.RECEIPT:b'{"path":"/Users/runner"}'},{"bin/qbe":self.rows["bin/qbe"]+b"/private/tmp/linked"}):
            with self.subTest(patch=list(patch)),self.assertRaises(ValueError):
                m.check_archive(pack({**self.rows,**patch}),self.embed,self.notices)

    def test_stock_bottling_sbom_no_extra_dependency(self):
        t="2026-01-01T00:00:00Z"; src="SPDXRef-Archive-qbe-src"; f="SPDXRef-File-qbe"
        ck=[{"algorithm":"SHA256","checksumValue":m.QBE_SOURCE_SHA}]
        sbom={"SPDXID":"SPDXRef-DOCUMENT","spdxVersion":"SPDX-2.3","name":"SBOM-SPDX-qbe-1.3",
              "creationInfo":{"created":t,"creators":["Tool: https://github.com/Homebrew/brew"]},"dataLicense":"CC0-1.0",
              "documentNamespace":"https://formulae.brew.sh/spdx/qbe-1.3.json","documentDescribes":[src],
              "files":[{"SPDXID":f,"fileName":"qbe-1.3.tar.xz","checksums":ck}],
              "packages":[{"SPDXID":src,"name":"qbe","versionInfo":"1.3","filesAnalyzed":False,
                           "licenseDeclared":"NOASSERTION","builtDate":t,"licenseConcluded":"MIT",
                           "downloadLocation":m.QBE_URL,"copyrightText":"NOASSERTION",
                           "externalRefs":[{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl",
                                            "referenceLocator":"pkg:brew/homebrew/core/qbe@1.3"}],"checksums":ck}],
              "relationships":[{"spdxElementId":f,"relationshipType":"PACKAGE_OF","relatedSpdxElement":src}]}
        m.sbom_attestation(json.dumps(sbom).encode())
        sbom["packages"].append({"name":"unreviewed"})
        with self.assertRaises(ValueError):
            m.sbom_attestation(json.dumps(sbom).encode())

    def test_explicit_receipt_schema_excludes_private_and_unknown_fields(self):
        receipt={"homebrew_version":"7.0.19","used_options":[],"unused_options":[],"built_as_bottle":True,
                 "poured_from_bottle":False,"loaded_from_api":False,"loaded_from_internal_api":False,
                 "installed_on_request":True,"changed_files":[],"time":None,"source_modified_time":1767225600,
                 "compiler":"clang","aliases":[],"runtime_dependencies":[],"arch":"arm64",
                 "source":{"tap":"homebrew/core","tap_git_head":m.CORE,"spec":"stable",
                           "path":"/opt/homebrew/Library/Taps/homebrew/homebrew-core/Formula/q/qbe.rb",
                           "versions":{"stable":"1.3","head":"HEAD","version_scheme":0,"compatibility_version":None}},
                 "built_on":{"os":"Macintosh","os_version":"15.5","cpu_family":"firestorm",
                             "xcode":"16.4","clt":None,"preferred_perl":"5.34"}}
        self.assertEqual(m.receipt_attestation(json.dumps(receipt).encode())["schema"],"approved-schema")
        for tamper in ({"ignored_host_name":"runner.secret"},{"installed_on_request":False},
                       {"built_on":{**receipt["built_on"],"preferred_perl":"/Users/runner/private-perl"}},
                       {"source":{**receipt["source"],"path":"/tmp/build/Formula/qbe.rb"}},
                       {"runtime_dependencies":[{"name":"external"}]}):
            with self.subTest(fields=list(tamper)),self.assertRaises(ValueError):
                m.receipt_attestation(json.dumps({**receipt,**tamper}).encode())

    def test_first_refusal_has_fixed_vocab_and_suppresses_unreviewed_strings(self):
        source=Path(__file__).resolve().parents[1]/"scripts/hosted-qbe-bottle-content-review.py"
        spec=importlib.util.spec_from_file_location("content",source)
        c=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(c)
        for label,code in c.RECEIPT_CODES.items():
            self.assertEqual(c.receipt_code(ValueError(label)), code)
            self.assertRegex(code,r"^r[1-7]$")
        for er in (ValueError("private raw marker"), KeyError("private_unknown"),
                   ValueError("unknown-original-receipt-keys: raw")):
            self.assertEqual(c.receipt_code(er),"r8")

if __name__=="__main__":
    unittest.main()
