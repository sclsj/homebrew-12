import json
from pathlib import Path
from runpy import run_path
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
M=run_path(str(ROOT/"scripts/check-cheapglk-actual-evidence.py"))
A=M["A"]
P=M["SBOM"]
S=run_path(str(Path(__file__).with_name("test-cheapglk-static-bottle.py")))
PROFILE=P["PROFILE"]
BEFORE="2025-06-02T00:00:00Z"
AFTER="2026-01-01T00:00:00Z"


def data(obj):
    return json.dumps(obj,indent=2).encode()


def receipt_doc():
    return {
        "time":1767225600,"homebrew_version":"7.0.19","arch":"arm64",
        "poured_from_bottle":True,"built_as_bottle":True,"runtime_dependencies":[],
        "source":{"tap":"homebrew/core","tap_git_head":PROFILE.core_commit,
                  "versions":{"stable":"1.0.7"}},
    }


def docs():
    packed=P["original_profile"](BEFORE)
    poured=json.loads(data(packed))
    poured["creationInfo"]={"created":AFTER,"creators":[P["CREATOR"]+"@7.0.19"]}
    return packed,poured


class ExactBrewSbomProofTest(unittest.TestCase):
    def invoke(self, before, after, receipt, profile=PROFILE):
        return P["exact_equivalence"](before,after,receipt,profile,P["digest"](before),P["digest"](receipt))

    def test_positive_exact_two_spans_and_output_hashes(self):
        b,p=docs()
        res=self.invoke(data(b),data(p),data(receipt_doc()))
        self.assertEqual(res["original_sbom_sha256"],P["digest"](data(b)))
        self.assertEqual(res["poured_sbom_sha256"],P["digest"](data(p)))
        self.assertEqual(res["poured_receipt_sha256"],P["digest"](data(receipt_doc())))
        self.assertEqual(res["brew_commit"],PROFILE.brew_commit)
        self.assertEqual(res["core_commit"],PROFILE.core_commit)
        self.assertNotEqual(res["original_sbom_sha256"],res["poured_sbom_sha256"])

    def test_no_original_profile_unknown_keys_digests_or_supplement(self):
        for mutate in (
            lambda o:o.update(extra_field="unauthorized"),
            lambda o:o["packages"].append({"name":"unknown supplement"}),
            lambda o:o["packages"][0]["checksums"][0].update(checksumValue="0"*64),
            lambda o:o["files"][0].update(fileName="shuffled.tar.gz"),
            lambda o:o["packages"][0].update(filesAnalyzed=0),  # Type change; 0 == False in Python.
            lambda o:o["relationships"][0].update(relationshipType="RUNTIME_DEPENDENCY_OF"),
            lambda o:o.update(spdxVersion="SPDX-2.2"),
        ):
            b,p=docs(); mutate(b); mutate(p)
            with self.assertRaisesRegex(ValueError,"original-sbom-profile"):
                self.invoke(data(b),data(p),data(receipt_doc()))

    def test_no_result_edits_whitespace_reordering_or_wrong_creator(self):
        b,p=docs()
        variants=(data(p)+b"\n",json.dumps(p,sort_keys=True,indent=2).encode(),
                  data(p).replace(b"SPDX-2.3",b"SPDX-2.4"),
                  data(p).replace(b"7.0.19",b"7.0.20"),
                  data(p).replace(AFTER.encode(),b"2026-01-01T00:00:01Z"),
                  data(p).replace(b'"filesAnalyzed": false',b'"filesAnalyzed": 0'),
                  data(p).replace(b'"files": [',b'"files": [], "files": ['))
        for after in variants:
            with self.assertRaises(ValueError):
                self.invoke(data(b),after,data(receipt_doc()))
        with self.assertRaisesRegex(ValueError,"two-field"):
            self.invoke(data(b),data(b),data(receipt_doc()))

    def test_wrong_receipt_and_toolchain_pins_refused(self):
        b,p=docs()
        for key,value in (("time",True),("poured_from_bottle",1),("arch","x86_64"),
                          ("runtime_dependencies",["something"]),("homebrew_version","7.0.20")):
            r=receipt_doc();r[key]=value
            with self.assertRaises(ValueError):
                self.invoke(data(b),data(p),data(r))
        r=receipt_doc(); r["source"]["tap_git_head"]="other"
        with self.assertRaises(ValueError):
            self.invoke(data(b),data(p),data(r))
        with self.assertRaisesRegex(ValueError,"not-pinned"):
            self.invoke(data(b),data(p),data(receipt_doc()),PROFILE._replace(brew_commit="different"))
        with self.assertRaisesRegex(ValueError,"receipt-pin"):
            P["exact_equivalence"](data(b),data(p),data(receipt_doc()),PROFILE,P["digest"](data(b)),"0"*64)

    def test_strict_default_unchanged_only_opt_in_exact_keg_rewrite(self):
        with tempfile.TemporaryDirectory() as folder:
            p=Path(folder).resolve()
            before,after=docs()
            source={name:b"synthetic exact source data\n" for name in A["SOURCE_FILES"]}
            self.addCleanup(patch.stopall)
            patch.dict(A["SOURCE_FILES"],{k:P["digest"](v) for k,v in source.items()}).start()
            payload=source | {A["LIB"]:S["normal"](),A["RECIPE"]:b"# synthetic recipe\n",
                              A["RECEIPT"]:b"{}\n","sbom.spdx.json":data(before)}
            b,meta=p/M["ARCHIVE"],p/M["META"]
            b.write_bytes(S["pack"](payload)); meta.write_bytes(b"{}\n")
            digest=P["digest"](b.read_bytes())
            files,current=A["inspect_bottle"](b.read_bytes(),digest)
            w={"bottle_sha256":digest,"bottle_metadata_sha256":P["digest"](meta.read_bytes()),
               "files":files,"archive":current}
            keg=p/A["ROOT"]
            for name,value in payload.items():
                path=keg/name
                path.parent.mkdir(parents=True,exist_ok=True)
                path.write_bytes(value)
            (keg/A["RECEIPT"]).write_bytes(data(receipt_doc()))
            (keg/"sbom.spdx.json").write_bytes(data(after))
            with self.assertRaisesRegex(ValueError,"payload bytes differ"):
                M["prove_pour"](keg,b,meta,w)
            proof=M["prove_pour"](keg,b,meta,w,PROFILE)
            self.assertEqual(proof["sbom_pour_proof"]["original_sbom_sha256"],files["sbom.spdx.json"])
            self.assertEqual(proof["poured_receipt_sha256"],P["digest"]((keg/A["RECEIPT"]).read_bytes()))
            self.assertEqual(w["files"]["sbom.spdx.json"],P["digest"](data(before)))
            # The exact allowance cannot mask any other changed byte.
            (keg/A["RECIPE"]).write_text("# modified\n")
            with self.assertRaisesRegex(ValueError,"payload bytes differ"):
                M["prove_pour"](keg,b,meta,w,PROFILE)
            (keg/A["RECIPE"]).write_bytes(payload[A["RECIPE"]])
            (keg/"not-reviewed").write_text("extra")
            with self.assertRaisesRegex(ValueError,"unexpected poured"):
                M["prove_pour"](keg,b,meta,w,PROFILE)
            (keg/"not-reviewed").unlink()
            meta.write_text('{"alternate": true}')
            with self.assertRaisesRegex(ValueError,"sidecar-bytes-changed"):
                M["prove_pour"](keg,b,meta,w,PROFILE)


if __name__=="__main__":
    unittest.main()
