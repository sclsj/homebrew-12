import json
import tempfile
from pathlib import Path
from runpy import run_path
import unittest
from unittest.mock import patch

M = run_path(str(Path(__file__).resolve().parents[1]/"scripts/check-cheapglk-actual-evidence.py"))
S = run_path(str(Path(__file__).with_name("test-cheapglk-static-bottle.py")))
ARCHIVE = "/isolated/Cellar/cheapglk/1.0.7/lib/libcheapglk.a"
MAP = f"""# Path: /isolated/consumer
# Arch: arm64
# Object files:
[  0] linker synthesized
[  1] /isolated/main.o
[  2] {ARCHIVE}(main.o)
[  3] {ARCHIVE}(cgmisc.o)
# Sections:
# Address  Size Segment Section
0x100000000 0x00000100 __TEXT __text
# Symbols:
# Address  Size File  Name
0x100000000 0x00000010 [  2] _main
0x100000010 0x00000010 [  3] _glk_exit
# Dead Stripped Symbols:
"""


class ActualEvidenceTest(unittest.TestCase):
    def test_final_link_requires_each_symbol_in_exact_archive_member(self):
        M["map_identity"](MAP,Path(ARCHIVE))
        for wrong in (MAP.replace(ARCHIVE,"/shadow/libcheapglk.a"),
                      MAP.replace("[  2] _main","[  1] _main"),
                      MAP.replace("cgmisc.o","cgstyle.o"),
                      MAP.replace("# Symbols:","# Unknown Symbols:"),
                      MAP.replace("[  3] _glk_exit","[  3] _glk_exit_other")):
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                M["map_identity"](wrong,Path(ARCHIVE))

    def test_fixture_only_from_canonical_formula_test_block(self):
        block = b'(testpath/"test.c").write <<~C\n      void glk_main() { glk_exit(); }\n    C\npipe_output("./test", "echo test", 0)'
        self.assertEqual(M["formula_fixture"](block),b"      void glk_main() { glk_exit(); }\n")
        for alt in (block+block, block.replace(b'echo test',b'different'), block.replace(b'glk_exit();',b'true;')):
            with self.assertRaises(ValueError):
                M["formula_fixture"](alt)

    def make_bundle(self, directory):
        bottle=directory/M["ARCHIVE"]
        bottle.write_bytes(b"synthetic-only compressed candidate stand-in")
        meta=directory/M["META"]
        lib=M["LIB"]
        body={"cheapglk":{
            "formula":{"name":"cheapglk","pkg_version":"1.0.7","tap_git_revision":M["CORE"],
                       "tap_git_path":"Formula/c/cheapglk.rb","license":"MIT"},
            "bottle":{"rebuild":0,"tags":{M["TAG"]:{"sha256":M["sha"](bottle.read_bytes()),
                "local_filename":M["ARCHIVE"],"path_exec_files":[],"tab":{"runtime_dependencies":[]},
                "all_files":M["VIEW"]+[M["RECEIPT"]]}}}}}
        # Archive shape is already proven with binaries in the sibling regression script.
        files={p:M["sha"](p.encode()) for p in body["cheapglk"]["bottle"]["tags"][M["TAG"]]["all_files"]}
        arc={"sha256":files[lib],"members":[]}
        source={"payload":{p:files[p] for p in M["VIEW"]},"archive":arc}
        self.addCleanup(patch.stopall)
        patch.dict(M["A"],{"inspect_bottle":lambda x,y:(files,arc)}).start()
        return bottle,meta,body,source

    def test_metadata_pin_path_and_payload_checks(self):
        with tempfile.TemporaryDirectory() as d:
            bottle,metadata,body,source=self.make_bundle(Path(d))
            metadata.write_text(json.dumps(body))
            result=M["verify_bottle"](bottle,metadata,source)
            self.assertEqual(result["bottle_sha256"],M["sha"](bottle.read_bytes()))
            with self.assertRaisesRegex(ValueError,"changed-source-payload"):
                M["verify_bottle"](bottle,metadata,source | {"payload":{}})
            tag=body["cheapglk"]["bottle"]["tags"][M["TAG"]]
            for key,value in (("sha256","x"),("all_files",[]),("path_exec_files",["bin/extra"]),
                              ("tab",{"runtime_dependencies":["other"]})):
                with self.subTest(key=key):
                    before=tag[key]
                    tag[key]=value
                    metadata.write_text(json.dumps(body))
                    with self.assertRaises(ValueError):
                        M["verify_bottle"](bottle,metadata,source)
                    tag[key]=before
            body["cheapglk"]["formula"]["tap_git_revision"]="different"
            metadata.write_text(json.dumps(body))
            with self.assertRaisesRegex(ValueError,"provenance"):
                M["verify_bottle"](bottle,metadata,source)

    def test_changed_sidecar_rejected_before_inspecting_poured_keg(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)
            bottle,metadata,body,source=self.make_bundle(p)
            metadata.write_text(json.dumps(body))
            result=M["verify_bottle"](bottle,metadata,source)
            metadata.write_text("{}")
            with self.assertRaisesRegex(ValueError,"sidecar-bytes-changed"):
                M["verify_pour"](p/"not-a-keg",bottle,metadata,result)


    def test_sbom_diagnostic_proves_only_exact_documented_creation_rewrite(self):
        base = {"creationInfo":{"created":"2025-06-02T00:00:00Z","creators":["old"],"licenseListVersion":"3.26"},
                "packages":[{"id":"source","versionInfo":"1.0.7"}],"relationships":[]}
        before = json.dumps(base).encode()
        receipt = {"time":1767225600}
        rewrite = json.loads(before)
        rewrite["creationInfo"]["created"] = "2026-01-01T00:00:00Z"
        rewrite["creationInfo"]["creators"] = ["Tool: https://github.com/Homebrew/brew@7.0.19"]
        after = json.dumps(rewrite,indent=2).encode()
        self.assertEqual(M["diagnose_sbom"](before,after,receipt),"sbom-only-pinned-brew-creation-rewrite")
        self.assertEqual(M["diagnose_sbom"](before,json.dumps(base,indent=2).encode(),receipt),"sbom-representation-only")
        self.assertEqual(M["diagnose_sbom"](before,after,{"time":True}),"sbom-receipt-time-unverified")
        rewrite["relationships"] = [{"additional":"metadata"}]
        self.assertEqual(M["diagnose_sbom"](before,json.dumps(rewrite).encode(),receipt),
                         "sbom-diff-not-explained-by-pinned-brew-creation-rewrite")
        rewrite["relationships"] = []
        rewrite["creationInfo"]["creators"] = ["Tool: unknown"]
        self.assertEqual(M["diagnose_sbom"](before,json.dumps(rewrite).encode(),receipt),
                         "sbom-diff-not-explained-by-pinned-brew-creation-rewrite")

    def test_same_local_bottle_diagnostic_does_not_admit_known_sbom_rewrite(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d).resolve()
            base = {"creationInfo":{"created":"2025-06-02T00:00:00Z","creators":["old"],"licenseListVersion":"3.26"},
                    "packages":[{"id":"source","versionInfo":"1.0.7"}],"relationships":[]}
            changed = json.loads(json.dumps(base))
            changed["creationInfo"]["created"] = "2026-01-01T00:00:00Z"
            changed["creationInfo"]["creators"] = ["Tool: https://github.com/Homebrew/brew@7.0.19"]
            pinned_text={name:b"synthetic regular text\n" for name in M["A"]["SOURCE_FILES"]}
            pins={name:M["sha"](data) for name,data in pinned_text.items()}
            self.addCleanup(patch.stopall)
            patch.dict(M["A"]["SOURCE_FILES"],pins).start()
            receipt=b'{"poured_from_bottle":true,"built_as_bottle":true,"runtime_dependencies":[],"time":1767225600,"source":{"versions":{"stable":"1.0.7"}}}'
            payload=pinned_text | {M["LIB"]:S["normal"](),M["A"]["RECIPE"]:b"# synthetic recipe\n",
                                   M["RECEIPT"]:b"{}\n","sbom.spdx.json":json.dumps(base).encode()}
            bottle=p/M["ARCHIVE"]; bottle.write_bytes(S["pack"](payload))
            metadata=p/M["META"]; metadata.write_bytes(b"{}\n")
            digest=M["sha"](bottle.read_bytes())
            files,archive=M["A"]["inspect_bottle"](bottle.read_bytes(),digest)
            witness={"bottle_sha256":digest,"bottle_metadata_sha256":M["sha"](metadata.read_bytes()),
                     "files":files,"archive":archive}
            keg=p/M["A"]["ROOT"]
            for name,data in payload.items():
                target=keg/name
                target.parent.mkdir(parents=True,exist_ok=True)
                target.write_bytes(data)
            (keg/M["RECEIPT"]).write_bytes(receipt)
            (keg/"sbom.spdx.json").write_bytes(json.dumps(changed,indent=2).encode())
            with self.assertRaisesRegex(ValueError,"poured payload bytes differ"):
                M["verify_pour"](keg,bottle,metadata,witness)
            observation=M["diagnose_pour"](keg,bottle,metadata,witness)
            self.assertEqual(observation,{
                "candidate":"exact-bottle-sidecar-and-witness","tree":"exact-regular-tree",
                "receipt":"exact-poured-receipt","archive":"exact-archive-bytes",
                "payload_text":"exact-immutable-text","embedded_recipe":"exact-embedded-recipe",
                "sbom":"sbom-only-pinned-brew-creation-rewrite",
            })
            # A metadata-only change to an ar header stays rejected even if all object rows match.
            library=bytearray((keg/M["LIB"]).read_bytes())
            library[8+16]=ord("1")
            (keg/M["LIB"]).write_bytes(library)
            (keg/M["RECEIPT"]).write_bytes(receipt.replace(b'"runtime_dependencies":[]',b'"runtime_dependencies":["x"]'))
            (keg/"LICENSE").write_bytes(b"changed license\n")
            observation=M["diagnose_pour"](keg,bottle,metadata,witness)
            self.assertEqual(observation["archive"],"archive-container-changed-members-same")
            self.assertEqual(observation["receipt"],"runtime-dependency-list-not-empty")
            self.assertEqual(observation["payload_text"],"license-bytes-disagree")
            (keg/"PRIVATE-DO-NOT-RELAY").write_text("do not leak")
            observation=M["diagnose_pour"](keg,bottle,metadata,witness)
            self.assertEqual(observation["tree"],"unexpected-file")
            self.assertNotIn("PRIVATE",json.dumps(observation))
            metadata.write_text("different sidecar")
            observation=M["diagnose_pour"](keg,bottle,metadata,witness)
            self.assertEqual(observation["candidate"],"sidecar-bytes-changed")
            self.assertEqual(observation["tree"],"not-inspected")


if __name__=="__main__":
    unittest.main()
