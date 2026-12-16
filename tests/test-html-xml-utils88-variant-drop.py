from pathlib import Path
from runpy import run_path
import io
import json
import tarfile
import tempfile
import unittest
from unittest.mock import patch

M=run_path(str(Path(__file__).resolve().parents[1]/"scripts/check-html-xml-utils88-variant-drop.py"))
ROOT=M["ROOT"]
DERIVED="1"*40
SOURCE_RECIPE=Path("/isolated/core/Formula/h/html-xml-utils.rb")
ARCHIVE=Path("/isolated/candidate/html-xml-utils--8.8.arm64_monterey.bottle.tar.gz")
LICENSE=b"W"*2202
RECIPE=b"synthetic exact derived recipe"
DIFF=b"synthetic exact dated packaging diff"
WITNESS={b"_iconv",b"_iconv_open",b"_iconv_close"}


def receipt():
    return {"homebrew_version":"7.0.19","arch":"arm64","built_as_bottle":True,"poured_from_bottle":False,
            "loaded_from_api":False,"runtime_dependencies":[],"changed_files":[],"linkage_files":[],
            "binary_relocation_files":[],"time":None,
            "source":{"tap_git_head":DERIVED,"tap":"homebrew/core","spec":"stable","versions":{"stable":"8.8"},
                      "path":str(SOURCE_RECIPE)}}


def files():
    out={".brew/html-xml-utils.rb":(RECIPE,0o644),"COPYING":(LICENSE,0o644),M["DOC"]+"COPYING":(LICENSE,0o644),
         M["NOTICE"]:(M["NOTICE_BYTES"],0o644),M["PATCH"]:(DIFF,0o644),
         M["RECEIPT"]:(json.dumps(receipt()).encode(),0o644),
         M["SBOM"]:(b'{"spdxVersion":"SPDX-2.3"}',0o644),"bin/hxcite-mkbib":(b"#!/bin/sh\nexit 0\n",0o555)}
    out.update({"bin/"+n:(b"synthetic mocked Mach-O in parser test",0o555) for n in M["BIN"]})
    return out


def archive(contents,add_link=False):
    stream=io.BytesIO()
    with tarfile.open(fileobj=stream,mode="w:gz",format=tarfile.USTAR_FORMAT) as t:
        dirs={ROOT}|{ROOT+"/"+str(p) for n in contents for p in Path(n).parents if p!=Path(".")}
        for d in sorted(dirs):
            m=tarfile.TarInfo(d)
            m.mode=0o755
            m.type=tarfile.DIRTYPE
            t.addfile(m)
        for n,(raw,mode) in sorted(contents.items()):
            m=tarfile.TarInfo(ROOT+"/"+n)
            m.size=len(raw)
            m.mode=mode
            t.addfile(m,io.BytesIO(raw))
        if add_link:
            m=tarfile.TarInfo(ROOT+"/unexpected")
            m.type=tarfile.SYMTYPE
            m.linkname="/tmp/out"
            t.addfile(m)
    return stream.getvalue()


def meta(data,cellar="any_skip_relocation"):
    return json.dumps({"html-xml-utils":{"formula":{"name":"html-xml-utils","pkg_version":"8.8","license":"W3C",
                "tap_git_path":"Formula/h/html-xml-utils.rb","tap_git_revision":DERIVED},
           "bottle":{"cellar":cellar,"rebuild":0,"tags":{"arm64_monterey":{
                "sha256":M["sha"](data),"filename":"html-xml-utils-8.8.arm64_monterey.bottle.tar.gz",
                "local_filename":ARCHIVE.name,"tab":{"runtime_dependencies":[],"changed_files":[]}}}}}}).encode()


class VariantDropTest(unittest.TestCase):
    def drop(self,data,metadata=None):
        with patch.dict(M["inspect_drop"].__globals__,{"COPYING":M["sha"](LICENSE)}):
            return M["inspect_drop"](data,metadata or meta(data),RECIPE,DIFF,DERIVED,lambda _:WITNESS)

    def test_positive_drop_is_derived_and_records_exact_packaging(self):
        data=archive(files())
        result=self.drop(data)
        self.assertFalse(result["release_eligible"])
        self.assertFalse(result["repour_verified"])
        self.assertFalse(result["stock_outputs_byte_identical"])
        self.assertEqual(result["dependencies"],{})
        a,b=result["packaging_additions"]
        self.assertEqual((a["member_path"],a["mode"],a["sha256"],a["date_utc"]),
                         (M["NOTICE"],"0644",M["sha"](M["NOTICE_BYTES"]),"2026-12-16"))
        self.assertEqual((b["member_path"],b["mode"],b["sha256"]), (M["PATCH"],"0644",M["sha"](DIFF)))

    def test_refuses_original_or_modified_variant_notice_extra_and_link(self):
        for n,entry in ((M["NOTICE"],(b"same words but missing date",0o644)),
                        (M["PATCH"],(DIFF,0o755)),(".brew/html-xml-utils.rb",(b"original upstream recipe",0o644)),
                        ("share/doc/html-xml-utils/extra.txt",(b"unexpected extra package input",0o644))):
            contents=files()
            contents[n]=entry
            with self.assertRaises(M["Refusal"]):
                self.drop(archive(contents))
        with self.assertRaises(M["Refusal"]):
            self.drop(archive(files(),add_link=True))
        data=archive(files())
        with self.assertRaises(M["Refusal"]):
            self.drop(data,meta(data,cellar="/opt/homebrew/Cellar"))

    def test_refuses_source_revision_or_additional_runtime_dep(self):
        for changes in ({"source":{"tap_git_head":M["CORE"]}},
                       {"runtime_dependencies":[{"full_name":"libiconv"}]}):
            contents=files()
            r=receipt()
            r.update(changes)
            contents[M["RECEIPT"]]=(json.dumps(r).encode(),0o644)
            with self.assertRaises(M["Refusal"]):
                self.drop(archive(contents))

    def test_repour_exact_payload_dated_notice_receipt_and_SBOM(self):
        contents=files()
        data=archive(contents)
        with tempfile.TemporaryDirectory() as tmp:
            keg=Path(tmp).resolve()
            for path,(b,mode) in contents.items():
                target=keg/path
                target.parent.mkdir(parents=True,exist_ok=True)
                target.write_bytes(b)
                target.chmod(mode)
            # The fixture models stock Brew's 0755 keg directories. Hosted
            # orchestration deliberately has umask 077; the temporary root
            # stays private. Set only fixture descendants, not the runner.
            for directory in (p for p in keg.rglob("*") if p.is_dir()):
                directory.chmod(0o755)
            r=receipt()
            r.update({"poured_from_bottle":True,"time":1250})
            r["source"]["path"]=str(ARCHIVE)
            (keg/M["RECEIPT"]).write_text(json.dumps(r))
            def check():
                M["repour_snapshot"](data,keg,SOURCE_RECIPE,ARCHIVE,1249,1300,lambda _:WITNESS)
            check()
            (keg/"bin").chmod(0o700)
            with self.assertRaisesRegex(M["Refusal"],"repour-directory-mode"):
                check()
            (keg/"bin").chmod(0o755)
            M["fresh_payload_snapshot"](data,keg)
            changed=keg/"bin/hxindex"
            original=changed.read_bytes()
            changed.chmod(0o755)
            changed.write_bytes(b"unexpected changed fresh binary")
            with self.assertRaisesRegex(M["Refusal"],"fresh-built-archive-payload-mismatch"):
                M["fresh_payload_snapshot"](data,keg)
            changed.write_bytes(original)
            changed.chmod(0o555)
            r["runtime_dependencies"]=[{"full_name":"curl"}]
            (keg/M["RECEIPT"]).write_text(json.dumps(r))
            with self.assertRaisesRegex(M["Refusal"],"repour-stock-receipt"):
                check()
            M["fresh_payload_snapshot"](data,keg)
            changed=keg/"bin/hxindex"
            original=changed.read_bytes()
            changed.chmod(0o755)
            changed.write_bytes(b"unexpected changed fresh binary")
            with self.assertRaisesRegex(M["Refusal"],"fresh-built-archive-payload-mismatch"):
                M["fresh_payload_snapshot"](data,keg)
            changed.write_bytes(original)
            changed.chmod(0o555)
            r["runtime_dependencies"]=[]
            r["unexpected"]="not an authorized stock transform"
            (keg/M["RECEIPT"]).write_text(json.dumps(r))
            with self.assertRaisesRegex(M["Refusal"],"receipt-unknown-change"):
                check()
            del r["unexpected"]
            (keg/M["RECEIPT"]).write_text(json.dumps(r))
            (keg/M["SBOM"]).write_text('{"spdxVersion":"SPDX-2.3","creationInfo":{"changed":true}}')
            with self.assertRaisesRegex(M["Refusal"],"sbom-mutation"):
                check()


if __name__=="__main__":
    unittest.main()
