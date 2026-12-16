#!/usr/bin/env python3
import importlib.util
import io
from contextlib import redirect_stdout, redirect_stderr
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

s=importlib.util.spec_from_file_location("gate",Path(__file__).resolve().parents[1]/"scripts/check-fixed-chibi-scheme-public-preview.py")
m=importlib.util.module_from_spec(s);s.loader.exec_module(m)


class Preview(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.pending={**m.PINS,"state":"pending","core_sha":None,"release_recipe_sha256":None}
        self.ready={**self.pending,"state":"ready","core_sha":"a"*40,"release_recipe_sha256":"a"*64}

    def test_pending_exact_parent_and_head_review_required(self):
        self.assertEqual(m.lock_check(self.pending,pending=True),"pending")
        self.assertEqual(m.lock_check(self.ready),"ready")
        for obj,err in ((self.pending,"independently"),({**self.pending,"core_sha":"a"*40},"partial"),
                        ({**self.ready,"core_parent":"b"*40},"scope"),({**self.ready,"core_sha":m.PARENT},"independently")):
            with self.subTest(shape=obj["state"]),self.assertRaisesRegex(ValueError,err):
                m.lock_check(obj,pending=obj.get("core_sha") is not None)

    def this_hosted_run(self):
        return {"GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","GITHUB_REPOSITORY":m.pkg.REPO,
                "GITHUB_REF":m.WORKFLOW_BRANCH,"GITHUB_WORKFLOW_REF":f"{m.pkg.REPO}/{m.WORKFLOW_PATH}@{m.WORKFLOW_BRANCH}",
                "GITHUB_SHA":"b"*40,"GITHUB_WORKFLOW_SHA":"b"*40,"GITHUB_RUN_ID":"42","GITHUB_RUN_ATTEMPT":"1"}

    def test_receipt_rejects_previous_attempt_workflow_head_and_different_lock(self):
        env=self.this_hosted_run()
        raw=json.dumps(self.ready).encode()
        digest=m.public_receipt(self.ready,raw,env)
        m.require_public_receipt(digest,self.ready,raw,env)
        for candidate, changed in ((None,{}),(digest,{"GITHUB_RUN_ID":"43"}),(digest,{"GITHUB_RUN_ATTEMPT":"2"}),
                                   (digest,{"GITHUB_SHA":"c"*40,"GITHUB_WORKFLOW_SHA":"c"*40})):
            with self.subTest(changed=changed),self.assertRaisesRegex(ValueError,"Missing or stale"):
                m.require_public_receipt(candidate,self.ready,raw,{**env,**changed})
        for changed in ({"RUNNER_ENVIRONMENT":"self-hosted"},{"GITHUB_WORKFLOW_REF":"unrelated.yml"},
                        {"GITHUB_WORKFLOW_SHA":"c"*40},{"GITHUB_REPOSITORY":"fork/homebrew-12"}):
            with self.subTest(changed=changed),self.assertRaisesRegex(ValueError,"same-workflow"):
                m.require_public_receipt(digest,self.ready,raw,{**env,**changed})
        with self.assertRaisesRegex(ValueError,"Missing or stale"):
            m.require_public_receipt(digest,self.ready,raw+b"\n",env)
        changed={**self.ready,"release_recipe_sha256":"f"*64}
        with self.assertRaisesRegex(ValueError,"Missing or stale"):
            m.require_public_receipt(digest,changed,json.dumps(changed).encode(),env)
        with self.assertRaisesRegex(ValueError,"lock bytes changed"):
            m.public_receipt(changed,raw,env)

    def test_public_cli_cannot_issue_receipt_until_all_body_verification_passes(self):
        lk=self.root/"synthetic-lock.json"
        lk.write_text(json.dumps(self.ready))
        env=self.this_hosted_run()
        args=["preview","public-bodies","--lock",str(lk),"--assets",str(self.root/"fake"),"--release-api",str(self.root/"fake-api")]
        output=io.StringIO()
        with patch.object(m.os,"environ",env),patch("sys.argv",args),redirect_stdout(output):
            with patch.object(m,"verify_release",side_effect=ValueError("damaged source or body")),redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as error:
                    m.main()
                self.assertEqual(error.exception.code,1)
            self.assertEqual(output.getvalue(),"")
            with patch.object(m,"verify_release",return_value=({},b"synthetic")) as verify:
                m.main()
                verify.assert_called_once()
        self.assertEqual(output.getvalue().strip(),m.public_receipt(self.ready,lk.read_bytes(),env))

    def test_mac_cli_has_no_registry_fallback_when_proof_is_missing(self):
        lk=self.root/"synthetic-lock.json"
        lk.write_text(json.dumps(self.ready))
        args=["preview","recipes","--lock",str(lk),"--assets",str(self.root/"fake"),"--release-api",str(self.root/"fake-api")]
        with patch("sys.argv",args),patch.object(m,"verify_release") as verify,patch.object(m,"verify_core") as core,redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                m.main()
            verify.assert_not_called()
            core.assert_not_called()

    def test_public_registry_must_match_fixed_https_assets_and_draft_rejected(self):
        z=self.root/"assets";z.mkdir()
        sums={}
        for k in m.ASSETS:
            f=z/k;f.write_bytes(k.encode())
            if k!="SHA256SUMS": sums[k]=m.p.hash_file(f)
        rows=[{"name":n,"state":"uploaded","digest":"sha256:"+(m.SUMS if n=="SHA256SUMS" else sums[n]),
               "browser_download_url":m.pkg.ROOT+"/"+n,"size":(z/n).stat().st_size} for n in m.ASSETS]
        doc={"tag_name":m.pkg.RELEASE_TAG,"draft":False,"prerelease":True,
             "html_url":f"https://github.com/{m.pkg.REPO}/releases/tag/{m.pkg.RELEASE_TAG}","assets":rows}
        m.release_metadata(doc,sums,z)
        with self.assertRaisesRegex(ValueError,"exact public"):
            m.release_metadata({**doc,"draft":True},sums,z)
        with self.assertRaisesRegex(ValueError,"unrelated"):
            m.release_metadata({**doc,"assets":rows+[rows[0]]},sums,z)
        rows[0]["browser_download_url"]="https://wrong.example/"+rows[0]["name"]
        with self.assertRaisesRegex(ValueError,"registry differs"):
            m.release_metadata(doc,sums,z)

    def test_sums_reject_unknown_and_duplicate_members(self):
        raw="".join("a"*64+"  "+f+"\n" for f in sorted(m.ASSETS-{"SHA256SUMS"})).encode()
        self.assertEqual(set(m.sums_checked(raw)),m.ASSETS-{"SHA256SUMS"})
        for bad in (raw+raw.splitlines(keepends=True)[0],raw+b"a"*64+b"  ../anything\n",raw[:raw.index(b"\n")+1]):
            with self.subTest(present=len(bad)),self.assertRaisesRegex(ValueError,"checksum"):
                m.sums_checked(bad)

    def git(self,*args):
        return subprocess.check_output(["git","-C",str(self.root),*args],stderr=subprocess.DEVNULL).decode().strip()

    def test_only_named_core_git_recipe_and_exact_parent(self):
        self.git("init","-q")
        self.git("config","user.email","test@example.invalid")
        self.git("config","user.name","test")
        f=self.root/m.c.RECIPE;f.parent.mkdir(parents=True)
        f.write_bytes(b"synthetic original")
        original=m.p.hash_file(f)
        self.git("add",".");self.git("commit","-qm","initial")
        parent=self.git("rev-parse","HEAD")
        f.write_bytes(b"synthetic verified public recipe")
        final=f.read_bytes()
        self.git("commit","-qam","only Chibi")
        head=self.git("rev-parse","HEAD")
        lock={**self.ready,"core_sha":head,"core_parent":parent,"core_parent_recipe_sha256":original,
              "release_recipe_sha256":m.p.digest(final)}
        with self.subTest("parent recipe binds separately from original build recipe"):
            m.verify_core(lock,self.root,final)
            m.verify_core(lock,self.root)
            with self.assertRaisesRegex(ValueError,"exact final HTTPS"):
                m.verify_core({**lock,"release_recipe_sha256":"f"*64},self.root)
            with self.assertRaisesRegex(ValueError,"parent bytes"):
                m.verify_core({**lock,"core_parent_recipe_sha256":m.c.RECIPE_SHA},self.root,final)
            with self.assertRaisesRegex(ValueError,"exact single parent"):
                m.verify_core({**lock,"core_parent":"c"*40},self.root,final)
            f.write_bytes(final+b"drift")
            with self.assertRaisesRegex(ValueError,"dirty"):
                m.verify_core(lock,self.root,final)
            with self.assertRaisesRegex(ValueError,"dirty"):
                m.verify_core(lock,self.root)
            f.write_bytes(final)
            (self.root/"extra").write_text("unrelated")
            self.git("add",".");self.git("commit","-qm","unrelated")
            with self.assertRaisesRegex(ValueError,"unrelated"):
                m.verify_core({**lock,"core_sha":self.git("rev-parse","HEAD"),"core_parent":head},self.root,final)

    def test_exact_fixed_selector_metadata_and_ordinary_fetch_cache(self):
        row={"url":m.ORDINARY_BOTTLE_URL,"cellar":m.d.CELLAR}
        f={"name":m.c.FORMULA,"tap":"homebrew/core","revision":0,"versions":{"stable":m.c.VERSION},
           "bottle":{"stable":{"root_url":m.pkg.ROOT,"files":{m.d.TARGET:row}}}}
        z=self.root/"cache";dl=z/"downloads";dl.mkdir(parents=True)
        fbytes=b"synthetic exact public bottle"
        with patch.dict(m.pkg.proof.APPROVED,archive_sha256=m.p.digest(fbytes)):
            row["sha256"]=m.pkg.proof.APPROVED["archive_sha256"]
            m.metadata({"formulae":[f]})
            with self.assertRaisesRegex(ValueError,"unexpected namespace"):
                m.metadata({"formulae":[{**f,"tap":"other/tap"}]})
            fpath=dl/(m.p.digest(m.ORDINARY_BOTTLE_URL.encode())+"--"+m.pkg.BOTTLE)
            fpath.write_bytes(fbytes)
            log=self.root/"fetch"; log.write_text("Downloading "+m.ORDINARY_BOTTLE_URL)
            m.cached_exact(z,log)
            (dl/"source.tar.gz").write_text("source fallback")
            with self.assertRaisesRegex(ValueError,"no source"):
                m.cached_exact(z,log)

    def test_requires_poured_receipt_and_expected_version(self):
        keg=self.root/"Cellar/chibi-scheme/0.12";keg.mkdir(parents=True)
        receipt=keg/"INSTALL_RECEIPT.json"; log=self.root/"install.log"
        log.write_text("==> Pouring "+m.pkg.BOTTLE)
        good={"poured_from_bottle":True,"installed_on_request":True,"installed_as_dependency":False,
              "loaded_from_api":False,"runtime_dependencies":[],"source":{"tap":"homebrew/core","spec":"stable",
              "versions":{"stable":m.c.VERSION}}}
        receipt.write_text(json.dumps(good))
        m.receipt(keg,log)
        for bad in ({**good,"poured_from_bottle":False},{**good,"runtime_dependencies":["unexpected"]}):
            receipt.write_text(json.dumps(bad))
            with self.assertRaisesRegex(ValueError,"did not record"):
                m.receipt(keg,log)
        receipt.write_text(json.dumps(good))
        log.write_text("==> Building chibi-scheme from source")
        with self.assertRaisesRegex(ValueError,"does not prove"):
            m.receipt(keg,log)


if __name__=="__main__":
    unittest.main()
