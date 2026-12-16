#!/usr/bin/env python3
import gzip
import importlib.util
import io
import json
import lzma
import tempfile
import tarfile
import unittest
from pathlib import Path
from unittest.mock import patch

s=importlib.util.spec_from_file_location("replay",Path(__file__).resolve().parents[1]/"scripts/reviewed-stable-source-replay.py")
m=importlib.util.module_from_spec(s);s.loader.exec_module(m)


def make_tar(rows, kind):
    buf=io.BytesIO()
    with tarfile.open(fileobj=buf,mode="w") as t:
        for name,data in rows:
            v=tarfile.TarInfo(name)
            if data is None:
                v.type=tarfile.SYMTYPE
                v.linkname="/should-not-follow"
                t.addfile(v)
            else:
                v.size=len(data)
                t.addfile(v,io.BytesIO(data))
    return lzma.compress(buf.getvalue()) if kind=="xz" else gzip.compress(buf.getvalue())


class SourceReplay(unittest.TestCase):
    def setUp(self):
        d=tempfile.TemporaryDirectory();self.addCleanup(d.cleanup)
        self.local=Path(d.name).resolve()
        self.license=("qbe-1.3/LICENSE",b"synthetic license bytes")
        self.raw,self.spec=self.fixture([self.license])
        self.binding=m.provenance(self.spec,"c"*64,{"repository":m.REPO,"run_id":4,"run_attempt":1,
             "workflow":"synthetic trusted in-run workflow","head_sha":"a"*40})

    def fixture(self, rows, kind="xz"):
        raw=make_tar(rows,kind)
        spec={**m.QBE,"archive_bytes":len(raw),"archive_sha256":m.sha(raw),"archive_encoding":kind,
              "notice":{**m.QBE["notice"],"size":len(self.license[1]),"sha256":m.sha(self.license[1])}}
        return raw,spec

    def test_only_declared_opt_in_qbe_and_exact_formula_shape(self):
        lock=Path(__file__).resolve().parents[1]/"locks/qbe-1.3-reviewed-stable-source-replay.json"
        self.assertEqual(m.scope(lock,"qbe")[0],m.QBE)
        with self.assertRaisesRegex(ValueError,"unreviewed"):
            m.scope(lock,"entr")
        spec=self.spec
        line=(f'class Qbe < Formula\n  url "{spec["stable_https_url"]}"\n'
              f'  sha256 "{spec["archive_sha256"]}"\n  license "MIT"\n')
        for chunk in ("", '  resource "extra" do\n  end\n',
                      '  patch :DATA\n', '  mirror "https://anything.invalid"\n'):
            code=(line+chunk+"end\n").encode()
            if not chunk:
                m.verify_recipe(code,{**spec,"recipe_sha256":m.sha(code)})
            else:
                with self.assertRaisesRegex(ValueError,"scope-resource"):
                    m.verify_recipe(code,{**spec,"recipe_sha256":m.sha(code)})
        bad=line.replace("c9x.me","mirror.invalid").encode()
        with self.assertRaisesRegex(ValueError,"original-stable"):
            m.verify_recipe(bad,{**spec,"recipe_sha256":m.sha(bad)})

    def test_archives_exact_bytes_only_and_bounded_types_notice(self):
        for kind in ("xz","gz"):
            raw,spec=self.fixture([self.license],kind)
            m.check_archive(raw,spec)
        with self.assertRaisesRegex(ValueError,"compressed-source"):
            m.check_archive(self.raw+b"x",self.spec)
        with self.assertRaisesRegex(ValueError,"inflated"):
            m.check_archive(self.raw,{**self.spec,"max_inflated_bytes":256})
        for row,code in ((("qbe-1.3/../../foreign",b"x"),"path-or-count"),
                         (("qbe-1.3/link",None),"member-type"),
                         (("qbe-1.3/token",b"-----BEGIN PRIVATE KEY-----"),"member-content"),
                         (self.license,"path-or-count")):
            input_,scope=self.fixture([self.license,row])
            with self.subTest(row=row[0]),self.assertRaisesRegex(ValueError,code):
                m.check_archive(input_,scope)

    def test_tls_no_redirect_proof_and_same_attempt_transport_only(self):
        stable=self.spec["stable_https_url"]
        m.verify_http_provenance(f"200 {stable} 0 0\n".encode(),self.spec)
        for wrong in (f"200 {stable} 1 0",f"200 {stable} 0 20","200 https://mirror.invalid/qbe.tar.xz 0 0"):
            with self.assertRaisesRegex(ValueError,"tls-verified"):
                m.verify_http_provenance(wrong.encode(),self.spec)
        d=self.local/"transfer";d.mkdir()
        (d/self.spec["archive_basename"]).write_bytes(self.raw)
        prov=d/m.PROVENANCE
        prov.write_text(json.dumps(self.binding))
        self.assertEqual(m.transport_payload(d,self.spec,self.binding),self.raw)
        prov.write_text(json.dumps({**self.binding,"identity":{**self.binding["identity"],"run_attempt":2}}))
        with self.assertRaisesRegex(ValueError,"same-run"):
            m.transport_payload(d,self.spec,self.binding)
        (d/"unexpected.bottle.tar.gz").write_text("unapproved file")
        with self.assertRaisesRegex(ValueError,"transport-not-only"):
            m.transport_payload(d,self.spec,self.binding)

    def test_exact_path_pre_post_hash_and_one_verbose_fulfilled_row(self):
        cache=self.local/"cache";cache.mkdir()
        target=m.seed(cache,self.raw,self.spec)
        self.assertEqual(target.name,m.sha(self.spec["stable_https_url"].encode())+"--qbe-1.3.tar.xz")
        before=m.pre_replay(cache,self.spec,str(target),self.binding)
        log=("\033[34m==>\033[0m \033[1mDownload locations\033[0m\n"+str(target)+"\n").encode()
        after=m.post_replay(cache,self.spec,str(target),self.binding,before,log)
        self.assertEqual(after["pre_fetch_source_sha256"],after["post_fetch_source_sha256"])
        self.assertFalse(after["build_or_test_performed"])
        for wrong in (log+b"/tmp/another\n",log.replace(b"Download locations",b"Downloading"),
                      log.replace(str(target).encode(),b"/tmp/another")):
            with self.assertRaisesRegex(ValueError,"exact-brew|only-exact-source"):
                m.post_replay(cache,self.spec,str(target),self.binding,before,wrong)
        with self.assertRaisesRegex(ValueError,"reported-post"):
            m.post_replay(cache,self.spec,str(target),self.binding,{**before,"source_sha256":"f"*64},log)
        with self.assertRaisesRegex(ValueError,"cache-not-actually-empty"):
            m.seed(cache,self.raw,self.spec)
        target.write_bytes(b"different received source")
        with self.assertRaisesRegex(ValueError,"compressed-source"):
            m.post_replay(cache,self.spec,str(target),self.binding,before,log)

    def test_runtime_identity_cannot_accept_another_attempt_repo_or_workflow(self):
        flow=f"{m.REPO}/{m.QBE['workflow']}@{m.QBE['branch']}"
        env={"GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted",
             "GITHUB_REPOSITORY":m.REPO,"GITHUB_REF":m.QBE["branch"],"GITHUB_WORKFLOW_REF":flow,
             "GITHUB_SHA":"a"*40,"GITHUB_WORKFLOW_SHA":"a"*40,"GITHUB_RUN_ID":"44","GITHUB_RUN_ATTEMPT":"1"}
        with patch.object(m.platform,"system",return_value="Linux"),patch.object(m.platform,"machine",return_value="x86_64"):
            host={("Linux","x86_64")}
            self.assertEqual(m.identity(m.QBE,env,host)["run_attempt"],1)
            for overrides in ({"GITHUB_WORKFLOW_REF":"elsewhere"},{"RUNNER_ENVIRONMENT":"self-hosted"},
                              {"GITHUB_REPOSITORY":"elsewhere/elsewhere"},{"GITHUB_SHA":"b"*40}):
                with self.assertRaisesRegex(ValueError,"exact-hosted"):
                    m.identity(m.QBE,{**env,**overrides},host)


if __name__=="__main__":
    unittest.main()
