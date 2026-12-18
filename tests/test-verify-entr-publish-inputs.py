#!/usr/bin/env python3
import gzip, importlib.util, io, json, os, stat, sys, tarfile, tempfile, unittest, zipfile
from pathlib import Path
from unittest.mock import patch
sp=importlib.util.spec_from_file_location("publisher",Path(__file__).resolve().parents[1]/"scripts/verify-entr-publish-inputs.py")
p=importlib.util.module_from_spec(sp);sp.loader.exec_module(p)
g=p.g
def j(x): return json.dumps(x).encode()
def pack(root, files):
    f=io.BytesIO()
    with tarfile.open(fileobj=f,mode="w") as t:
        for n,v in files.items():
            m=tarfile.TarInfo(root+"/"+n);m.size=len(v);t.addfile(m,io.BytesIO(v))
    return gzip.compress(f.getvalue())
def zipped(path, files):
    with zipfile.ZipFile(path,"w") as z:
        for n,v in files.items(): z.writestr(n,v)
class Verify(unittest.TestCase):
    def test_artifact_binding(self):
        pin=p.CANDIDATE
        w={"id":p.RUN,"head_sha":p.HEAD,"head_branch":p.BRANCH,"repository_id":p.REPO_ID,"head_repository_id":p.REPO_ID}
        a=dict(id=pin[0],name=pin[1],size_in_bytes=pin[2],digest="sha256:"+pin[3],expired=False,workflow_run=w)
        p.check_artifact(a,pin)
        for delta in ({"id":42},{"expired":True},{"digest":"sha256:"+"0"*64},{"workflow_run":w|{"head_sha":"0"*40}}):
            with self.assertRaises(p.Refused): p.check_artifact(a|delta,pin)
    def test_redirects(self):
        good="https://abc123.blob.core.windows.net/path?token=synthetic"
        self.assertEqual(p.signed_target(good),good)
        for bad in (good.replace("https","http"),good.replace(".net/",".net.example/"),
                    good.replace("/path","/path#x"), good+"\n",good.replace("https://","https://other@")):
            with self.assertRaises(p.Refused): p.signed_target(bad)
    def test_zip_rejects_unknown_unbounded_duplicate_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            w=Path(d);z=w/"a.zip"
            for bad in ({"../evil":b"a"},{"expected":b"x"*33000},{"expected":b""}):
                zipped(z,bad)
                with self.assertRaises(p.Refused):p.unzip_exact(z,{"expected"},w/"out")
            with zipfile.ZipFile(z,"w") as f:
                m=zipfile.ZipInfo("expected");m.create_system=3;m.external_attr=(stat.S_IFLNK|0o777)<<16
                f.writestr(m,b"/tmp/no")
            with self.assertRaises(p.Refused):p.unzip_exact(z,{"expected"},w/"out")
            zipped(z,{"dir/expected":b"abc"})
            p.unzip_exact(z,{"dir/expected"},w/"out")
            self.assertEqual((w/"out/dir/expected").read_bytes(),b"abc")
    def test_all_bytes_bound_and_only_expected_outputs(self):
        src_files={"LICENSE":b"ISC fixture\n","README.md":b"README fixture\n","entr.1":b"manual\n"}
        src=pack("entr-5.9",src_files)
        orig=b'class Entr < Formula\n  bottle do\n    sha256 original: "0"\n  end\nend\n'
        arm=b"\xcf\xfa\xed\xfe\x0c\x00\x00\x01fixture"
        digest=g.sha(src);notice=g.sha(src_files["LICENSE"]);recipe=g.sha(orig)
        brew="b8443ca5951c6e793802490f83ebfab3c45aa338"
        tar=pack("entr/5.9",{"LICENSE":src_files["LICENSE"],"README.md":src_files["README.md"],"share/man/man1/entr.1.gz":gzip.compress(src_files["entr.1"]),
             "bin/entr":arm,".brew/entr.rb":b"class Entr < Formula\nend\n",
             "INSTALL_RECEIPT.json":j({"runtime_dependencies":[],"poured_from_bottle":False}),
             "sbom.spdx.json":j(dict(SPDXID="SPDXRef-DOCUMENT",name="SBOM-SPDX-entr-5.9",packages=[
                dict(SPDXID="SPDXRef-Archive-entr-src",licenseConcluded="ISC",downloadLocation=g.SOURCE_URL,
                     checksums=[dict(algorithm="SHA256",checksumValue=digest)])]))})
        bsha=g.sha(tar)
        root=f"https://github.com/sclsj/homebrew-12/releases/download/monterey-arm64-batch-{p.RUN}"
        rendered=f'class Entr < Formula\n  bottle do\n    root_url "{root}"\n    sha256 cellar: :any_skip_relocation, arm64_monterey: "{bsha}"\n  end\nend\n'.encode()
        manifest=j(dict(schema=1,target="arm64_monterey",core_revision=g.CORE,status="ci-only-candidate-layout",release_root_url=root,run_id=p.RUN,
            bottles={"entr":dict(filename=g.FILENAME,version=g.VERSION,sha256=bsha,dependencies={},source_recipe_sha256=recipe,
                                 release_recipe_sha256=g.sha(rendered))}))
        layout={"assets/"+g.FILENAME:tar,"assets/manifest.json":manifest,
                "assets/SHA256SUMS":f"{bsha}  {g.FILENAME}\n".encode(),"core/"+g.RECIPE:rendered}
        built=dict(status="hosted-standard-entr-build-and-repour-passed",scope="ci-only",core_revision=g.CORE,
            formula="entr",version=g.VERSION,recipe_sha256=recipe,source_sha256=digest,source_license="ISC",source_notice_sha256=notice,
            whole_monterey_abi_verified=False,monterey_native_runtime_verified=False,legacy_named_install_verified=False,
            publication_authorized=False,brew_revision=brew,eligible_for_standard_local_export=True,reported_cellar="any_skip_relocation",
            bottle_sha256=bsha,bottle_size=len(tar),brew_metadata_sha256="c"*64)
        outcome=built|dict(status="ci-only-standard-local-candidate-verified-not-retained",standard_local_manifest_sha256=g.sha(manifest))
        replay=dict(status="entr-source-prefetch-offline-cache-replayed",scope="source-only",core_revision=g.CORE,recipe_sha256=recipe,
             source_https_url=g.SOURCE_URL,source_sha256=digest,brew_revision=brew,fulfilled_source_cache_path_verified=True,
             notice=dict(path="entr-5.9/LICENSE",license="ISC",sha256=notice,size=len(src_files["LICENSE"])))
        legacy=dict(status="fresh-reviewed-entr-standard-ci-candidate-retained-not-published",run_id=p.RUN,
             legacy_brew_revision=g.LEGACY_BREW,source_archive_sha256=digest,isc_notice_sha256=notice,bottle_sha256=bsha,
             original_brew_metadata_sha256=built["brew_metadata_sha256"],retained_exact_four_file_layout_sha256={k:g.sha(v) for k,v in layout.items()},
             named_legacy_pour_scope="disposable-hosted-arm64-macos-15-fake-monterey-12-standard-prefix",
             named_legacy_install_and_original_formula_test_passed=True,native_formula_test_network_denial_proven=True,
             native_test_loopback_recipe_sha256=g.sha(rendered.replace(root.encode(),g.LOOPBACK.encode())),
             native_loopback_control_sha256="a"*64,full_monterey_abi_verified=False,native_monterey_verified=False,publication_authorized=False)
        identity={"artifact_id":p.CANDIDATE[0],"artifact_sha256":p.CANDIDATE[3],"run_id":p.RUN,"run_attempt":1,
                  "head_sha":p.HEAD,"publication_authorized":False}
        with patch.multiple(g,SOURCE=digest,SOURCE_SIZE=len(src),NOTICE=notice,NOTICE_SIZE=len(src_files["LICENSE"]),RECIPE_SHA=recipe):
            for mutant in (None,"proof","identity","source","layout"):
                with self.subTest(mutant=mutant),tempfile.TemporaryDirectory() as d:
                    w=Path(d);out=w/"out";(w/"source").write_bytes(src if mutant!="source" else b"wrong")
                    (w/"orig").write_bytes(orig)
                    evidence={"source-replay.json":j(replay),"standard-build.json":j(built),"outcome.json":j(outcome),
                        "legacy-proof.json":j(legacy if mutant!="proof" else legacy|{"native_formula_test_network_denial_proven":False}),
                        "retained-artifact-identity.json":j(identity if mutant!="identity" else identity|{"run_attempt":2})}
                    zipped(w/f"{p.CANDIDATE[0]}.zip",layout if mutant!="layout" else layout|{"private.log":b"wrong"})
                    zipped(w/f"{p.EVIDENCE[0]}.zip",evidence)
                    if mutant:
                        with self.assertRaises((ValueError,p.Refused)):p.prepare(w,w/"source",w/"orig",out)
                        self.assertFalse(out.exists())
                    else:
                        p.prepare(w,w/"source",w/"orig",out)
                        self.assertEqual({x.name for x in out.iterdir()},p.PUBLISHABLE)
                        self.assertEqual((out/p.NOTICE_ASSET).read_bytes(),src_files["LICENSE"])
                        self.assertEqual((out/g.FILENAME).read_bytes(),tar)
                        for row in (out/"SHA256SUMS").read_text().splitlines():
                            h,n=row.split("  ")
                            self.assertEqual(g.sha((out/n).read_bytes()),h)
if __name__=="__main__":unittest.main(verbosity=2)

