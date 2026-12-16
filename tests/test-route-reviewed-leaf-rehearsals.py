import copy
import importlib.util
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

s=importlib.util.spec_from_file_location("routing",Path(__file__).resolve().parents[1]/"scripts/route-reviewed-leaf-rehearsals.py")
m=importlib.util.module_from_spec(s);s.loader.exec_module(m)


class Routing(unittest.TestCase):
    def setUp(self):
        self.rev="a"*40
        self.raw={}
        self.data={"inventory":{"schema":1,"core_revision":self.rev,"formula_count":0,"formulae":[]},
                   "catalog":{"schema":1,"status":"measured-brew-info-catalog","core_revision":self.rev,
                              "brew_sha":"b"*40,"measurement_run_id":123,"formulae":[],"invocation":{
                   "command":"brew info --json=v2","host_os":"macOS","host_arch":"arm64","fake_macos":"12.0",
                   "deploy_target":"12.0","no_install_from_api":True,"clean_pinned_checkouts":True}},
                   "evidence":{"schema":1,"baselines":{},"events":[]},
                   "quarantine":{"schema":1,"observations":[]},"reservations":[]}
        self.lock={"schema":1,"mode":m.MODE,"core_revision":self.rev,"target":"arm64_monterey","brew_sha":"b"*40,
                   "catalog_run_id":123,"input_sha256":{},"recipes":{}}
        self.add("first",official=True)
        self.add("second")
        self.add("waiting",sealed=False)

    def add(self,n,official=False,sealed=True,rebuild=0):
        path=f"Formula/{n[0]}/{n}.rb"
        url=f"https://example.net/{n}-1.0.tar.gz"
        src="c"*64; bid="d"*64; manifest="e"*64
        raw=f'class {n.title()} < Formula\n  url "{url}"\n  sha256 "{src}"\n  license "MIT"\n\n'
        if official:
            raw+='  bottle do\n'+(f'    rebuild {rebuild}\n' if rebuild else "")
            raw+=f'    manifest_sha256 "{manifest}"\n    sha256 cellar: :any, arm64_monterey: "{bid}"\n  end\n\n'
        raw+='  deny_network_access!\nend\n'
        self.raw[path]=raw.encode()
        review={"version":"1.0","path":path,"recipe_sha256":m.p.digest(raw.encode()),"source_url":url,
                "source_sha256":src,"notices":[{"member":f"{n}-1.0/LICENSE","sha256":"f"*64}] if sealed else []}
        self.lock["recipes"][n]=review
        inv=self.data["inventory"];inv["formula_count"]+=1;inv["formulae"].append({"formula":n,"path":path})
        row={"full_name":n,"name":n,"tap":"homebrew/core","tap_git_head":self.rev,"ruby_source_path":path,
             "ruby_source_checksum":{"sha256":review["recipe_sha256"]},"versions":{"stable":"1.0"},
             "revision":0,"aliases":[],"disabled":False,"deprecated":False,"urls":{"stable":{"url":url,"checksum":src}}}
        row.update({k:[] for k in m.waves.META_FIELDS})
        if official:
            row["bottle"]={"stable":{"root_url":m.OFFICIAL,"rebuild":rebuild,"manifest_sha256":manifest,"files":{
              "arm64_monterey":{"url":f"{m.OFFICIAL}/{n}/blobs/sha256:{bid}","sha256":bid,"cellar":":any"}}}}
        self.data["catalog"]["formulae"].append(row)

    def inputs(self):
        raw={k:json.dumps(v).encode() for k,v in self.data.items()}
        self.lock["input_sha256"]={k:m.p.digest(v) for k,v in raw.items()}
        return raw

    def run_routing(self):
        return m.routing(self.lock,self.inputs(),lambda rev,path:self.raw[path])

    def test_positive_split_and_no_admission(self):
        out=self.run_routing()
        self.assertEqual(out["routes"]["review-existing-official-monterey-bytes-first"],["first"])
        self.assertEqual(out["routes"]["fresh-reviewed-source-leaf-rehearsal"],["second"])
        self.assertEqual(out["routes"]["notice-review-still-required"],["waiting"])
        self.assertFalse(out["build_or_publication_authorized"])
        self.assertFalse(out["per_formula"]["first"]["official_probe"]["official_bottle_reuse_admitted"])

    def test_disagreement_fails_closed_not_source_fallback(self):
        self.data["catalog"]["formulae"][0]["bottle"]["stable"]["files"]["arm64_monterey"]["sha256"]="a"*64
        self.assertEqual(self.run_routing()["per_formula"]["first"]["route"],"official-bottle-declaration-needs-review")
        self.data["catalog"]["formulae"][1]["urls"]["stable"]["checksum"]="b"*64
        self.assertEqual(self.run_routing()["per_formula"]["second"]["route"],"measured-stable-source-drift")

    def test_quarantine_public_and_reserved_rules_unchanged(self):
        self.data["quarantine"]["observations"].append({"target":m.p.TARGET,"formula":"first","state":"quarantined-fixture"})
        self.data["reservations"]=[{"schema":1,"target":m.p.TARGET,"formulas":{"second":{}}}]
        self.data["evidence"]["baselines"]["public-pilot"]={"waiting":{"sha256":"f"*64}}
        result=self.run_routing()["routes"]
        self.assertEqual(result,{"suppressed-quarantined":["first"],"suppressed-reserved":["second"],
                                 "suppressed-published":["waiting"]})

    def test_absent_measured_row_and_role_requirements_never_shortcut(self):
        self.data["catalog"]["formulae"][0]["uses_from_macos"]=["ncurses"]
        self.data["catalog"]["formulae"].pop(1)
        out=self.run_routing()["per_formula"]
        self.assertEqual(out["first"]["route"],"nonleaf-or-special-requirement-review")
        self.assertEqual(out["second"]["route"],"missing-measured-brew-row")

    def test_nonzero_historical_rebuild_needs_separate_review(self):
        self.add("later",official=True,rebuild=1)
        self.assertEqual(self.run_routing()["per_formula"]["later"]["route"],"nonzero-official-rebuild-review-required")

    def test_matched_all_is_explicit_review_and_mismatch_never_falls_back(self):
        path=self.lock["recipes"]["first"]["path"]
        raw=self.raw[path].replace(b"arm64_monterey:",b"all:")
        self.raw[path]=raw
        self.lock["recipes"]["first"]["recipe_sha256"]=m.p.digest(raw)
        f=self.data["catalog"]["formulae"][0]
        f["ruby_source_checksum"]["sha256"]=m.p.digest(raw)
        files=f["bottle"]["stable"]["files"]
        files["all"]=files.pop("arm64_monterey")
        route=self.run_routing()["per_formula"]["first"]
        self.assertEqual(route["route"],"official-all-platform-bottle-review-required")
        self.assertEqual(route["official_probe"]["tag"],"all")
        files.pop("all")
        self.assertEqual(self.run_routing()["per_formula"]["first"]["route"],"official-bottle-declaration-needs-review")
        files["all"]={}
        self.raw[path]=raw.replace(b"all:",b"arm64_sonoma:")
        sha=m.p.digest(self.raw[path])
        self.lock["recipes"]["first"]["recipe_sha256"]=f["ruby_source_checksum"]["sha256"]=sha
        self.assertEqual(self.run_routing()["per_formula"]["first"]["route"],"official-bottle-declaration-needs-review")

    def test_incomplete_all_platform_stanza_still_explicitly_deferred(self):
        path=self.lock["recipes"]["first"]["path"]
        raw=self.raw[path].replace(b"cellar: :any, arm64_monterey:",b"all:")
        self.raw[path]=raw
        sha=m.p.digest(raw)
        self.lock["recipes"]["first"]["recipe_sha256"]=sha
        f=self.data["catalog"]["formulae"][0]
        f["ruby_source_checksum"]["sha256"]=sha
        bottles=f["bottle"]["stable"]["files"]
        bottles["all"]=bottles.pop("arm64_monterey")
        self.assertEqual(self.run_routing()["per_formula"]["first"],{
            "route":"official-all-platform-bottle-review-required"})

    def test_offline_git_object_read_refuses_promisor_lazy_fetch(self):
        payload=b"class FromSource < Formula\nend\n"
        path="Formula/f/from-source.rb"
        with tempfile.TemporaryDirectory() as td:
            root=Path(td).resolve()
            source=root/"remote"
            partial=root/"partial"
            def run(*args,env=None):
                return subprocess.check_output(["git",*map(str,args)],stderr=subprocess.DEVNULL,env=env)
            run("init","-q",source)
            run("-C",source,"config","uploadpack.allowFilter","true")
            (source/path).parent.mkdir(parents=True)
            (source/path).write_bytes(payload)
            run("-C",source,"add",path)
            run("-C",source,"-c","user.name=Fixture","-c","user.email=fixture@example.invalid",
                "-c","commit.gpgsign=false","commit","-qm","Add stock fixture")
            rev=run("-C",source,"rev-parse","HEAD").decode().strip()
            run("clone","--filter=blob:none","--no-checkout",source.as_uri(),partial)
            self.assertEqual(run("-C",partial,"config","remote.origin.promisor").strip(),b"true")
            oid=run("-C",source,"rev-parse",rev+":"+path).decode().strip()
            marker=("?"+oid).encode()
            self.assertIn(marker,run("-C",partial,"rev-list","--objects","--missing=print",rev))
            with self.assertRaises(subprocess.CalledProcessError):
                m.load_git(partial,rev,path)
            self.assertIn(marker,run("-C",partial,"rev-list","--objects","--missing=print",rev))
            # Control: a deliberately enabled local-only transport can fill it.
            env=dict(os.environ)
            env.pop("GIT_NO_LAZY_FETCH",None)
            env["GIT_ALLOW_PROTOCOL"]="file"
            self.assertEqual(run("-C",partial,"cat-file","blob",rev+":"+path,env=env),payload)
            self.assertEqual(m.load_git(partial,rev,path),payload)

    def exact_legacy_sources(self):
        self.rev=m.LEGACY4417_DSL_CORE
        self.lock["core_revision"]=self.rev
        self.data["inventory"]["core_revision"]=self.rev
        self.data["catalog"]["core_revision"]=self.rev
        for row in self.data["catalog"]["formulae"]:
            row["tap_git_head"]=self.rev
        fixture=Path(__file__).with_name("fixtures")/"reviewed-leaf-legacy-dsl"
        cases={
            "ade":("0.1.2e","https://github.com/opencv/ade/archive/refs/tags/v0.1.2e.tar.gz",
                   "107711887d413127955d64a0e42974ec379c1ebb81832c79a21a9e3a2110e4bf"),
            "googletest":("1.18.0","https://github.com/google/googletest/archive/refs/tags/v1.18.0.tar.gz",
                          "6e3191c1455468b3fc35a417fb565c1c5071aee1b7e7f85e30cf48a98d37d8b5"),
            "primesieve":("13.0","https://github.com/kimwalisch/primesieve/archive/refs/tags/v13.0.tar.gz",
                          "e671f2925cc30efbdee3849bb6a8dacfe6b3402955e307577590091f7dbf811d"),
            "asyncplusplus":("1.2","https://github.com/Amanieu/asyncplusplus/archive/refs/tags/v1.2.tar.gz",
                            "0711c8db231bf3eb1066400f49ed73b5c3211a10eb3b8c3e64da3d5fdee8a4bf"),
        }
        for name,(version,url,source) in cases.items():
            self.add(name)
            item=self.lock["recipes"][name]
            raw=(fixture/(name+".rb")).read_bytes()
            sha=m.p.digest(raw)
            if name in m.LEGACY4417_DSL_PINS:
                self.assertEqual(m.LEGACY4417_DSL_PINS[name],(item["path"],sha))
                # An evidence assertion about the matched exact immutable
                # fixture only; no lookalike source scanning in the router.
                declaration=b"  compatibility_version "+(b"2" if name=="primesieve" else b"1")
                self.assertIn(declaration,raw.split(b"  bottle do",1)[0].splitlines())
            self.raw[item["path"]]=raw
            item.update(version=version,source_url=url,source_sha256=source,recipe_sha256=sha)
            row=self.data["catalog"]["formulae"][-1]
            row.update(ruby_source_checksum={"sha256":sha},versions={"stable":version},
                       build_dependencies=["cmake"],urls={"stable":{"url":url,"checksum":source}})

    def replace_measured_recipe(self,name,raw):
        review=self.lock["recipes"][name]
        sha=m.p.digest(raw)
        self.raw[review["path"]]=raw
        review["recipe_sha256"]=sha
        row=next(row for row in self.data["catalog"]["formulae"] if row["name"]==name)
        row["ruby_source_checksum"]={"sha256":sha}

    def test_exact_brew4417_route_preserves_host_only_control(self):
        self.exact_legacy_sources()
        result=self.run_routing()
        self.assertEqual(result["routes"][m.LEGACY4417_DSL_ROUTE],["ade","googletest","primesieve"])
        self.assertEqual(result["per_formula"]["asyncplusplus"]["route"],"nonleaf-or-special-requirement-review")
        self.assertFalse(result["build_or_publication_authorized"])

    def test_lookalikes_or_version_drift_do_not_inherit_hold(self):
        self.exact_legacy_sources()
        path=self.lock["recipes"]["ade"]["path"]
        original=self.raw[path]
        self.raw[path]=original+b"# modified after review\n"
        self.assertEqual(self.run_routing()["per_formula"]["ade"]["route"],"stale-core-recipe-or-version")
        for replacement in (
            b"  # compatibility_version 1",
            b'  desc "compatibility_version 1"',
            b"  desc <<~DESC\n  compatibility_version 1\n  DESC",
        ):
            with self.subTest(replacement=replacement):
                self.replace_measured_recipe("ade",original.replace(b"  compatibility_version 1",replacement))
                self.assertEqual(self.run_routing()["per_formula"]["ade"]["route"],"nonleaf-or-special-requirement-review")

    def test_proven_hold_does_not_override_existing_suppression(self):
        self.exact_legacy_sources()
        self.data["quarantine"]["observations"].append(
            {"target":m.p.TARGET,"formula":"ade","state":"quarantined-fixture"})
        self.assertEqual(self.run_routing()["per_formula"]["ade"]["route"],"suppressed-quarantined")

    def test_input_hash_or_recipe_byte_drift(self):
        data=self.inputs()
        self.lock["input_sha256"]["reservations"]="f"*64
        with self.assertRaisesRegex(ValueError,"stale"):
            m.routing(self.lock,data,lambda rev,path:self.raw[path])
        self.raw["Formula/f/first.rb"]+=b"# changed\n"
        self.assertEqual(self.run_routing()["per_formula"]["first"]["route"],"stale-core-recipe-or-version")


if __name__=="__main__":
    unittest.main()
