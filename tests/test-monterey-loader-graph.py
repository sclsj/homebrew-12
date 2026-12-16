from pathlib import Path
from runpy import run_path

_module = run_path(str(Path(__file__).resolve().parents[1] / 'scripts/check-monterey-loader-graph.py'))
audit, macho_load_metadata = [_module[k] for k in ('audit','macho_load_metadata')]


import unittest

A="a"*64
B="b"*64
C="c"*64
D="d"*64
P="/sandbox/bin/test"
LIB="/sandbox/lib/liba.dylib"

def edge(name,sha=B,kind="load"):
    x={"name":name,"kind":kind}
    if sha is not None:
        x["expected_sha256"]=sha
    return x

def image(sha=B,kind="dylib",deps=(),rpaths=(),**extra):
    return {"sha256":sha,"type":kind,"dependencies":list(deps),"rpaths":list(rpaths),**extra}

def fixture(deps=(),rpaths=(),extra=None,complete=True):
    return {"schema":1,"namespace":"two-level","root":P,"expected_root_sha256":A,
            "inventory_complete":complete,
            "images":{P:image(A,"executable",deps,rpaths), **(extra or {})}}

class LoaderGraphTest(unittest.TestCase):
    def test_absolute_and_transitive_paths(self):
        d=fixture((edge(LIB),),extra={
            LIB:image(deps=(edge("/usr/lib/libSystem.B.dylib",C),)),
            "/usr/lib/libSystem.B.dylib":image(C)})
        r=audit(d)
        self.assertEqual(r["status"],"pass_loader_slice")
        self.assertEqual([e["provider"] for e in r["edges"]],[LIB,"/usr/lib/libSystem.B.dylib"])

    def test_loader_and_main_executable_paths_differ(self):
        d=fixture((edge("@loader_path/../lib/liba.dylib"),),extra={
            LIB:image(deps=(edge("@executable_path/../extra/libx.dylib",C),)),
            "/sandbox/extra/libx.dylib":image(C)})
        self.assertEqual(audit(d)["edges"][1]["provider"],"/sandbox/extra/libx.dylib")

    def test_ordered_runpaths_do_not_skip_a_wrong_provider(self):
        wrong="/sandbox/first/liba.dylib"
        d=fixture((edge("@rpath/liba.dylib"),),("@loader_path/../first","@executable_path/../lib"),
                  extra={wrong:image(C),LIB:image()})
        r=audit(d)
        self.assertEqual(r["status"],"fail")
        self.assertEqual(r["edges"][0]["provider"],wrong)
        self.assertEqual(r["edges"][0]["shadowed"],[LIB])
        d["images"][P]["rpaths"].reverse()
        self.assertEqual(audit(d)["status"],"pass_loader_slice")

    def test_incomplete_inventory_does_not_guess_rpath(self):
        d=fixture((edge("@rpath/liba.dylib"),),("/unknown","/sandbox/lib"),
                  extra={LIB:image()},complete=False)
        r=audit(d)
        self.assertEqual(r["status"],"unverified")
        self.assertIn("shadow",r["unverified_reasons"][0])

    def test_local_paths_precede_inherited_paths(self):
        d=fixture((edge(LIB),),("/ancestor/lib",),extra={
            LIB:image(deps=(edge("@rpath/libx.dylib",C),),rpaths=("/sandbox/lib",)),
            "/sandbox/lib/libx.dylib":image(C)})
        r=audit(d)
        self.assertEqual(r["status"],"pass_loader_slice")
        self.assertEqual(r["edges"][1]["candidates"],["/sandbox/lib/libx.dylib","/ancestor/lib/libx.dylib"])

    def test_weak_missing_not_same_as_mandatory_missing(self):
        d=fixture((edge(LIB,None,"weak"),))
        r=audit(d)
        self.assertEqual(r["status"],"pass_loader_slice")
        self.assertTrue(r["edges"][0]["weak_missing"])
        d["images"][P]["dependencies"][0]["kind"]="load"
        self.assertEqual(audit(d)["status"],"fail")

    def test_missing_hash_and_alias_are_unverified(self):
        d=fixture((edge(LIB,None),),extra={LIB:image()})
        self.assertEqual(audit(d)["status"],"unverified")
        d["images"][LIB]["path_kind"]="unresolved-alias"
        self.assertIn("alias",audit(d)["unverified_reasons"][0])

    def test_escaped_and_unknown_tokens_not_guessed(self):
        for n in ("@loader_path/../../../outside.dylib","@rpath/../outside.dylib",
                  "@unrecognized/lib.dylib","relative.dylib"):
            d=fixture((edge(n),),("/safe",))
            self.assertEqual(audit(d)["status"],"unverified")

    def test_reexport_edges_and_graph_cycles_are_bounded(self):
        b="/sandbox/lib/libb.dylib"
        d=fixture((edge(LIB),),extra={
            LIB:image(deps=(edge(b,C,"reexport"),)),
            b:image(C,deps=(edge(LIB),))})
        r=audit(d)
        self.assertEqual((r["status"],r["visited_states"]),("pass_loader_slice",3))
        self.assertEqual(len(r["edges"]),3)

    def test_bad_root_hash(self):
        d=fixture()
        d["expected_root_sha256"]=D
        self.assertEqual(audit(d)["status"],"fail")


class LoaderMachOTest(unittest.TestCase):
    def test_extract_order_and_hash_of_real_load_commands(self):
        import struct
        def command(cmd, name, minimum):
            s=name.encode()+b"\0"
            extent=(minimum+len(s)+7)&~7
            return (struct.pack("<III",cmd,extent,minimum)+b"\0"*(minimum-12)+s
                    +b"\0"*(extent-minimum-len(s)))
        cmds=(command(0xc,"@loader_path/liba.dylib",24)
              +command(0x80000018,"/usr/lib/libWeak.dylib",24)
              +command(0x8000001c,"@executable_path/../lib",12))
        img=struct.pack("<8I",0xfeedfacf,0x0100000c,0,2,3,len(cmds),0x80,0)+cmds
        r=macho_load_metadata(img)
        self.assertEqual(r["dependencies"],[
            {"name":"@loader_path/liba.dylib","kind":"load"},
            {"name":"/usr/lib/libWeak.dylib","kind":"weak"}])
        self.assertEqual(r["rpaths"],["@executable_path/../lib"])
        self.assertEqual(len(r["sha256"]),64)
        bad=bytearray(img)
        struct.pack_into("<I",bad,32+8,12)
        with self.assertRaisesRegex(ValueError,"invalid Mach-O path offset"):
            macho_load_metadata(bytes(bad))


class InheritedRunpathTests(unittest.TestCase):
    def test_ancestor_relative_paths_use_owner_not_requesting_dylib(self):
        parent="/bundle/lib/libparent.dylib"
        child="/plugin/bin/libchild.dylib"
        local="/bundle/lib/shared/libsystem.dylib"
        older="/sandbox/root-libs/libsystem.dylib"
        d=fixture((edge(parent),),("@loader_path/../root-libs",),extra={
            parent:image(deps=(edge(child,C),),rpaths=("@loader_path/./shared",)),
            child:image(C,deps=(edge("@rpath/libsystem.dylib",D),)),
            local:image(D),older:image(B)})
        r=audit(d)
        self.assertEqual(r["status"],"pass_loader_slice")
        e=next(x for x in r["edges"] if x["loader"]==child)
        self.assertEqual(e["runpath_owners"],[parent,P])
        self.assertEqual(e["candidates"],[local,older])
        self.assertEqual(e["provider"],local)

    def test_first_inherited_candidate_hash_failure_is_not_rescued_by_later(self):
        child="/bundle/libchild.dylib"
        first="/sandbox/wrong/libwanted.dylib"
        later="/sandbox/good/libwanted.dylib"
        d=fixture((edge(child),),("/sandbox/wrong","/sandbox/good"),extra={
            child:image(deps=(edge("@rpath/libwanted.dylib",C),)),
            first:image(D),later:image(C)})
        r=audit(d)
        self.assertEqual(r["status"],"fail")
        self.assertEqual(r["edges"][-1]["provider"],first)
        self.assertEqual(r["edges"][-1]["shadowed"],[later])

    def test_shared_image_different_ancestries_are_not_guessed(self):
        a,b="/a/parent.dylib","/b/parent.dylib"
        shared="/shared/libchild.dylib"
        first,second="/a/libwanted.dylib","/b/libwanted.dylib"
        d=fixture((edge(a),edge(b)),extra={
            a:image(deps=(edge(shared),),rpaths=("@loader_path",)),
            b:image(deps=(edge(shared),),rpaths=("@loader_path",)),
            shared:image(deps=(edge("@rpath/libwanted.dylib",C),)),
            first:image(C),second:image(D)})
        r=audit(d)
        self.assertEqual(r["status"],"unverified")
        self.assertFalse(r["errors"])
        self.assertTrue(any("ambiguous provider across inherited" in x for x in r["unverified_reasons"]))
        self.assertEqual({e["provider"] for e in r["edges"] if e["loader"]==shared},{first,second})

    def test_two_ancestries_with_same_actual_provider_are_consistent(self):
        a,b="/a/parent.dylib","/b/parent.dylib"
        shared="/shared/libchild.dylib"
        found="/stable/libwanted.dylib"
        d=fixture((edge(a),edge(b)),("/stable",),extra={
            a:image(deps=(edge(shared),),rpaths=("/missing/a",)),
            b:image(deps=(edge(shared),),rpaths=("/missing/b",)),
            shared:image(deps=(edge("@rpath/libwanted.dylib",C),)),found:image(C)})
        r=audit(d)
        self.assertEqual(r["status"],"pass_loader_slice")
        edges=[e for e in r["edges"] if e["loader"]==shared]
        self.assertEqual(len(edges),2)
        self.assertEqual({e["provider"] for e in edges},{found})

    def test_distinct_loaders_cannot_silently_assume_process_reuse(self):
        a,b="/a/parent.dylib","/b/parent.dylib"
        first="/a/libwanted.dylib"
        # A weak missing B would be a different process outcome if A has
        # already made the identical install name available.
        d=fixture((edge(a),edge(b)),extra={
            a:image(deps=(edge("@rpath/libwanted.dylib",C),),rpaths=("@loader_path",)),
            b:image(deps=(edge("@rpath/libwanted.dylib",None,"weak"),),rpaths=("@loader_path",)),
            first:image(C)})
        r=audit(d)
        self.assertEqual(r["status"],"unverified")
        self.assertTrue(any("process load-order reuse" in x for x in r["unverified_reasons"]))

    def test_rpath_cycle_is_bounded_and_independently_unverified(self):
        a,b="/a/parent.dylib","/a/child.dylib"
        r=audit(fixture((edge(a),),extra={
            a:image(deps=(edge(b,C),),rpaths=("@loader_path",)),
            b:image(C,deps=(edge(a),))}))
        self.assertEqual(r["status"],"unverified")
        self.assertEqual(r["visited_states"],3)
        self.assertIn("cyclic inherited",r["unverified_reasons"][0])

    def test_unknown_ancestor_rpath_stays_unverified(self):
        child="/a/child.dylib"
        r=audit(fixture((edge(child),),("/not-present","relative-rpath"),extra={
            child:image(deps=(edge("@rpath/libwanted.dylib",C),)),
        }))
        self.assertEqual(r["status"],"unverified")
        self.assertIn("relative path or token",r["unverified_reasons"][0])


if __name__ == '__main__':
    unittest.main()
