#!/usr/bin/env python3
import importlib.util
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

s = importlib.util.spec_from_file_location("a", Path(__file__).resolve().parents[1] / "scripts/audit-libedit-system-ncurses.py")
a = importlib.util.module_from_spec(s)
s.loader.exec_module(a)


def macho(*extra, minos="12.0", platform="1", identity=True):
    own = a.KROOT + "/lib/libedit.0.dylib"
    items = [("LC_BUILD_VERSION", f"platform {platform}\nminos {minos}\nsdk 15.2")]
    if identity:
        items.append(("LC_ID_DYLIB", f"name {own} (offset 24)"))
    items.append(("LC_LOAD_DYLIB", f"name {a.SYSTEM_LIBC} (offset 24)"))
    items += [(c, f"name {name} (offset 24)") for c, name in extra]
    return "".join(f"Load command {i}\n  cmd {cmd}\n{body}\n" for i,(cmd,body) in enumerate(items))


class NarrowProof(unittest.TestCase):
    def test_exact_system_load_and_monterey_minimum(self):
        r = a.audit_loads("arm64", macho(("LC_LOAD_DYLIB", a.SYSTEM_CURSES)), primary=True)
        self.assertEqual(r["minimum_macos"], "12.0")
        self.assertIn(a.SYSTEM_CURSES, r["mandatory_install_names"])

    def test_homebrew_absolute_and_relative_curses_refused(self):
        for dep in ("/opt/homebrew/Cellar/ncurses/6.6/lib/libncurses.6.dylib",
                    "/opt/homebrew/opt/ncurses/lib/libncurses.6.dylib",
                    "@rpath/libncurses.5.4.dylib","/usr/lib/libncurses.dylib"):
            with self.subTest(dep=dep), self.assertRaisesRegex(ValueError, "not an exact reviewed system"):
                a.audit_loads("arm64", macho(("LC_LOAD_DYLIB", dep)), primary=True)

    def test_nonmandatory_or_missing_named_system_ncurses_refused(self):
        for cmd in ("LC_LOAD_WEAK_DYLIB","LC_REEXPORT_DYLIB","LC_LOAD_UPWARD_DYLIB"):
            with self.subTest(cmd=cmd), self.assertRaisesRegex(ValueError, "requires review"):
                a.audit_loads("arm64", macho((cmd,a.SYSTEM_CURSES)), primary=True)
        with self.assertRaisesRegex(ValueError,"did not name Apple system ncurses"):
            a.audit_loads("arm64", macho(), primary=True)
        with self.assertRaisesRegex(ValueError,"Runpath"):
            a.audit_loads("arm64", macho(("LC_RPATH","/opt/homebrew/lib")), primary=True)

    def test_architecture_platform_and_minos_are_independent_gates(self):
        for arch,text,message in (("arm64 x86_64",macho(),"architecture"),
            ("arm64",macho(("LC_LOAD_DYLIB",a.SYSTEM_CURSES),minos="12.3"),"too-new"),
            ("arm64",macho(("LC_LOAD_DYLIB",a.SYSTEM_CURSES),platform="6"),"not macOS")):
            with self.subTest(arch=arch,message=message), self.assertRaisesRegex(ValueError,message):
                a.audit_loads(arch,text,primary=True)

    def test_smoke_loader_does_not_allow_system_libedit_or_brewed_curses(self):
        own = a.KROOT + "/lib/libedit.0.dylib"
        def log(*providers):
            return "\n".join(f"dyld[123]: loaded: {p}" for p in providers)
        self.assertEqual(a.loaded(log(own,a.SYSTEM_CURSES)),sorted([own,a.SYSTEM_CURSES]))
        with self.assertRaisesRegex(ValueError,"curses runtime provider"):
            a.loaded(log(own,a.SYSTEM_CURSES,"/opt/homebrew/opt/ncurses/lib/libncursesw.6.dylib"))
        with self.assertRaisesRegex(ValueError,"runtime provider"):
            a.loaded(log("/usr/lib/libedit.3.dylib",a.SYSTEM_CURSES))
        a.audit_loads("arm64",macho(("LC_LOAD_DYLIB",own),identity=False),smoke=True)

    def test_exact_metadata_no_fallback_to_local_tap_or_brew_ncurses(self):
        with tempfile.TemporaryDirectory() as d:
            f=Path(d)/"libedit.rb"
            f.write_text("synthetic pinned recipe fixture")
            sha=a.sha(f)
            with patch.object(a,"RECIPE_SHA",sha):
                row = {"name":a.FORMULA,"full_name":"homebrew/core/libedit","tap":"homebrew/core",
                       "tap_git_head":a.CORE,"ruby_source_path":a.RECIPE,"ruby_source_checksum":{"sha256":sha},
                       "versions":{"stable":a.VERSION},"revision":0,"uses_from_macos":["ncurses"],
                       "uses_from_macos_bounds":[{}]}
                row.update({k:[] for k in ("dependencies","recommended_dependencies","build_dependencies",
                                           "test_dependencies","optional_dependencies","requirements")})
                a.verify_requested_metadata({"formulae":[row]},f,a.expected_review())
                for mutation in ({"dependencies":["ncurses"]}, {"tap":"sclsj/alternate"},
                                 {"uses_from_macos_bounds":[{"since":"ventura"}]},
                                 {"uses_from_macos":["ncurses","zlib"]}):
                    with self.subTest(mutation=mutation), self.assertRaisesRegex(ValueError,"not|Unreviewed"):
                        a.verify_requested_metadata({"formulae":[{**row,**mutation}]},f,a.expected_review())

    def test_host_guard_rejects_even_dangling_ambient_ncurses_symlinks(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)
            a.host_curses_guard(p)
            (p/"opt").mkdir()
            (p/"opt/ncurses").symlink_to(p/"nonexistent")
            with self.assertRaisesRegex(ValueError,"ambient curses"):
                a.host_curses_guard(p)


if __name__ == "__main__":
    unittest.main()
