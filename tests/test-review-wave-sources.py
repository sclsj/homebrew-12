#!/usr/bin/env python3
import importlib.util
import io
import json
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path

s = importlib.util.spec_from_file_location("sources",
    Path(__file__).resolve().parents[1] / "scripts/review-wave-sources.py")
m = importlib.util.module_from_spec(s)
s.loader.exec_module(m)


class Sources(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = Path(td.name)
        self.src = self.root / "sources"
        self.src.mkdir()
        self.core = self.root / "core"
        self.core.mkdir()
        self.git("init", "-q")
        self.git("config", "user.email", "fixture@example.test")
        self.git("config", "user.name", "Fixture")
        self.pkgs = {}
        self.review = {"schema": 1, "target": m.public.TARGET, "mode": "reviewed-primary-source-lock-fragment-v1",
                       "candidate_manifest_sha256": None, "packages": self.pkgs}

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.core), *args], text=True).strip()

    def wrap(self, n, *, git_tag=False, extra="", member=None, duplicate=False, symlink=False,
             url_override=None, extension="tar.gz"):
        version = "1.2.3"
        root = n + "-" + version
        url = (f"https://github.com/example/{n}/archive/refs/tags/v{version}.{extension}"
               if git_tag else f"https://ftp.gnu.org/gnu/{n}/{root}.{extension}")
        url = url_override or url
        notices = {f"{n}-GPL.txt": member or f"{root}/COPYING"}
        if not git_tag:
            notices[f"{n}-LGPL.txt"] = f"{root}/COPYING.LESSER"
        file = self.src / f"{root}-source.{extension}"
        with tarfile.open(file, "w:" + m.TYPE.get(extension, "gz")) as tar:
            for n1 in notices.values():
                raw = ("notice " + n1 + "\n").encode()
                item = tarfile.TarInfo(n1)
                item.size = len(raw)
                if symlink:
                    item.type = tarfile.SYMTYPE
                    item.linkname = "ignored"
                    item.size = 0
                tar.addfile(item, io.BytesIO(raw))
                if duplicate:
                    tar.addfile(item, io.BytesIO(raw))
        sha = m.public.hash_file(file)
        content = f'class Test < Formula\n  url "{url}"\n  sha256 "{sha}"\n{extra}end\n'
        rel = f"Formula/{n[0]}/{n}.rb"
        p = self.core / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)
        self.pkgs[n] = {"version": version, "recipe": rel, "recipe_sha256": m.public.hash_file(p),
                        "url": url, "sha256": sha, "source_extension": extension, "notices": notices}

    def commit(self):
        self.git("add", ".")
        self.git("commit", "-qm", "recipe fixture")
        self.review["core_revision"] = self.git("rev-parse", "HEAD")

    def manifest(self):
        obj = {"schema": 1, "target": m.public.TARGET, "status": "ci-only-candidate-layout", "run_id": 123,
               "core_revision": self.review["core_revision"], "bottles": {}}
        for n, p in self.pkgs.items():
            obj["bottles"][n] = {"version": p["version"], "source_recipe_sha256": p["recipe_sha256"],
                                 "sha256": "a"*64, "dependencies": {},
                                 "filename": f'{n}-{p["version"]}.{m.public.TARGET}.bottle.tar.gz'}
        file = self.root / "manifest.json"
        file.write_text(json.dumps(obj))
        self.review["candidate_manifest_sha256"] = m.public.hash_file(file)
        return file

    def test_exact_gnu_multilicence_and_git_tag_with_copying(self):
        self.wrap("gnu-fixture", extension="tar.xz")
        self.wrap("git-fixture", git_tag=True)
        self.commit()
        report = m.plan(self.review, self.core, self.src, self.manifest())
        self.assertEqual(set(report["sources"]), {"gnu-fixture", "git-fixture"})
        self.assertEqual(len(report["verified_source_evidence"]["gnu-fixture"]["notices"]), 2)
        self.assertNotIn("recipe_sha256", report["sources"]["gnu-fixture"])
        self.assertFalse(report["build_or_release_authorized"])

    def test_exact_candidate_manifest_digest_is_rechecked(self):
        self.wrap("one")
        self.commit()
        f = self.manifest()
        f.write_text(f.read_text() + "\n")
        with self.assertRaisesRegex(ValueError, "manifest SHA mismatch"):
            m.plan(self.review, self.core, self.src, f)

    def test_extra_resource_and_patch_rows_emit_no_lock_and_report_both_flags(self):
        self.wrap("advanced", extra='  resource "data" do\n  end\n  patch :DATA\n')
        self.wrap("innocent")
        self.commit()
        out = m.plan(self.review, self.core, self.src)
        self.assertEqual(out["sources"], {})
        self.assertEqual([f["kind"] for f in out["blocked"]["advanced"]["flags"]], ["resource", "patch"])

    def test_wrong_url_in_review_or_wrong_archive_bytes_refused(self):
        self.wrap("one")
        self.commit()
        url = self.pkgs["one"]["url"]
        self.pkgs["one"]["url"] = "https://mirror.test/one-1.2.3.tar.gz"
        with self.assertRaisesRegex(ValueError, "changed primary source"):
            m.plan(self.review, self.core, self.src)
        self.pkgs["one"]["url"] = url
        (self.src / "one-1.2.3-source.tar.gz").write_bytes(b"different")
        with self.assertRaisesRegex(ValueError, "changed source archive"):
            m.plan(self.review, self.core, self.src)

    def test_unknown_archive_filename_refused_even_if_pinned(self):
        self.wrap("bad", url_override="https://example.invalid/snapshot.tar.gz")
        self.commit()
        with self.assertRaisesRegex(ValueError, "unversioned primary source filename"):
            m.plan(self.review, self.core, self.src)

    def test_noncanonical_duplicate_and_symlink_members_refused(self):
        cases = (("dodgy", dict(member="dodgy-1.2.3/../COPYING"), "unsafe notice"),
                 ("again", dict(duplicate=True), "regular, unique"),
                 ("link", dict(symlink=True), "regular, unique"))
        for pkg, options, expression in cases:
            self.wrap(pkg, **options)
            self.commit()
            with self.subTest(pkg=pkg), self.assertRaisesRegex(ValueError, expression):
                m.plan(self.review, self.core, self.src)
            self.pkgs.clear()


if __name__ == "__main__":
    unittest.main()
