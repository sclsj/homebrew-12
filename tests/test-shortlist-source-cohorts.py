import hashlib
import importlib.util
import subprocess
import tempfile
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "shortlist", Path(__file__).resolve().parents[1] / "scripts" / "shortlist-source-cohorts.py")
short = importlib.util.module_from_spec(spec)
spec.loader.exec_module(short)


RECIPE = ('''class Example < Formula
  desc "Example"
  url "https://example.test/example-2.3.4.tar.xz"
  sha256 "''' + "a" * 64 + '''"
  license "GPL-3.0-or-later"
  deny_network_access!
end
''').encode()


class CandidateTests(unittest.TestCase):
    def test_literal_leaf_hint_and_source(self):
        state, data = short.scan(RECIPE)
        self.assertEqual(state, "review-candidate")
        self.assertEqual(data["version_hint_not_brew_metadata"], "2.3.4")
        self.assertEqual(data["source_extension"], "tar.xz")

    def test_detect_directives_even_in_inactive_branches(self):
        for marker in (b'  depends_on "make" => :build', b'  uses_from_macos "zlib"',
                       b'  on_linux do\n    depends_on "foo"\n  end'):
            status, data = short.scan(RECIPE.replace(b'end\n', marker + b'\nend\n'))
            self.assertEqual(status, "visible-dependency-or-requirement-directive")
            self.assertIsNone(data)

    def test_reject_complex_sources(self):
        for marker in (b'  patch :p0', b'  resource "tiny" do', b"__END__"):
            status, data = short.scan(RECIPE + marker + b"\n")
            self.assertNotEqual(status, "review-candidate")
            self.assertIsNone(data)
        self.assertEqual(short.scan(RECIPE.replace(b"tar.xz", b"tar.lz"))[0],
                         "unsupported-source-archive")
        self.assertEqual(short.scan(RECIPE.replace(b'deny_network_access!', b'# no declaration'))[0],
                         "no-default-network-denial-declaration")

    def test_excludes_public_quarantine_and_reservations_not_historical_only(self):
        pin = {"sha256": "a" * 64}
        e = {"schema": 1, "baselines": {"public-pilot": {"published": pin}, "new": {"released": pin},
             "unpublished": {"pending": pin}}, "events": [
            {"baseline": "new", "target": "arm64_monterey", "public_release": "https://example.test/release"}]}
        q = {"schema": 1, "observations": [{"target": "arm64_monterey",
                                            "formula": "unsafe", "state": "quarantined-test"}]}
        reserve = [{"schema": 1, "target": "arm64_monterey", "formulas": {"in-flight": {}}}]
        self.assertEqual(short.exclusions(e, q, reserve),
                         {"published": {"published", "released"}, "quarantined": {"unsafe"},
                          "reserved": {"in-flight"}})

    def test_pinned_git_beats_dirty_tree_and_exclusions_reduce_batch(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            def git(*args):
                return subprocess.check_output(["git", "-C", tmp, *args], text=True)
            git("init", "-q")
            for name, text in (("aaa", RECIPE), ("aaa2", RECIPE), ("abb", RECIPE)):
                path = repo / "Formula" / "a" / f"{name}.rb"
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(text)
            git("add", ".")
            git("-c", "user.email=example@example.test", "-c", "user.name=Example",
                "commit", "-q", "-m", "snapshot")
            rev = git("rev-parse", "HEAD").strip()
            (repo / "Formula/a/aaa.rb").write_bytes(b"This working tree is not the source of review")
            report = short.shortlist(repo, rev, {"published": {"abb"}}, 1)
            self.assertEqual(report["counts"], {"published": 1, "review-candidate": 2})
            self.assertEqual([b[0]["formula"] for b in report["review_batches"]], ["aaa", "aaa2"])
            self.assertEqual(report["review_batches"][0][0]["recipe_sha256"],
                             hashlib.sha256(RECIPE).hexdigest())
            self.assertEqual(report["status"], "static-shortlist-only")

    def test_bad_bound_rejected_before_git(self):
        with self.assertRaisesRegex(ValueError, "one to twelve"):
            short.shortlist(None, "", {}, 13)


if __name__ == "__main__":
    unittest.main()
