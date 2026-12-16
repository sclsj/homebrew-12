#!/usr/bin/env python3
"""Exercise pre-write conditions of the pinned publisher with no GitHub access."""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/publish-reviewed-mpfr-checked.sh"
MANIFEST = "52e42c5bf72995182db73f017ba4e14b2a99909857dddc83145249e445f5d8d1"
SUMS = "6791562cd9a05faa24fb9c494ec433abb048cf412145ae5966b1fd7284efffa0"


class Preflight(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / "bin").mkdir()
        (self.root / "scripts").mkdir()
        self.calls = self.root / "calls"
        self.tool("bin/sha256sum", f'''
if [ "$1" = --strict ]; then exit 0; fi
case "$2" in
  */manifest.json) printf '%s  %s\\n' "{MANIFEST}" "$2" ;;
  */SHA256SUMS) printf '%s  %s\\n' "{SUMS}" "$2" ;;
  *) exit 74 ;;
esac
''')
        self.tool("scripts/prepare-mpfr-release.sh", '''
mkdir -p "$2/assets"
printf '%s\\n' '{"release_root_url":"https://github.com/sclsj/homebrew-12/releases/download/monterey-arm64-batch-49819503678",
"run_id":49819503678,"status":"ci-only-candidate-layout",
"bottles":{"mpfr":{"dependencies":{"gmp":"675eb70748348df803d3cb2fe7b78be7334ab751c60498f7bdc95c6741029f8a"}}},
"external_dependencies":{"gmp":{"sha256":"675eb70748348df803d3cb2fe7b78be7334ab751c60498f7bdc95c6741029f8a",
"release_manifest_sha256":"c4c2a44c6153fa0f2df8410dee9ee5e79e8631c436777c312527d3d8fca8d603"}},
"verification":{"rehearsal_run_id":49824624353,"ci_verified":true,"monterey_abi_verified":false,"native_runtime_verified":false}}' \
> "$2/assets/manifest.json"
touch "$2/assets/SHA256SUMS"
''')
        self.tool("bin/git", '''
printf 'git %s\\n' "$*" >> "$RECORD"
if [ "$CASE" = existing-tag ]; then
  printf '66332211\\trefs/tags/monterey-arm64-batch-49819503678\\n'
elif [ "$CASE" = failed-tag-read ]; then exit 7; fi
''')
        self.tool("bin/gh", '''
printf 'gh %s\\n' "$*" >> "$RECORD"
case "$*" in
  *'/commits/'*) printf '%s\\n' '{"sha":"10d4cb6f1832acd1eb993511a6bd4aa719972ff1"}' ;;
  *'/releases?per_page=100'*)
    case "$CASE" in
      existing-draft) printf '%s\\n' '[{"tag_name":"monterey-arm64-batch-49819503678","draft":true}]' ;;
      existing-release) printf '%s\\n' '[{"tag_name":"monterey-arm64-batch-49819503678","draft":false}]' ;;
      failed-read) exit 21 ;;
      malformed-read) printf '%s\\n' '{"bad":1}' ;;
      *) printf '%s\\n' '[]' ;;
    esac ;;
  'release create '*) printf 'deliberately simulated CLI write failure\\n' >&2; exit 22 ;;
  *) exit 77 ;;
esac
''')

    def tool(self, name, text):
        f = self.root / name
        f.write_text("#!/usr/bin/env bash\nset -euo pipefail\n" + text)
        f.chmod(0o755)

    def invoke(self, case, *head):
        env = dict(os.environ, PATH=f'{self.root}/bin:' + os.environ["PATH"], CASE=case,
                   RECORD=str(self.calls), GH_TOKEN="fake-fixture-token", GITHUB_REPOSITORY="sclsj/homebrew-12")
        args = ("--authorized-prerelease", MANIFEST, SUMS) if not head else head
        return subprocess.run(["bash", str(SCRIPT), *args, self.root / "work"], cwd=self.root, env=env,
                              capture_output=True, text=True)

    def assert_refuses(self, case, reason):
        result = self.invoke(case)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(reason, result.stderr)
        self.assertNotIn("gh release create", self.calls.read_text())

    def test_existing_draft_refused_without_write(self):
        self.assert_refuses("existing-draft", "A draft/public release already claims")

    def test_existing_public_release_refused_without_write(self):
        self.assert_refuses("existing-release", "A draft/public release already claims")

    def test_existing_tag_refused_without_write(self):
        self.assert_refuses("existing-tag", "Exact tag already exists")

    def test_failed_authenticated_read_refused_without_write(self):
        self.assert_refuses("failed-read", "List all repository releases")

    def test_malformed_authenticated_read_refused_without_write(self):
        self.assert_refuses("malformed-read", "Unexpected paginated response")

    def test_failed_tag_lookup_refused_without_write(self):
        self.assert_refuses("failed-tag-read", "Could not verify whether")

    def test_rejected_approval_never_calls_remote(self):
        done = self.invoke("never", "--authorized-prerelease", MANIFEST, "0"*64)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("not the two approved package pins", done.stderr)
        self.assertFalse(self.calls.exists())

    def test_handoff_to_create_phase_attributes_rejected_gitHub_write(self):
        done = self.invoke("exercise-only-mocked-create")
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("create-pinned-draft", done.stderr)
        self.assertIn("deliberately simulated CLI write failure", done.stderr)
        self.assertIn("gh release create", self.calls.read_text())
        self.assertNotIn("gh release upload", self.calls.read_text())
        self.assertNotIn("fake-fixture-token", done.stdout + done.stderr)


if __name__ == "__main__":
    unittest.main()
