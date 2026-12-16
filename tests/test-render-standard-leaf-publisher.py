import hashlib
import importlib.util
import json
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parents[1] / "scripts" / "standard-leaf-publisher"
SCRIPT = HERE / "render-standard-leaf-publisher.py"
SPEC = importlib.util.spec_from_file_location("renderer", SCRIPT)
R = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(R)


def read(name):
    return (HERE / "fixtures" / name).read_bytes()


def raw(data):
    return json.dumps(data, separators=(",", ":")).encode()


def pair(lock=None, binding=None):
    l = json.loads(read("three.lock.json"))
    b = json.loads(read("three.binding.json"))
    if lock:
        lock(l)
    lr = raw(l)
    b["lock_sha256"] = hashlib.sha256(lr).hexdigest()
    if binding:
        binding(b)
    return lr, raw(b)


class Renderer(unittest.TestCase):
    def test_two_and_three_public_immutable_golden(self):
        for lane in ("two", "three"):
            args = read(f"{lane}.lock.json"), read(f"{lane}.binding.json")
            with self.subTest(lane=lane):
                out = R.render(*args)
                self.assertEqual(out, read(f"{lane}.workflow.txt"))
                self.assertEqual(out, R.render(*args))
                self.assertIn(b'row["dependencies"] != deps', out)
                self.assertIn(b'deps = {}', out)
                self.assertIn(b'--proto \'=https\' --proto-redir \'=https\'', out)

    def test_digit_only_stock_calendar_version(self):
        agedu = {"recipe":"Formula/a/agedu.rb","version":"20260410","url":"https://www.chiark.greenend.org.uk/~sgtatham/agedu/agedu-20260410.3622eda.tar.gz","sha256":"37be3c0de116b4fa44d390cca929248fd2e12586ef22aca9474a009c568e561c","source_extension":"tar.gz","notices":{"agedu-LICENCE.txt":"agedu-20260410.3622eda/LICENCE"}}
        def add_stock_agedu(lock):
            lock["sources"]["agedu"] = agedu
        out = R.render(*pair(lock=add_stock_agedu))
        self.assertIn(b'"agedu":"20260410"', out)
        for invalid in ("2026041", "202604100", "20260410a", "20260410\\nwrite"):
            with self.subTest(version=invalid), self.assertRaisesRegex(ValueError, "invalid-locked-source"):
                agedu["version"] = invalid
                R.render(*pair(lock=add_stock_agedu))

    def test_zero_padded_stock_version_remains_literal(self):
        b43 = {"recipe":"Formula/b/b43-fwcutter.rb","version":"021","url":"https://bues.ch/b43/fwcutter/b43-fwcutter-021.tar.xz","sha256":"c21e0ccf0d15e668ade31fe4d4c424ef6be006b85f63603b6f965f4c5a6f3121","source_extension":"tar.xz","notices":{"b43-fwcutter-COPYING.txt":"b43-fwcutter-021/COPYING","b43-fwcutter-contributor-notice-source.txt":"b43-fwcutter-021/fwcutter.c","b43-fwcutter-md5-notice-source.txt":"b43-fwcutter-021/md5.c"}}
        def add_stock_b43(lock):
            lock["sources"]["b43-fwcutter"] = b43
        self.assertIn(b'"b43-fwcutter":"021"', R.render(*pair(lock=add_stock_b43)))
        for invalid in ("21", "0021", "021e0", "021\\nwrite"):
            with self.subTest(version=invalid), self.assertRaisesRegex(ValueError, "invalid-locked-source"):
                b43["version"] = invalid
                R.render(*pair(lock=add_stock_b43))

    def test_future_pins_and_order(self):
        l, b = pair(lambda x: x.update(run_id=60000000000, sources=dict(reversed(list(x["sources"].items())))),
                    lambda x: x.update(source_run_id=60000000000, legacy_run_id=61000000000,
                                       legacy_head="b"*40, artifact_sha256="c"*64, artifact_id=18000000000))
        out = R.render(l, b)
        self.assertEqual(out.count(b"60000000000"), 6)
        self.assertEqual(out.count(b"b"*40), 3)
        for forbidden in (b"49898166459", b"49899274156", b"17046256956"):
            self.assertNotIn(forbidden, out)
        self.assertIn(b'{"double-conversion":"3.4.0","llhttp":"9.5.0","nsync":"1.30.0"}', out)

    def test_refuse_malformed_or_expanded_lock(self):
        cases = (
            lambda l: l.update(core_revision="a"*40),
            lambda l: l.update(run_id=True),
            lambda l: l["ci_artifact"].update(name="reviewed-leaf-release-ready"),
            lambda l: l["ci_artifact"].update(workflow=".github/workflows/not-reviewed.yml"),
            lambda l: l["sources"].clear(),
            lambda l: l["sources"].update({"extra": l["sources"]["nsync"]}),  # path mismatches name
            lambda l: l["sources"]["nsync"].update(runtime_dependencies={"zstd":"1"}),
            lambda l: l["sources"]["nsync"].update(version="1.0\npermissions: write-all"),
            lambda l: l["sources"]["nsync"].update(recipe="../nsync.rb"),
            lambda l: l["sources"]["nsync"].update(url="http://example.org/source"),
            lambda l: l["sources"]["nsync"].update(notices={"nsync-notice.txt":"../notices/file"}),
        )
        for mutate in cases:
            with self.subTest(mutate=mutate), self.assertRaises(ValueError):
                R.render(*pair(lock=mutate))

    def test_refuse_bad_binding_even_with_unchanged_lock(self):
        for data in (
            {"lock_sha256": "0"*64}, {"legacy_head":"b"*39}, {"source_run_id":49898166458},
            {"legacy_run_id":49898166459}, {"artifact_id":17046282052},
            {"artifact_name":"monterey-closed-cohort-evidence"}, {"artifact_sha256":"a"*63},
            {"notes_profile":"native Monterey verified"}, {"policy_waiver": True},
        ):
            with self.subTest(data=data), self.assertRaises(ValueError):
                R.render(*pair(binding=lambda b: b.update(data)))

    def test_no_spoofed_policy_template_or_duplicate_json(self):
        with patch.object(R, "read_bounded", return_value=b"permissions: write-all\n"):
            with self.assertRaisesRegex(ValueError, "immutable-reviewed-template-mismatch"):
                R.render(*pair())
        with self.assertRaisesRegex(ValueError, "duplicate-json-key"):
            R.render(b'{"schema":1,"schema":1}', read("three.binding.json"))

    def test_lib_sharding_and_underscore_true_specimens(self):
        out = R.render(read("libsais.lock.json"), read("libsais.binding.json"))
        self.assertEqual(out, read("libsais.workflow.txt"))
        gold = read("cpu-features.workflow.txt")
        # The prior manual publisher used formation order; normalize only
        # the literal package set, version map and the three display fields.
        fields = (
            (b'nbytes, enkits and cpu_features cohort', b'cpu_features, enkits and nbytes cohort', 2),
            (b'nbytes 0.1.5, enkits 1.12 and cpu_features 0.11.0.', b'cpu_features 0.11.0, enkits 1.12 and nbytes 0.1.5.', 1),
            (b'{"nbytes","enkits","cpu_features"}', b'{"cpu_features","enkits","nbytes"}', 1),
            (b'{"nbytes":"0.1.5","enkits":"1.12","cpu_features":"0.11.0"}',
             b'{"cpu_features":"0.11.0","enkits":"1.12","nbytes":"0.1.5"}', 1),
        )
        for old, new, count in fields:
            self.assertEqual(gold.count(old), count)
            gold = gold.replace(old, new)
        self.assertEqual(R.render(read("cpu-features.lock.json"), read("cpu-features.binding.json")), gold)

    def test_noncanonical_shard_and_filename(self):
        l = json.loads(read("libsais.lock.json"))
        b = json.loads(read("libsais.binding.json"))
        for name, candidate in (("libsais", "Formula/l/libsais.rb"),
                                ("libsais", "Formula/lib/not-libsais.rb"),
                                ("libsais", "Formula/lib/../lib/libsais.rb"),
                                ("spatialindex", "Formula/lib/spatialindex.rb")):
            l["sources"][name]["recipe"] = candidate
            lr = raw(l)
            b["lock_sha256"] = hashlib.sha256(lr).hexdigest()
            with self.subTest(path=candidate), self.assertRaisesRegex(ValueError, "invalid-locked-source"):
                R.render(lr, raw(b))
            l = json.loads(read("libsais.lock.json"))

    def test_exact_inventory_page_cap(self):
        def add_notices(l, n):
            l["sources"]["nsync"]["notices"].update({
                f"nsync-notice-{i}.txt": f"nsync-1.30.0/NOTICE-{i}" for i in range(n)
            })
        self.assertIn(b'assets?per_page=100', R.render(*pair(lock=lambda l: add_notices(l, 83))))
        with self.assertRaisesRegex(ValueError, "release-assets-exceed-one-reviewed-api-page"):
            R.render(*pair(lock=lambda l: add_notices(l, 84)))

    def test_exact_five_root_set_and_six_root_refusal(self):
        def add(l, n):
            for i in range(n):
                name = f"extra_{i}"
                src = dict(l["sources"]["nsync"])
                src.update(recipe=f"Formula/e/{name}.rb", notices={f"{name}-LICENSE.txt":"extra/LICENSE"})
                l["sources"][name] = src
        out = R.render(*pair(lock=lambda l: add(l, 2)))
        self.assertIn(b'set(m["bottles"]) != {"double-conversion","extra_0","extra_1","llhttp","nsync"}', out)
        self.assertIn(b'row["dependencies"] != deps', out)
        with self.assertRaisesRegex(ValueError, "not-standard-one-five-root-cohort"):
            R.render(*pair(lock=lambda l: add(l, 3)))

    def test_public_singleton_golden_only_normalizes_description(self):
        historical_sentence = (
            b"This bottle built, poured and passed the stock version smoke test on hosted macOS 15 "
            b"while Homebrew selected the Monterey target."
        )
        for n in ("vttest", "geographiclib"):
            with self.subTest(formula=n):
                gold = read(f"{n}.workflow.txt")
                self.assertEqual(gold.count(historical_sentence), 1)
                golden = gold.replace(historical_sentence, R.SINGLE_NOTE.encode("ascii"))
                lock, binding = read(f"{n}.lock.json"), read(f"{n}.binding.json")
                self.assertEqual(R.render(lock, binding), golden)
                self.assertIn(f'set(m["bottles"]) != {{"{n}"}}'.encode(), golden)
                self.assertIn(b'row["dependencies"] != deps', golden)
                self.assertIn(b'contents: write', golden)
                self.assertIn(b'actions: read', golden)

    def test_empty_cohort_not_singleton_and_cmake_profile_remains_reviewed(self):
        with self.assertRaisesRegex(ValueError, "not-standard-one-five-root-cohort"):
            R.render(*pair(lock=lambda lock: lock.update(sources={})))
        lock = read("geographiclib.lock.json")
        binding = json.loads(read("geographiclib.binding.json"))
        unqualified = R.render(lock, raw(binding))
        binding["notes_profile"] = "cmake-host-only"
        self.assertEqual(R.render(lock, raw(binding)),
                         unqualified.replace(R.SINGLE_NOTE.encode(), R.SINGLE_CMAKE_NOTE.encode()))

    def test_cli_mismatch_produces_no_workflow(self):
        p = subprocess.run([sys.executable, str(SCRIPT), str(HERE/"fixtures/two.lock.json"),
                            str(HERE/"fixtures/three.binding.json")], capture_output=True)
        self.assertEqual(p.returncode, 2)
        self.assertFalse(p.stdout)
        self.assertNotIn(b"49898166459", p.stderr)


if __name__ == "__main__":
    unittest.main()
