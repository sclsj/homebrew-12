#!/usr/bin/env python3
"""Exercise real upstream source evidence with synthetic candidate bottle bytes."""
import argparse
import importlib.util
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def load(name):
    s = importlib.util.spec_from_file_location("mod", ROOT / "scripts" / f"{name}.py")
    m = importlib.util.module_from_spec(s)
    s.loader.exec_module(m)
    return m


g = load("gpatch-inline-source-proof")
base = load("attach-leaf-sources")
explicit = load("attach-reviewed-gpatch-sources")


def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def main(a):
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        layout = tmp / "layout"
        assets = layout / "assets"
        assets.mkdir(parents=True)
        c = {"schema": 1, "core_revision": g.CORE, "run_id": 123, "status": "ci-only-candidate-layout",
             "target": "arm64_monterey", "bottles": {}}
        source = {"schema": 1, "core_revision": g.CORE, "run_id": 123, "inline_gpatch_source_review": g.POLICY,
                  "sources": {"gpatch": g.ROW, "scdoc": {"version": "1.11.5", "recipe": "Formula/s/scdoc.rb",
                    "url": "https://git.sr.ht/~sircmpwn/scdoc/archive/1.11.5.tar.gz",
                    "sha256": "98780bbdf16c1bce89ef3a8c0f537ac6e4ea77087b609e7698857614488a2a62",
                    "source_extension": "tar.gz", "notices": {"scdoc-1-LICENSE.txt": "scdoc-1.11.5/COPYING"}}}}
        index = ""
        for n, row in source["sources"].items():
            raw = subprocess.check_output(["git", "-C", str(a.core), "show", f'{g.CORE}:{row["recipe"]}'])
            recipe = layout / "core" / row["recipe"]
            recipe.parent.mkdir(parents=True, exist_ok=True)
            recipe.write_bytes(raw + b"# synthetic overlay for exact source-only gate fixture\n")
            filename = f'{n}-{row["version"]}.arm64_monterey.bottle.tar.gz'
            path = assets / filename
            path.write_bytes((n + " synthetic bottle bytes for source gate test only").encode())
            index += f"{digest(path)}  {filename}\n"
            c["bottles"][n] = {"version": row["version"], "sha256": digest(path), "filename": filename,
                "source_recipe_sha256": hashlib.sha256(raw).hexdigest(), "release_recipe_sha256": digest(recipe),
                "dependencies": {}}
        (assets / "manifest.json").write_text(json.dumps(c))
        (assets / "SHA256SUMS").write_text(index)
        lock = tmp / "reviewed.json"
        lock.write_text(json.dumps(source))
        args = SimpleNamespace(lock=lock, layout=layout, core=a.core, sources=a.sources,
                               output=tmp / "explicit", proof=tmp / "raw-proof.json")
        original = subprocess.run
        def substitute(argv, *parameters, **keywords):
            if str(argv[0]) == "/usr/bin/ruby" and a.local_ruby_fixture:
                argv = [str(a.local_ruby_fixture), *argv[1:]]
            return original(argv, *parameters, **keywords)
        with patch.object(subprocess, "run", substitute):
            try:
                base.stage(layout, lock, a.core, a.sources, tmp / "ordinary")
            except ValueError as exc:
                assert str(exc) == "Additional corresponding-source materials need explicit inclusion: gpatch"
            else:
                raise AssertionError("Ordinary source gate was weakened")
            assert not (tmp / "ordinary").exists()
            explicit.run(args)
            proof = json.loads(args.proof.read_text())
            assert proof["additional_patch_or_resource_dsl_calls"] is False
            assert proof["license_sha256"] == digest(args.output / "gpatch-1-LICENSE.txt") == g.COPYING_SHA
            assert digest(args.output / "gpatch-2.8.1-build-recipe.rb.txt") == g.RECIPE_SHA
            assert digest(args.output / "gpatch-2.8.1-source.tar.xz") == g.SOURCE_SHA
            assert digest(args.output / "scdoc-1.11.5-source.tar.gz") == source["sources"]["scdoc"]["sha256"]
            shutil.copytree(a.sources, tmp / "tampered")
            tampered = tmp / "tampered/gpatch-2.8.1-source.tar.xz"
            with tampered.open("ab") as f:
                f.write(b"unexpected")
            try:
                g.archive_proof("gpatch", g.CORE, g.ROW,
                                (args.output / "gpatch-2.8.1-build-recipe.rb.txt").read_bytes(), tampered)
            except ValueError as exc:
                assert str(exc) == "Original GNU gpatch archive SHA changed"
            else:
                raise AssertionError("Archive pin stopped protecting gpatch")
    print("Ordinary gate still rejects; explicit gate preserves actual original formula, source and notice bytes.")


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    for k in ("core", "sources"):
        p.add_argument("--" + k, required=True, type=Path)
    p.add_argument("--local-ruby-fixture", type=Path)
    main(p.parse_args())
