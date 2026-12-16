#!/usr/bin/env python3
"""Conservative static gate for a keg; runtime testing is still mandatory."""
import argparse
import importlib.util
import json
import re
import subprocess
from pathlib import Path

spec = importlib.util.spec_from_file_location("paths", Path(__file__).with_name("macho-paths.py"))
paths = importlib.util.module_from_spec(spec)
spec.loader.exec_module(paths)

p = argparse.ArgumentParser()
p.add_argument("keg", type=Path)
p.add_argument("--formula", required=True)
p.add_argument("--allow-dep", action="append", default=[])
args = p.parse_args()
keg = args.keg.resolve()
allowed = [args.formula, *args.allow_dep]
magics = {b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca", b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca"}
report = []
errors = []
def run(*cmd):
    return subprocess.check_output(cmd, text=True, stderr=subprocess.STDOUT)
def version(v):
    return tuple((list(map(int, v.split("."))) + [0, 0])[:3])

for f in sorted(keg.rglob("*")):
    if f.is_symlink() or not f.is_file():
        continue
    with f.open("rb") as stream:
        if stream.read(4) not in magics:
            continue
    if "Mach-O" not in run("file", "-b", str(f)):
        continue
    item = {"path": str(f.relative_to(keg))}
    report.append(item)
    item["architectures"] = run("lipo", "-archs", str(f)).strip().split()
    item["build"] = run("vtool", "-show-build", str(f))
    item["linkage"] = run("otool", "-L", str(f))
    if item["architectures"] != ["arm64"]:
        errors.append(f"{f}: unexpected architecture")
    targets = re.findall(r"^\s*minos\s+([\d.]+)", item["build"], re.M)
    platforms = re.findall(r"^\s*platform\s+(\S+)", item["build"], re.M)
    if not targets or any(version(v) > (12, 0, 0) for v in targets) or platforms != ["MACOS"]:
        errors.append(f"{f}: incompatible or missing build target")
    load_commands = run("otool", "-l", str(f))
    try:
        item["rpaths"] = paths.rpaths(load_commands)
    except ValueError as exc:
        errors.append(f"{f}: {exc}")
        item["rpaths"] = []
    item["relative_path_checks"] = {}
    for path in item["rpaths"]:
        state = paths.classify(path, str(f), str(keg), allowed, runpath=True)
        if state is None:
            errors.append(f"{f}: unexpected LC_RPATH {path}")
        elif "needs runtime" in state:
            item["relative_path_checks"][path] = state
    for line in item["linkage"].splitlines()[1:]:
        if not line.strip() or "(compatibility version" not in line:
            continue
        dep = line.strip().split(" (", 1)[0]
        state = paths.classify(dep, str(f), str(keg), allowed)
        if state is None:
            errors.append(f"{f}: unexpected linkage {dep}")
        elif "needs runtime" in state:
            item["relative_path_checks"][dep] = state
if not report:
    errors.append("No Mach-O files found")
print(json.dumps({"formula": args.formula, "files": report, "errors": errors}, indent=2))
if errors:
    raise SystemExit(1)
