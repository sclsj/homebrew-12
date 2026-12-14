#!/usr/bin/env python3
"""Conservative static gate for a keg; runtime testing is still mandatory."""
import argparse
import json
import re
import subprocess
from pathlib import Path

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
    for line in item["linkage"].splitlines()[1:]:
        if not line.strip() or "(compatibility version" not in line:
            continue
        dep = line.strip().split(" (", 1)[0]
        # The dylib ID may appear here too. Relative paths need later runtime
        # resolution; brew linkage and the real Monterey test remain mandatory.
        if dep.startswith(("/usr/lib/", "/System/Library/", "@rpath/", "@loader_path/", "@executable_path/")):
            continue
        if any(dep.startswith(("/opt/homebrew/opt/" + d + "/", "/opt/homebrew/Cellar/" + d + "/")) for d in allowed):
            continue
        errors.append(f"{f}: unexpected linkage {dep}")
if not report:
    errors.append("No Mach-O files found")
print(json.dumps({"formula": args.formula, "files": report, "errors": errors}, indent=2))
if errors:
    raise SystemExit(1)
