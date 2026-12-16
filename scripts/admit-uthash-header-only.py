#!/usr/bin/env python3
"""Read-only-in-network, pinned uthash header-only candidate gate; never the default exporter."""
import argparse
import hashlib
import importlib.util
import io
import json
import re
import stat
import struct
import zipfile
from pathlib import Path

PRODUCER = ".github/workflows/monterey-uthash-header-proof.yml"
REPLAY_WORKFLOW = ".github/workflows/monterey-uthash-header-seal-rehearsal.yml"
REPLAY_BRANCH = "dot/uthash-header-seal-rehearsal"
REPLAY_ARTIFACT = "uthash-header-only-seal-rehearsal-NOT-PUBLISHABLE"
REPO = "sclsj/homebrew-12"
BRANCH = "dot/monterey-rollback"
BASE = {"id": 49837559519, "attempt": 1, "head": "17a8a4df1fbdf69db59b2e7e8190c7b248c7bb43",
        "artifact_id": 17019610164, "artifact_sha256": "d92cde97d98ae19ede3b43b6927ea38db0a81614b5a00857ced443be5f058b01",
        "artifact_size": 15963}
CONSUMER_SHA = "4822e34bcdbbed329b493d8a51af9af0cbde9025bcd3439e1f705b745a793d22"
AUDITOR_SHA = "33716232c12bdb6af387c357369f318569a8ea8d96092178f8e04c39ad42da06"
NAME = "uthash--2.3.0.arm64_monterey.bottle.tar.gz"
NOTICE = "uthash-2.3.0/LICENSE"
LOGS = {
    "source.json", "source-install-files.json", "bottle-files.json", "poured-install-files.json",
    "poured-after-tests-files.json", "original-metadata.json", "result.json", "formula-info.json",
    "consumer-source-sha256.txt", "consumer-binary-sha256.txt", "consumer-run.txt",
    "consumer-build-version.txt", "consumer-linked-libraries.txt", "consumer-homebrew-headers.txt",
    "compiler.txt", "host.txt", "sdk-version.txt", "formula-test-source.log", "formula-test-poured.log", "pour.log",
}
HEX = re.compile(r"[0-9a-f]{64}")
HEAD = re.compile(r"[0-9a-f]{40}")
AUDITOR_PATH = Path(__file__).resolve().with_name("check-uthash-header-proof.py")
if AUDITOR_PATH.is_symlink() or hashlib.sha256(AUDITOR_PATH.read_bytes()).hexdigest() != AUDITOR_SHA:
    raise SystemExit("refusing to execute different reviewed uthash auditor")
SPEC = importlib.util.spec_from_file_location("uthash_proof_audit", AUDITOR_PATH)
audit = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(audit)
need, sha = audit.need, audit.sha


def read(path, cap=400000):
    return audit.regular(path, cap)


def canonical(obj):
    return (json.dumps(obj, sort_keys=True, indent=2) + "\n").encode()


def hosted_run(obj, ident, attempt, head, *, branch=BRANCH, workflow=PRODUCER):
    need(obj.get("id") == ident and obj.get("run_attempt") == attempt and obj.get("head_sha") == head
         and obj.get("head_branch") == branch and obj.get("path") == workflow and obj.get("event") == "push"
         and obj.get("status") == "completed" and obj.get("conclusion") == "success"
         and obj.get("repository", {}).get("full_name") == REPO
         and obj.get("head_repository", {}).get("full_name") == REPO, "not a successful exact same-repo hosted producer run")


def evidence_zip(raw):
    docs = {}
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        need(0 < len(z.infolist()) <= 48, "unexpected evidence ZIP member count")
        for member in z.infolist():
            name = member.filename
            filetype = stat.S_IFMT(member.external_attr >> 16)
            if name == "uthash-proof-evidence/" and member.is_dir():
                continue
            name = name.removeprefix("uthash-proof-evidence/")
            need(re.fullmatch(r"[A-Za-z0-9_.-]+", name) and name not in docs and
                 not member.is_dir() and filetype in (0, stat.S_IFREG) and member.file_size <= 400000,
                 f"unsafe evidence ZIP member: {name!r}")
            docs[name] = z.read(member)
    return docs


def old_zip(path):
    raw = read(path)
    need(len(raw) == BASE["artifact_size"] and sha(raw) == BASE["artifact_sha256"], "wrong exact prior proof ZIP")
    return evidence_zip(raw)


def disk_docs(directory):
    need(not directory.is_symlink() and directory.resolve() == directory and directory.is_dir(),
         "fresh evidence directory must be canonical")
    return {name: read(directory / name) for name in LOGS}


def inventory(report, label, sbom):
    rows = report["files"]
    paths = [row["path"] for row in rows]
    expected = audit.EXPECTED if sbom else audit.EXPECTED - {"sbom.spdx.json"}
    need(len(paths) == len(expected) and set(paths) == expected, f"wrong exact {label} inventory")
    for row in rows:
        path = row["path"]
        need(set(row) == {"path", "mode", "size", "sha256", "kind"} and isinstance(row["size"], int)
             and 0 < row["size"] <= audit.MAX_FILE and HEX.fullmatch(row["sha256"])
             and re.fullmatch(r"0[0-7][0-7][0-7]", row["mode"]) and int(row["mode"], 8) & 0o111 == 0,
             f"{label}: unsafe inventory entry {path}")
        if path in audit.PAYLOAD:
            need(row["kind"] == "payload" and row["sha256"] == audit.PAYLOAD[path][1], f"{label}: wrong upstream payload {path}")
        else:
            need(row["kind"] == "brew-metadata", f"{label}: wrong metadata classification")
        if path == ".brew/uthash.rb":
            need(row["sha256"] == audit.EMBEDDED_RECIPE, f"{label}: wrong exact embedded formula")


def hash_line(d, label):
    m = re.fullmatch(rb"([0-9a-f]{64})  [^\r\n]+\r?\n", d)
    need(m is not None, f"invalid {label} evidence digest record")
    return m[1].decode()


def ordinary_pour_marker(raw_log):
    """Match the existing marker using only the pinned Brew headline's visible SGR styling."""
    # FormulaInstaller#pour calls ohai: Formatter's blue arrow and bold headline,
    # with foreground/default and style resets. Do not erase other terminal commands
    # or accept concealed text, dark backgrounds, or a carriage-return overwrite.
    decoration = re.compile(rb"\x1b\[(?:(?:0|1|34|39)(?:;(?:0|1|34|39))*)?m")
    forbidden = re.compile(rb"[\x00-\x08\x0a-\x1f\x7f-\x9f]")
    marker = re.compile(rb"(?mi)\bpouring\b[^\r\n]*uthash")
    for line in re.split(rb"\r?\n", raw_log):
        display = decoration.sub(b"", line)
        if not forbidden.search(display) and marker.search(display):
            return True
    return False


def checked_docs(docs):
    need(LOGS <= set(docs), "required producer evidence missing")
    docs = {name: docs[name] for name in LOGS}
    j = lambda name: audit.load_json(docs[name])
    src, orig, bot, pour = map(j, ("source.json", "source-install-files.json", "bottle-files.json", "poured-install-files.json"))
    need(src["formula"] == "homebrew/core/uthash" and src["version"] == "2.3.0"
         and src["source_url"] == audit.SOURCE_URL and src["source_commit"] == audit.SOURCE_COMMIT
         and src["source_sha256"] == audit.SOURCE and src["recipe_sha256"] == audit.RECIPE
         and src["embedded_recipe_sha256"] == audit.EMBEDDED_RECIPE
         and src["tap_git_revision"] == audit.CORE and src["brew_git_revision"] == audit.BREW
         and src["license"] == "BSD-1-Clause" and src["source_size"] == 191291
         and src["source_members"][NOTICE] == {"sha256": audit.PAYLOAD["LICENSE"][1], "size": 1141},
         "wrong source, recipe, Brew/core revision or license evidence")
    members = src["source_members"]
    need(set(members) == {"uthash-2.3.0/" + v[0] for v in audit.PAYLOAD.values()} and
         all(members["uthash-2.3.0/" + k]["sha256"] == v for k,v in audit.PAYLOAD.values()), "wrong upstream source member inventory")
    inventory(orig, "source install", False)
    inventory(bot, "bottle", True)
    inventory(pour, "poured install", True)
    need(orig["poured_from_bottle"] is False and pour["poured_from_bottle"] is True
         and j("poured-after-tests-files.json") == pour
         and bot["tag"] == "arm64_monterey" and bot["reported_cellar"] in ("any_skip_relocation", ":any_skip_relocation")
         and HEX.fullmatch(bot["archive_sha256"]) and 0 < bot["archive_size"] <= 400000
         and bot["metadata_sha256"] == sha(docs["original-metadata.json"])
         and j("result.json") == audit.final(src, orig, bot, pour), "inconsistent exact source/bottle/pour proof")
    need(hash_line(docs["consumer-source-sha256.txt"], "consumer source") == CONSUMER_SHA
         and docs["consumer-run.txt"].strip() == b"uthash arm64 macOS 12.0 target, hosted consumer passed"
         and re.search(rb"(?m)^ProductVersion:\s+15\.\d", docs["host.txt"])
         and re.fullmatch(rb"\d+\.\d+(\.\d+)?", docs["sdk-version.txt"].strip())
         and b"Apple clang" in docs["compiler.txt"], "wrong hosted consumer, compiler, SDK, or measured host class")
    build = docs["consumer-build-version.txt"]
    need(build.count(b"LC_BUILD_VERSION") == 1 and re.search(rb"(?m)^\s*platform\s+MACOS[ \t]*$", build)
         and re.search(rb"(?m)^\s*minos\s+12\.0(?:\.0)?[ \t]*$", build), "invalid measured consumer deployment target")
    link = docs["consumer-linked-libraries.txt"].splitlines()
    need(len(link) == 2 and link[1].split()[0] == b"/usr/lib/libSystem.B.dylib", "unexpected linking in hosted consumer")
    headers = [str(audit.KEG / p).encode() for p in sorted(audit.PAYLOAD) if p.startswith("include/")]
    need(docs["consumer-homebrew-headers.txt"].splitlines() == headers, "wrong compiler Homebrew include provenance")
    for file in ("formula-test-source.log", "formula-test-poured.log"):
        need(re.search(rb"Testing (?:homebrew/core/)?uthash\b", docs[file]), f"ordinary formula test evidence missing: {file}")
    need(bot["archive_sha256"] and ordinary_pour_marker(docs["pour.log"]),
         "ordinary local Brew pour evidence missing")
    return {"docs": docs, "source": src, "bottle": bot,
            "consumer_sha256": hash_line(docs["consumer-binary-sha256.txt"], "consumer binary")}


def verify_consumer(raw):
    """Inspect only the disposable consumer, never approve a linked artifact in the bottle."""
    need(len(raw) >= 32, "truncated consumer header")
    magic, cpu, _, kind, count, size, _, _ = struct.unpack_from("<8I", raw)
    need(magic == 0xfeedfacf and cpu == 0x0100000c and kind == 2 and count <= 128 and 32 + size <= len(raw),
         "consumer is not thin arm64 Mach-O MH_EXECUTE")
    off, versions, dylibs, rpaths = 32, [], [], []
    for _ in range(count):
        need(off + 8 <= 32 + size, "truncated consumer load command")
        cmd, length = struct.unpack_from("<2I", raw, off)
        need(length >= 8 and length % 8 == 0 and off+length <= 32+size, "invalid consumer load command size")
        if cmd == 0x32:
            need(length >= 24, "truncated consumer LC_BUILD_VERSION")
            platform, minimum, sdk, ntools = struct.unpack_from("<4I", raw, off+8)
            need(length == 24+8*ntools and (sdk >> 16) >= 12, "invalid consumer SDK/build tools metadata")
            versions.append((platform, minimum))
        elif cmd in (0xc, 0x80000018, 0x8000001f, 0x20, 0x80000023):
            need(cmd == 0xc and length >= 24, "non-ordinary consumer dylib dependency")
            nameoff, = struct.unpack_from("<I", raw, off+8)
            need(24 <= nameoff < length, "invalid consumer load dylib name")
            name, sep, _ = raw[off+nameoff:off+length].partition(b"\0")
            need(sep, "unterminated consumer dylib name")
            dylibs.append(name)
        elif cmd in (0x8000001c, 0x6, 0xd):
            rpaths.append(cmd)
        off += length
    need(off == 32 + size and versions == [(1, 0x000c0000)]
         and dylibs == [b"/usr/lib/libSystem.B.dylib"] and not rpaths,
         "consumer binary does not match arm64 macOS 12.0 and exact system link evidence")


def inputs(a):
    need(sha(read(AUDITOR_PATH)) == AUDITOR_SHA, "pinned reviewed uthash auditor differs")
    hosted_run(audit.load_json(read(a.baseline_run)), BASE["id"], BASE["attempt"], BASE["head"])
    baseline = checked_docs(old_zip(a.baseline_zip))
    current = checked_docs(disk_docs(a.evidence.resolve()))
    actual_source = audit.source_records(a.source, a.recipe, a.evidence / "formula-info.json")
    actual_bottle = audit.bottle_records(a.archive, a.metadata)
    raw_consumer = read(a.consumer)
    verify_consumer(raw_consumer)
    need(sha(read(a.consumer_source)) == CONSUMER_SHA and sha(raw_consumer) == current["consumer_sha256"]
         and actual_source == current["source"] == baseline["source"] and actual_bottle == current["bottle"],
         "actual original inputs, new exact bottle or consumer do not bind to the evidence")
    compare = {r["path"]: r["sha256"] for r in baseline["bottle"]["files"] if r["kind"] == "payload"}
    need(compare == {r["path"]: r["sha256"] for r in actual_bottle["files"] if r["kind"] == "payload"},
         "fresh bottle not identical in payload to prior tested headers/docs")
    return baseline, current


def seal(a, current, baseline):
    h = a.head
    need(a.run > BASE["id"] and a.attempt > 0 and HEAD.fullmatch(h) and h != BASE["head"],
         "fresh separately identified producer run is required")
    return {"schema": 1, "kind": "uthash-private-candidate-seal-v1",
            "producer": {"repo": REPO, "id": a.run, "attempt": a.attempt, "head": h, "branch": REPLAY_BRANCH, "workflow": REPLAY_WORKFLOW},
            "prior_success": BASE, "prior_proof_archive_sha256": baseline["bottle"]["archive_sha256"],
            "fresh_archive_sha256": current["bottle"]["archive_sha256"],
            "fresh_metadata_sha256": current["bottle"]["metadata_sha256"],
            "current_evidence_sha256": {k: sha(v) for k,v in current["docs"].items()},
            "consumer_binary_sha256": current["consumer_sha256"], "consumer_source_sha256": CONSUMER_SHA,
            "source_archive_sha256": audit.SOURCE, "license_member_sha256": audit.PAYLOAD["LICENSE"][1],
            "original_recipe_sha256": audit.RECIPE, "embedded_recipe_sha256": audit.EMBEDDED_RECIPE,
            "fresh_package_payload": current["bottle"]["files"], "verified_sdk_scope": "hosted-macos-15-apple-sdk",
            "native_monterey_verified": False, "full_monterey_abi_verified": False, "publication_admitted": False}


def postrun(a, sealed):
    # These pin arguments must come from a reviewed, independent successful run record, not the bundle.
    need(HEX.fullmatch(a.reviewed_seal_sha256)
         and sha(canonical(sealed)) == a.reviewed_seal_sha256, "no independent seal pin or seal mismatch")
    p = sealed["producer"]
    hosted_run(audit.load_json(read(a.producer_run)), p["id"], p["attempt"], p["head"],
               branch=REPLAY_BRANCH, workflow=REPLAY_WORKFLOW)
    api = audit.load_json(read(a.producer_proof_metadata))
    recorded_zip = read(a.producer_proof_zip, 400000)
    wr = api.get("workflow_run", {})
    need(a.producer_proof_id > 0 and HEX.fullmatch(a.producer_proof_sha256) and
         api.get("id") == a.producer_proof_id and api.get("expired") is False and
         api.get("name") == REPLAY_ARTIFACT and
         api.get("digest") == "sha256:" + a.producer_proof_sha256 == "sha256:" + sha(recorded_zip) and
         api.get("size_in_bytes") == len(recorded_zip) and wr.get("id") == p["id"] and wr.get("head_sha") == p["head"]
         and wr.get("head_branch") == REPLAY_BRANCH and wr.get("repository_id") == 1496035881
         and wr.get("head_repository_id") == 1496035881, "fresh proof ZIP absent or not exact successful producer's pinned asset")
    hosted = evidence_zip(recorded_zip)
    need(hosted.get("header-only-candidate-seal.json") == canonical(sealed)
         and all(k in hosted and sha(hosted[k]) == v for k,v in sealed["current_evidence_sha256"].items()),
         "independent successful replay ZIP does not contain this exact seal and evidence")
    need(a.output.parent.resolve() == a.output.parent and a.output.parent.is_dir()
         and not a.output.exists() and not a.output.is_symlink(), "use an absent private output path")
    a.output.mkdir(mode=0o700)
    def emit(name, data):
        with (a.output / name).open("xb") as f:
            f.write(data)
    manifest = {"schema": 1, "status": "ci-only-candidate-layout", "scope": "uthash-header-only-private",
                "target": "arm64_monterey", "run_id": p["id"], "core_revision": audit.CORE,
                "external_dependencies": {}, "publication_admitted": False,
                "native_monterey_verified": False, "full_monterey_abi_verified": False,
                "reviewed_seal_sha256": a.reviewed_seal_sha256,
                "bottles": {"uthash": {"version": "2.3.0", "filename": NAME, "dependencies": {},
                    "size": len(read(a.archive)), "sha256": sealed["fresh_archive_sha256"],
                    "source_recipe_sha256": audit.RECIPE, "scope": "header-and-docs-only",
                    "tested_hosted_prefix": "/opt/homebrew", "tested_hosted_cellar": "/opt/homebrew/Cellar"}}}
    archive_bytes, meta_bytes, recipe_bytes = read(a.archive), read(a.metadata), read(a.recipe)
    need(sha(archive_bytes) == sealed["fresh_archive_sha256"] and sha(meta_bytes) == sealed["fresh_metadata_sha256"]
         and sha(recipe_bytes) == audit.RECIPE, "verified bytes changed before copying")
    for name,data in ((NAME, archive_bytes), ("manifest.json", canonical(manifest)),
                      ("uthash.original-metadata.json", meta_bytes), ("uthash.source-recipe.rb", recipe_bytes),
                      ("uthash.reviewed-seal.json", canonical(sealed))):
        emit(name, data)
    emit("SHA256SUMS", "".join(f"{sha(p.read_bytes())}  {p.name}\n" for p in sorted(a.output.iterdir())).encode())
    return manifest


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="action", required=True)
    for action in ("seal", "admit"):
        ap = sub.add_parser(action)
        for path in ("baseline-run", "baseline-zip", "evidence", "source", "recipe", "archive", "metadata",
                     "consumer", "consumer-source"):
            ap.add_argument("--" + path, required=True, type=Path)
        for field in ("run", "attempt"):
            ap.add_argument("--" + field, required=True, type=int)
        ap.add_argument("--head", required=True)
        if action == "admit":
            ap.add_argument("--reviewed-seal-sha256", required=True)
            ap.add_argument("--producer-run", required=True, type=Path)
            ap.add_argument("--producer-proof-metadata", required=True, type=Path)
            ap.add_argument("--producer-proof-zip", required=True, type=Path)
            ap.add_argument("--producer-proof-id", required=True, type=int)
            ap.add_argument("--producer-proof-sha256", required=True)
            ap.add_argument("--output", required=True, type=Path)
    a = p.parse_args()
    try:
        baseline, current = inputs(a)
        data = seal(a, current, baseline)
        if a.action == "admit":
            data = postrun(a, data)
        print(canonical(data).decode(), end="")
    except (ValueError, OSError, EOFError, KeyError, TypeError, IndexError, struct.error, zipfile.BadZipFile) as exc:
        p.exit(1, f"uthash header-only admission refused: {exc}\n")


if __name__ == "__main__":
    main()
