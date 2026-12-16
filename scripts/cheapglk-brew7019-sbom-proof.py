#!/usr/bin/env python3
"""Narrow, byte-exact proof for one pinned Homebrew CheapGlk SBOM rewrite."""
import datetime
import hashlib
import json
import re
from typing import NamedTuple


class Brew7019Profile(NamedTuple):
    brew_commit: str
    brew_version: str
    core_commit: str
    recipe_sha256: str


PROFILE = Brew7019Profile(
    "b8443ca5951c6e793802490f83ebfab3c45aa338", "7.0.19",
    "4a83db5585d1f332777bd583b740b7a5bf549bf3",
    "d1973691f4f197ed8946ca2a525fa626d796ece56a00cd048a60daaa0e26b9df",
)
NAME, VERSION = "cheapglk", "1.0.7"
SOURCE = "87b9a19d741c71a8d3bffbb0fd7833410672006d3815717c70860e1681043d4c"
URL = "https://www.eblong.com/zarf/glk/cheapglk-107.tar.gz"
ARCHIVE_ID = "SPDXRef-Archive-cheapglk-src"
FILE_ID = "SPDXRef-File-cheapglk"
CREATOR = "Tool: https://github.com/Homebrew/brew"
TIME = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ")


def need(value, code):
    if not value:
        raise ValueError(code)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def strict_json(raw):
    def unique(pairs):
        out = {}
        for k,v in pairs:
            need(k not in out, "duplicate-json-key")
            out[k] = v
        return out
    def bad_constant(_name):
        raise ValueError("unsupported-json-constant")
    need(0 < len(raw) <= 1024*1024, "json-size-unverified")
    doc = json.loads(raw,object_pairs_hook=unique,parse_constant=bad_constant)
    need(isinstance(doc,dict), "json-object-required")
    return doc


def canonical(obj):
    return json.dumps(obj,ensure_ascii=True,sort_keys=True,separators=(",",":"),allow_nan=False)


def original_profile(created):
    """The pinned Brew 7.0.19 bottling profile for this unpatched zero-dep source."""
    check = [{"algorithm":"SHA256","checksumValue":SOURCE}]
    return {
        "SPDXID":"SPDXRef-DOCUMENT","spdxVersion":"SPDX-2.3",
        "name":"SBOM-SPDX-cheapglk-1.0.7","dataLicense":"CC0-1.0",
        "documentNamespace":"https://formulae.brew.sh/spdx/cheapglk-1.0.7.json",
        "creationInfo":{"created":created,"creators":[CREATOR]},
        "documentDescribes":[ARCHIVE_ID],
        "files":[{"SPDXID":FILE_ID,"fileName":"cheapglk-107.tar.gz","checksums":check}],
        "packages":[{
            "SPDXID":ARCHIVE_ID,"name":NAME,"versionInfo":VERSION,"filesAnalyzed":False,
            "licenseDeclared":"NOASSERTION","builtDate":created,"licenseConcluded":"MIT",
            "downloadLocation":URL,"copyrightText":"NOASSERTION",
            "externalRefs":[{"referenceCategory":"PACKAGE-MANAGER",
                             "referenceLocator":"pkg:brew/homebrew/core/cheapglk@1.0.7",
                             "referenceType":"purl"}],
            "checksums":check,
        }],
        "relationships":[{
            "spdxElementId":FILE_ID,"relationshipType":"PACKAGE_OF","relatedSpdxElement":ARCHIVE_ID,
        }],
    }


def creation_block(created, creator):
    # JSON.pretty_generate's concrete layout for the pinned Ruby writer. The
    # rest of the actual archive text is copied byte-for-byte, never rendered.
    return (
        b'  "creationInfo": {\n    "created": "'+created.encode("ascii")+
        b'",\n    "creators": [\n      "'+creator.encode("ascii")+b'"\n    ]\n  }'
    )


def exact_equivalence(original, poured, receipt_bytes, profile, original_pin, receipt_pin):
    need(isinstance(profile,Brew7019Profile) and profile==PROFILE, "not-pinned-homebrew-and-core")
    need(digest(original)==original_pin and digest(receipt_bytes)==receipt_pin, "source-sbom-or-receipt-pin-mismatch")
    source, result, receipt = strict_json(original),strict_json(poured),strict_json(receipt_bytes)
    receipt_source=receipt.get("source")
    need(receipt.get("homebrew_version")==PROFILE.brew_version and receipt.get("arch")=="arm64",
         "poured-receipt-toolchain-mismatch")
    need(receipt.get("poured_from_bottle") is True and receipt.get("built_as_bottle") is True and
         receipt.get("runtime_dependencies")==[], "poured-receipt-bottle-or-closure-mismatch")
    need(isinstance(receipt_source,dict) and receipt_source.get("tap")=="homebrew/core" and
         receipt_source.get("tap_git_head")==PROFILE.core_commit, "poured-receipt-tap-or-revision-mismatch")
    need(isinstance(receipt_source.get("versions"),dict) and receipt_source["versions"].get("stable")==VERSION,
         "poured-receipt-formula-version-mismatch")
    epoch=receipt.get("time")
    need(type(epoch) is int and 0<epoch<2**32, "poured-receipt-time-unverified")
    after_time=datetime.datetime.fromtimestamp(epoch,datetime.timezone.utc)
    installed=after_time.isoformat(timespec="seconds").replace("+00:00","Z")
    creation=source.get("creationInfo")
    old=creation.get("created") if isinstance(creation,dict) else None
    need(isinstance(old,str) and TIME.fullmatch(old),"original-sbom-creation-time-format")
    old_time=datetime.datetime.strptime(old,"%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
    need(old_time<after_time and canonical(source)==canonical(original_profile(old)),
         "original-sbom-profile-or-clock-unverified")
    creator=CREATOR+"@"+PROFILE.brew_version
    before=creation_block(old,CREATOR)
    after=creation_block(installed,creator)
    need(original.count(before)==1 and poured==original.replace(before,after,1) and original!=poured,
         "poured-sbom-not-exact-two-field-byte-rewrite")
    expected=original_profile(old)
    expected["creationInfo"]={"created":installed,"creators":[creator]}
    need(canonical(result)==canonical(expected),"poured-sbom-profile-mismatch")
    return {
        "sbom_equivalence":"cheapglk-1.0.7-pinned-brew-7.0.19-receipt-creation-bytes-only",
        "original_sbom_sha256":original_pin, "poured_sbom_sha256":digest(poured),
        "poured_receipt_sha256":receipt_pin,"brew_commit":PROFILE.brew_commit,
        "core_commit":PROFILE.core_commit,"recipe_sha256":PROFILE.recipe_sha256,
        "brew_version":PROFILE.brew_version,"formula_version":VERSION,
    }
