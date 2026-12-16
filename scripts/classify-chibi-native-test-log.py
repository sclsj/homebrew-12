#!/usr/bin/env python3
"""Redact one local Chibi test/canary failure log to a fixed status enum."""
import argparse
import os
import re
import stat
from pathlib import Path

MAX = 512 * 1024
CANARY = {
    "native-sandbox-unavailable", "native-formula-identity-mismatch", "native-test-policy-not-deny",
    "control-loopback-unavailable", "control-loopback-ambiguous", "control-loopback-network-permitted",
}
PATTERNS = {
    "sandbox-apply-refused": rb"sandbox-exec:\s*(?:sandbox_apply|could not apply|failed to apply|operation not permitted)|sandbox_apply:.*operation not permitted",
    "sandbox-profile-invalid": rb"sandbox-exec:.*(?:invalid|syntax error).*profile|sandbox-exec:.*unable to open.*profile",
    "legacy-test-setup-unavailable": rb"Gem::LoadError|Bundler::GemNotFound|cannot load such file|cannot (?:find|kill) child processes without",
    "legacy-test-pty-unavailable": rb"Errno::ENOTTY|inappropriate ioctl for device|(?:pty|pseudoterminal).*(?:operation not permitted|permission denied)",
    "formula-test-assertion-failed": rb"Minitest::Assertion|Test::Unit::AssertionFailedError|test returned false|assert_equal.*failed",
    "formula-test-timeout": rb"execution expired|Timeout::Error",
}


def classify(data):
    if data is None or not data.strip():
        return "empty-or-unavailable"
    found = set(x.decode("ascii") for x in re.findall(rb"(?m)^CHIBI_NATIVE_NETWORK_FAIL=([a-z-]+)\r?$",data)
                if x.decode("ascii") in CANARY)
    found.update(k for k,p in PATTERNS.items() if re.search(p,data,re.I))
    return next(iter(found)) if len(found)==1 else "multiple-failure-signals" if found else "unclassified"


def read_local(path):
    try:
        with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as fp:
            st=os.fstat(fp.fileno())
            if not stat.S_ISREG(st.st_mode) or not 0 < st.st_size <= MAX:
                return None
            x=fp.read(MAX+1)
            return x if len(x)<=MAX else None
    except (OSError,ValueError):
        return None


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("log",type=Path)
    x=p.parse_args()
    print(classify(read_local(x.log)))
