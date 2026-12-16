# Libedit no-build direct signed Apple interpreter preflight

The earlier [no-build probe](https://github.com/sclsj/homebrew-12/actions/runs/49858229170)
found SDKROOT only: exported Bash `0000000`, selected system Python
`4000002`, direct clean child using the same shim `4000002`, nothing extra
from xcrun dispatch. It did not reveal the value or who set it. The old
exact witness guard is untouched, never strips keys, and has not passed.

This separate hosted-only job measures a single reviewed route.
[GitHub's ARM64 macOS 15 image documentation](https://github.com/actions/runner-images/blob/main/images/macos/macos-15-arm64-Readme.md#xcode)
lists Xcode 16.4 build 16F6 at `/Applications/Xcode_16.4.app` with macOS
15.5 SDK. The preflight checks that exact bundle and build, then uses only
its canonical Apple Python3.framework's Current version executable, its
same-version Python3 framework binary, the in-bundle Clang, and exact SDK
settings. It refuses missing paths, alternative toolchains, framework
escapes, a different SDK/build marker, and missing [strict Apple-signing requirements](https://developer.apple.com/documentation/technotes/tn3127-inside-code-signing-requirements).
It checks ARM64 Python Mach-O load commands without running that executable:
only Apple system paths and the same measured same-version Python3 framework,
with bounded trusted runpaths and no LC_DYLD_ENVIRONMENT. Unrecognized
paths or bundles fail with a fixed enum; no fallback interpreter is tried.

The existing `/usr/bin/python3` launcher is just the measurement supervisor,
already known to expose SDKROOT. It refuses actual loader/Python key
overrides in its own process and does not act as the measured interpreter.
In a separate direct launch outside any witness code, `env -i` supplies
the exact closed existing child environment, and Python runs `-I -S -B`
without user-site imports, under the exact resolved signed executable
rather than the OS or xcrun shim. The child does **not** unset or ignore
any variables: the same original `DYLD_*`/`DEVELOPER_DIR`/`SDKROOT`
check must yield zero inside the exact direct process. Missing and
unattestable results fail. Success reports only immutable measured
digests and a zero mask; library binary identity is rechecked after
the probe. The SDK settings digest is not a hash of the full SDK.

Run only on the dedicated
`dot/monterey-libedit-direct-toolchain-preflight` ARM64 hosted `macos-15`
ref. It produces no binaries, trace/runtime evidence, uploaded files or
release state. A successful measurement would still need a separately
reviewed pin of full exact interpreter/framework/clang/settings digests
and repeat of the zero guard on the eventual fresh witness launch.
A failed measurement changes nothing. Neither outcome proves any
Monterey ABI or runtime property. The user's daily Mac is never used.
