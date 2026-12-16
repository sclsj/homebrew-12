# Exact same-process ARM64 libedit witness, hosted only

No existing resolver, audit, failed loader check, workflow or publisher is
replaced. This independently checks the one reviewed libedit 20260512-3.1
in the disposable ARM64 macOS 15 runner under the dedicated
`dot/monterey-libedit-runtime-witness` branch. It performs no installs,
unlinks, remote writes, publication or cache admission. Only its linked
test executable is written to runner-temporary scratch, then removed.

In a future branch-specific workflow, run the unchanged primary source
build, original audits and formula tests, output/digest checks, fresh
local repour, receipt and full standard plus libedit-specific keg audits,
as done by the existing hosted driver. Call this helper immediately
after the re-poured audit with the same run's unchanged evidence:

```sh
python3 scripts/verify-libedit-runtime-witness.py \
  --poured-audit "$evidence/poured-keg.json" \
  --archive "$original_bottle" --archive-sha256 "$previously_verified_original_bottle_sha" \
  --bottle-metadata "$original_brew_metadata" --source-archive "$verified_original_source"
```

The original raw trace test must remain untouched; if run, its old fail
stays a fail. The witness is a different evidence result and runner lane,
not an override. Do not make a writable dependency on a historical or
failed output. No GitHub workflow is enabled by these files.

The supervisor revalidates the exact source/notice, original pinned Brew
metadata, digest/size, current poured receipt, and the exact current
dynamic audit. It independently measures and opens the canonical
installed libedit file, preserves the open inode, rechecks bytes/metadata
before and after, and extracts one strictly parsed ARM64 dylib LC_UUID.
It compiles a single small caller against that installed library and header
using the normal Apple SDK and applies the existing strict actual-caller
architecture, minimum, ID and linkage audit. The environment passed to
the compiler and witness is closed, no dyld path/base/insert overrides.

The same process does the actual el_init/el_end call and checks
[`dladdr`](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man3/dladdr.3.html)
on the bound symbol before and after. Its image header must occur exactly
once in a bounded [dyld image list](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man3/dyld.3.html),
have an unchanging LC_UUID identical to the audited on-disk library's,
and both loader and address spellings must canonicalize to the exact
previously measured file and inode. An alternate keg, copied exact-byte
file, opaque address/path, unrelated Apple/Brew/foreign libedit, any
additional curses implementation, a missing exact system ncurses, or
an image added/removed during the witnessed call fails. The witness
never opens/forces ncurses. The same image set must include exactly one
literal `/usr/lib/libncurses.5.4.dylib` ARM64 dylib with a nonzero LC_UUID.
Dynamic loaded image listing is not byte-for-byte hashing of loaded
memory; it corroborates an immutable observed file through a runtime
address, loaded UUID, loader path/inode and no competing images. The
single-thread small program and identical bounded snapshots plus callback
counts are deliberate constraints, not a generic safe image enumeration API.

The original executable IDs, exact receipt and closure, target settings,
and exact payload evidence remain independent; this helper does not
establish whether similarly named system images export the required
symbols on Monterey. No proprietary cache/SDK bits, private image names,
UUIDs, pointer addresses, stdout of the helper caller, or inode numbers
are published; only stable reason labels or bounded success fields with
exact artifact, source, metadata and poured-file/audit digests. A real
authorized hosted ARM64 run is needed to validate the C interaction with
dyld and determine actual result; the local tests exercise only synthetic
Mach-O headers, private protocol, and ordinary path/inode changes.
Nothing here proves Monterey ABI, native Monterey runtime, or release
eligibility. In particular it cannot upgrade run 49854076195.
