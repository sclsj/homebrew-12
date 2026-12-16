# No-build hosted libedit environment preflight

Exact witness attempts 49856539457 and retrospective 49857256838 failed
the original Python environment guard. Cause is unclassified until the
measurement below. No change to the guard or witness is made here.
Dedicated workflow branch: `dot/monterey-libedit-env-preflight`.

The same `macos-15` hosted ARM and `/usr/bin/python3` observe names only at
four boundaries. Bash's own builtin captures exported keys before an
external protected helper runs. The selected Python reads its own keys
and compares with Bash (independent added and removed sets). It then starts
a Python child with exactly the explicit existing witness linkage subprocess
environment map, without changing the parent. Finally it measures an
xcrun-dispatched Python using that same explicit map as a dispatch proxy,
not an Apple compiler or actual linkage run. If dispatch is unavailable,
its masks are placeholders, not clean proof. No Homebrew install, SDK
data read, compilation, release, artifact upload, or device is involved.

Each output mask is two hex family digits followed by five hex reviewed
key digits. Decode bit positions (least significant first) with
`FAMILIES` and `REVIEWED` tuples in the script. Family bit 2 is "unknown
DYLD key present"; no unknown names or any values are emitted. For example
`4000002` means SDKROOT only and `0000000` means none observed for that
boundary. Original direct guard refuses whenever direct is nonzero. The
existing explicit linkage environment is only observed free of relevant
keys if the allowlisted direct child reports `0000000` and `clean-guard
clear`; this does not authorize changing the witness. If direct is clean
this fresh no-build run did not reproduce the original environment. A
difference in a fresh step cannot identify what existed only after
earlier build/runner activity; preserve that caveat and do not assume
instrumentation or an SDK override of any particular value.
