# Script-only hosted proof: clitest 0.5.0

This is a separate, exact rehearsal lane. Do not change the generic Mach-O
auditor, bypass an existing release gate, publish anything, or give any result
a Monterey ABI or runtime label. Homebrew already publishes an architecture-free
all bottle for this version; prove that exact bottle before considering a duplicate.

## Pins

- [Pinned Homebrew recipe](https://github.com/Homebrew/homebrew-core/blob/c48d7041afce61a94fc3a5c2be54bac3e2c4d240/Formula/c/clitest.rb), recipe SHA-256
  888a1a9e8330cc824cd4897ccd882df3a8080292ecf0fb0e68804ffe87e6bd6a.
  Stable source tar SHA-256 4005de0bc27e4676e418ab1e1e64861272aa74af1212c73a1173760fc449b049.
  Formula is dependency-free, declares MIT and denies network access.
- [Pinned upstream script](https://github.com/aureliojargas/clitest/blob/8bdaae2f56e524f8824307d5c443e6353fe0dbd9/clitest)
  SHA-256 ea4dd9b97c83676c404a3a88262fd7804e9f87d99f05c877395f6edd48393031, and
  [MIT license](https://github.com/aureliojargas/clitest/blob/8bdaae2f56e524f8824307d5c443e6353fe0dbd9/LICENSE.txt)
  SHA-256 c4b16abb8e82b4c10ef13c73491d3a6d01d41366cd6e8975d54f0c6d66e01198.
- The recipe records official all bottle rebuild 1, OCI manifest SHA-256
  792b5005c201bc30259de315067689780287a0a856ac3134c497847bd8a3864d and bottle
  bytes SHA-256 f1cbfc94748a8712ab8a8845fd800d0009519c4d5ffbbcf03efce267406b91e5.
  These pins are independent of the review package's manifest.

## Rehearsal boundaries and exact proof

1. **Inspect, then pin.** On a fresh GitHub-hosted arm64 macOS runner, fetch the
   official bottle through pinned Homebrew metadata in a narrow staging step.
   Check the exact compressed bottle SHA-256 before parsing. Independently
   review the complete directory/file list and text metadata from the exact
   authenticated archive; approve a manifest containing only schema 1, formula
   clitest, version 0.5.0, bottle_sha256, and a files object mapping every
   allowlisted Keg-relative file to SHA-256. Pin the manifest digest outside the
   download. Do not make an unreviewed manifest by accepting what the download
   contained. No approved manifest or unsupported real archive format means
   **unverified**, not permission to weaken the scanner.
2. **Archive and pour.** Run audit-clitest-text-bottle.py before any extraction.
   It permits only the exact script, license, inert allowlisted docs and
   metadata; rejects archive links/traversal, unexpected files, extra
   executables, unknown extended tar headers/control bytes, and trailing
   nonzero tar bytes. Preserve the MIT license and the actual
   #!/bin/sh first line byte-for-byte. With an empty disposable prefix and a
   pinned reviewed Homebrew toolchain, install by explicit local bottle path,
   no source fallback, no preinstalled package, and assert the brew receipt
   says poured from bottle, built as bottle, stable 0.5.0 and zero runtime
   dependencies. Do not use a personal Mac or prefix. Run the guard against
   the canonical Cellar keg after pour and again after tests. Nonreceipt
   installed payload bytes must match the exact archive; the mutable generated
   receipt is separately structurally checked, not blindly compared to its
   archive hash. Homebrew [rewrites the receipt upon pour](https://github.com/Homebrew/brew/blob/main/Library/Homebrew/formula_installer.rb).
   A prefix/bin link created by Homebrew is outside the keg; if included in
   proof, resolve it and require the unique checked keg executable. Never allow
   working-directory or PATH-based alternatives.
3. **Interpreter.** The shipped shebang is **/bin/sh**, not /bin/bash and
   not /usr/bin/env. Apple's [Monterey 12.5 open-source tree](https://github.com/apple-oss-distributions/distribution-macOS/tree/macos-125)
   pins Bash source revision 4b5c4d1cdb2e608560ad338604af52cdeed3433a; its
   [version header](https://github.com/apple-oss-distributions/bash/blob/4b5c4d1cdb2e608560ad338604af52cdeed3433a/version.h)
   identifies 3.2.57(1). This is source evidence for Bash, not observation of
   the retail Monterey /bin/sh dispatcher or its current machine selection.
   For a narrow hosted Bash-backed POSIX-shell result, require arm64 host,
   record OS build and hashes of the host /bin/sh and /bin/bash, observe
   /bin/sh executing the admitted /bin/bash with BASH_VERSION exactly
   3.2.57(1)-release. For example, start /bin/sh -c with a fresh environment,
   make it print BASH_VERSION then wait on a pipe, and positively match the
   process executable path using Darwin proc_pidpath before closing the pipe.
   If identity/path/version cannot be proved, the dialect is unverified. Do
   not change the host dispatch and do not substitute brew bash, explicit bash
   invocation of the script, Linux /bin/sh, or a different shebang.
4. **Test real behavior.** Use the pinned recipe's ordinary brew test on the
   already poured package, including four tests covering echo, working
   directory and persistence, and require 'OK: 4 of 4 tests passed'. Then run
   the same fixture via direct execve of the checked keg bin/clitest (without
   a shell wrapper or developer PATH); verify exact version 0.5.0 via direct
   --version and one deliberately mismatched echo fixture with exit 1 and the
   expected failure marker. Execute reviewed fixtures only: clitest evaluates
   commands written in its test format. Set a fresh HOME, TMPDIR, LC_ALL=C,
   and PATH=/usr/bin:/bin:/usr/sbin:/sbin, with no extra toolchain, network
   token, package source download or CI secrets in the child. Use bounded
   subprocesses and a job time limit. No coverage is claimed for unexercised
   modes, e.g. the optional external Perl matching mode.
5. **Retain evidence, not extra releases.** Store only the official bottle and
   reviewed manifest hashes, immutable payload manifest hash, exact empty
   dependency closure, source/recipe/license pins, host/OS/interpreter witness,
   pour flag and test outcomes together, on the rehearsal run for seven days.
   Do not upload the bottle, host executables, raw receipt, environment, test
   transcripts or anything proprietary. Never credit a source reinstall, new
   bottle hash, different interpreter, or a different dependency closure.
   A successful run is 'exact script-only hosted CI proof'; it is neither
   Monterey ABI verified nor Monterey-runtime verified. No publish job.

The structural guard has synthetic tests. The exact pinned source passed the
real formula's 4-of-4 fixture and the deliberate failure under explicit Linux
/bin/sh; that was a source-level local check, not a hosted macOS pour or an
interpreter-identity result. The exact all-bottle bytes and their metadata
manifest have not been inspected or executed here.
