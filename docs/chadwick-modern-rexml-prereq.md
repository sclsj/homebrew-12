# Stock modern Brew REXML test-provider proof

Original modern failure (run 49874411693) was during the unchanged
Chadwick formula's actual Ruby require. Do not reuse any prior build output.
Brew 7.0.19 at b8443ca5951c6e793802490f83ebfab3c45aa338 declares REXML in
stock optional audit, bump_unversioned_casks, and livecheck, rather than
formula_test. Its managed installer combines explicitly requested groups with
saved normal groups, always setting BUNDLE_FROZEN before Bundler itself. An
ordinary brew test requests formula_test and runs a separate Ruby process; a
green direct brew ruby require alone is not equivalent.

The workflow checks the original Chadwick recipe bytes from immutable public
core, then installs only through stock Homebrew
brew install-bundler-gems --add-groups=formula_test,livecheck. It verifies
unchanged Brew revision/Gemfile/Gemfile.lock, both stock groups, exact cached
REXML 3.4.4 package as pinned by Brew's lock, and exact full managed lib file
set against that witnessed package. No global gem command, manual Bundler
load-path changes, fallback provider, fake successful receipt, external
tap, TLS override, Chadwick source build/installation, or formula patch.

The only ordinary named test is an isolated, synthetic fixture formula.
It installs an inert text file from a private same-job file URL, without a
compiler or executable. It calls require exactly as Chadwick does in its
actual native Brew formula test child; verifies activated and real file paths,
stock vendored gem version and locked package/document hashes; then asserts
attributes from a tiny synthetic XML example. This is a prerequisite proof,
not an actual replay of Chadwick's much stronger XML, scoring and roster
assertions. Those remain byte-identical for any separate real Chadwick attempt.
Raw logs never leave the runner. Only a fixed provider enum and a SHA256 are
returned on success. No upload or release.

The older Brew 4.4.17 prerequisite is separate: its locked 3.4.0 lacks the same
lock-level checksum. A later exact independent official package authorization
and actual pinned legacy test-child proof are both needed. Do not infer it from
this modern result, or label Monterey ABI/native compatibility.
