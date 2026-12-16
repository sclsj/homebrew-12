# MPFR build and use with the exact staged GMP bottle

The opt-in hosted workflow `monterey-mpfr-staged-proof.yml` exercises one
mixed source/staged graph at the pinned core revision. GMP 6.3.0 is re-poured
from the original Foundation CI artifact, with raw Homebrew bottle JSON and
its exact public archive digest
`675eb70748348df803d3cb2fe7b78be7334ab751c60498f7bdc95c6741029f8a`.
MPFR 4.2.2 is compiled from its reviewed original source with SHA-256
`b67ba0383ef7e8a8563734e2e889ef5ec3c3b898a01d00fa0a6869ad81c6ce01`.

The mixed resolver checks both recipe hashes, demands the exact two-node
order/versions, and refuses undeclared, additional, removed, or different
dependencies. Autoconf, Automake, and Libtool are host tools, not target
bottles; MPFR's Ventura/Linux-only Texinfo must not resolve on the intended
Monterey selection. GMP's recipe has an explicit build-only system m4
declaration. Reusing GMP does not suppress that resolver check: the existing
live resolver still verifies the narrowly reviewed unbounded system m4
entry and the hosted job logs the actual runner's system m4. The admission
lock remains byte-for-byte unchanged.

The executor retains the GMP keg fingerprints, runs the original formula
tests on the staged dependency and on the built and re-poured target,
retains `make check` in MPFR's recipe, and verifies the dependency archive
pin and candidate bottle and raw metadata. A separate unchanged C program
links the poured MPFR and exact installed GMP and checks their runtime
versions and a real MPFR calculation. Direct Mach-O references and actual
loader paths are checked, without DYLD library search overrides.

This is a hosted **build/use proof only**, not real Monterey runtime
validation, a Monterey ABI verdict, new public release, arbitrary build-key
cache admission or permission to change daily Homebrew. The workflow has
read-only GitHub permissions and emits only a purpose-named verification
artifact; release-layout export, corresponding-source rehearsal, and
preview/HTTPS install are deliberately absent. Those later steps must
explicitly support and prove a cross-release exact dependency closure
before any public MPFR bottle can be promoted.
