# Cache an exact dependency closure across public Monterey releases

Use `scripts/cache-published-closure.py --lock LOCK.json --evidence
evidence/monterey-compatibility.json --cache CACHE --core CORE_CHECKOUT`.
The existing single-release cache and publisher are unchanged. This tool
requires an opt-in reviewed lock (`exact-published-cross-release-closure-v1`)
and independently recorded public CI release events. Never add a draft,
candidate, or proof-only run to the public evidence.

Lock keys:

- `schema: 1`, `target: "arm64_monterey"`,
  `mode: "exact-published-cross-release-closure-v1"`.
- `core_repo: "https://github.com/sclsj/homebrew-core.git"`;
  `core_baseline` and `core_consumer` are exact git commits. The checkout
  origin and HEAD must match the lock; core_baseline must be an ancestor.
- `releases` lists each selected independently recorded release exactly once:
  `{"baseline":"…","tag":"monterey-arm64-batch-…","manifest_sha256":"…"}`.
- `roots` maps requested published formulae to their exact bottle digests.
- `recipes` maps precisely their recursive closure to paths such as
  `Formula/m/mpfr.rb`.

Hosted public MPFR can publish just MPFR and declare GMP in its standard
`dependencies` map; the separate `external_dependencies.gmp` object in that
manifest must exactly match the older independent GMP release's baseline,
tag, manifest SHA, immutable HTTPS asset URL, bottle version and SHA, released
recipe SHA, and its own dependencies. Future MPC can independently require
both MPFR and GMP and register them identically. A lock for just the
pre-build dependencies requests public MPFR and GMP; a later cache lock for
already-published MPC would request MPC and resolve both older manifests.

Every supplied manifest's complete dependency graph is checked, including
unrequested bottles. Cross edges must point to an older independently
recorded release and exact blob; duplicate versions under the same formula
name, unknown/stale selections, unexpected external declarations, or
unrelated releases fail. If a pinned release includes unselected formulae
with external dependencies, account for the complete selected-release graph
instead of silently ignoring those edges. Each requested transitive recipe
must match the public manifest at both reviewed commits and at the working
tree. Only then are exact archive bytes fetched into the existing
immutable digest-keyed cache (or existing cached bytes reverified).
This proves public bytes and unchanged recipe provenance, not the original
Homebrew bottle JSON/host tool inputs, builder/cache key or strict staging,
Monterey ABI, or native runtime results.

These generic dependency caches refuse any manifest that declares a bottle location constraint. Fixed-Cellar releases such as ncurses or Chibi Scheme have separate reviewed preview branches. An exact archive hash does not make a fixed archive relocatable or suitable for the generic executor.
