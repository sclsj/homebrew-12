# Proof-only legacy Chibi standard fixed-Cellar lane

This workflow accepts **only** the reviewed successful fresh diagnostic
49847607135/attempt 1 at `69a73719c12289ebcb377e41f20e5a1c428e16a6`.
It pins the exact named nonpublishable original artifact 17023566601,
its raw ZIP digest and byte size, plus original bottle/archive SHA
`58c3ea8a8cf373fae135f508818053151fbac97dc15bee852c749ad6130836c7`
and original Brew JSON SHA
`5325a8050387431874ecee133097299e3d074615d3c027e69dd103899a2c0b80`.
No rejected mixed cohort inputs, other formulas, relocatable labels, or
generic export path are accepted.

Run `monterey-fixed-chibi-scheme-proof.yml` on rollback or the dedicated
`dot/monterey-fixed-chibi-scheme-proof` branch with
`locks/chibi-scheme-fixed-proof-reviewed.json`. The independent source
archive, upstream COPYING, original unmodified formula, and original
Brew JSON are retained as proof materials. The original bottle is served
byte-for-byte on loopback. Only the bottle stanza of the proof recipe is
rendered, preserving the exact original fixed constraint
`/opt/homebrew/Cellar`; a re-render changing the source, recipe test,
anything else, or rewriting the bottle is refused.

The exact pinned Brew 4.4.17's ordinary selector is queried against four
actual launcher location combinations. Separate disposable Brew checkouts
and temporary launcher symlinks let it see the standard pair, wrong
prefix only, wrong Cellar only, and both wrong. Nothing in the three
negative probes is installed or fetched as a bottle; possible source
fallback is not counted as eligibility. This uses real Brew constants
and the normal selector, not Ruby monkeypatches or environment overrides.
Then one ordinary named install is performed at the correct standard
location: a clean cache, exact URL-keyed cached bytes, ordinary poured
receipt, loopback request, original formula test, loader smoke and
unchanged collateral inventory are all required.

The success-only same-repo Actions proof artifact and a permissionless
Jobs API checkpoint are not publication or ABI/native evidence.
Nothing serves third parties, sets relocation, uses a local/forced
bottle install, publishes, or changes either repository's main branch.
Any later source/package/preview/publish review must separately admit
this exact Chibi candidate and keep the independent fixed-only lane.
