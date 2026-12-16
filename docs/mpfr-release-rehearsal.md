# Review the MPFR handoff before publication

Run `monterey-mpfr-release-rehearsal.yml` on the disposable hosted ARM64
macOS runner. It exclusively admits successful candidate run **49821633325**,
artifact **17011876417**, ZIP SHA-256
`037225b479c106addc4aaa72c678ec88cf4b42a2cda7fe0a98048cf6d6d5b648`.
The origin recipe, GNU MPFR 4.2.2 source and both notices (`COPYING` and
`COPYING.LESSER`) are preserved and hashed. The candidate is not a release.

The workflow starts with the pinned cumulative core preview (90ef0dc3...),
retains GMP's exact preexisting recipe, and alters only MPFR's recipe to
serve its candidate bytes from a localhost-only server. It separately
validates the existing public Foundation release manifest and GMP bytes
outside the Homebrew cache. Ordinary Brew 4.4.17 requests **only** MPFR with
Monterey selected. The gate checks the resolved metadata, empty initial
download cache, exact URL-keyed downloaded bytes, exact poured receipts and
request/dependency roles, MPFR's direct GMP receipt and shared-library
dependencies, no collateral Cellar version or receipt changes, both formula
tests, and a compiled arithmetic/loader smoke test. The exact MPFR upstream
test block is pinned. The only translation replaces its unavailable
`formula_opt_lib("gmp")` helper with legacy Brew's existing
`Formula["gmp"].opt_lib` path method, preserving the direct GMP linker argument
and every other test byte. The handoff stores both the original candidate
render and the tested translated release recipe, with separate hashes. Reuse
only the latter as the final recipe on the preview branch. A substituted online
mirror, separately requested GMP, locally served GMP or same-named wrong
download all fail closed.

A successful workflow uploads
`MPFR-hosted-rehearsal-passed-review-before-publication`. Its dedicated contract
`reviewed-cross-release.json` ties the source/notices and exact dependency
chain to that run's checks; `SHA256SUMS` lists the handoff bytes. GMP is not
rebundled. There is deliberately no legacy `manifest.json` and no publication
action. A future release gate must independently pin and validate this
successful workflow's exact hosted ZIP, then use dedicated reviewed
publication and HTTPS/core-preview readback. Never use the original
unrehearsed candidate or partial workflow logs in its place.

This is hosted CI evidence only, not a Monterey ABI or native-runtime claim.
The workflow uses no proprietary SDK/images, and it will not use a daily Mac.
