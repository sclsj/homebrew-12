# MPFR candidate from an already-published GMP dependency

This lane revalidates the original successful hosted MPFR proof from
Actions run **49819503678**, workflow commit
`6ad7d806fae8f80f91d9d16058a79addc476f461`, artifact **17010179722** with
ZIP SHA-256
`5e60f1d03e79ebd5940e73ad0ce2b62db2efb24fced8f67aa107742a81eda5a8`.
Use the read-only `monterey-mpfr-cross-release-candidate.yml` workflow, or supply
the exact original ZIP and API run/artifact JSON to
`scripts/export-mpfr-cross-release.py`. Also supply the original
MPFR recipe from pinned core, tracked compatibility evidence, and an
independently downloaded public GMP Foundation manifest and GMP archive.
`cache-public-bottles.py` can verify/materialize both.

The candidate contract binds successful original build/use evidence, exact
raw metadata and MPFR bottle bytes, the full two-node plan, the original
admitted GMP staging lock, original loader and functional proof, and the
public GMP dependency's exact release manifest, archive, version, recipe,
and released URL. GMP is not copied into the candidate. The output is
intentionally `candidate.json`, `bottles/`, and `recipes/`, with explicit
false release/ABI/native flags and no legacy publisher assets manifest.
The existing closed-cohort exporter and publisher are unchanged.

## Gates still needed for an actual release

- Fetch the pinned MPFR 4.2.2 source SHA-256
  `b67ba0383ef7e8a8563734e2e889ef5ec3c3b898a01d00fa0a6869ad81c6ce01`,
  and preserve the original build recipe and source/license materials.
  The exact GNU source archive contains `mpfr-4.2.2/COPYING.LESSER` and
  `mpfr-4.2.2/COPYING`.
- In a clean disposable legacy Brew rehearsal, validate the candidate
  recipe hash and the existing public GMP recipe hash for the same
  branch; `brew install mpfr` should pour MPFR and exactly that GMP
  from two independently pinned manifests. Use loopback for the candidate
  only and retain the already-public GMP URL. Verify both cached archive
  hashes, receipts, exact direct edge, loader paths, formula/functional
  tests and no collateral installs/upgrades or source fallback.
- Reproduce the chain in a separate review/preview, then require the
  explicitly approved cross-release publication path and independent
  HTTPS readback. Do not convert to a regular closed-cohort manifest by
  dropping the GMP pin or by silently bundling its bytes into MPFR.

The original mixed proof and these additional CI checks stay hosted
evidence. Neither deploys onto daily Homebrew nor claims Monterey ABI
or native runtime verification.
