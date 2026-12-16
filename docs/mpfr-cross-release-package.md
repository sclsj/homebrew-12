# Prepare a CI-only prerelease for MPFR 4.2.2

The read-only package workflow accepts only successful hosted rehearsal
49824624353 (head `10d4cb6f...`), artifact 17012627130 and the exact
SHA-256 `1c6f10d6a3e07bd80534704bb3f2171027dbaff2b88a83f8ba1b00fe155c934f`.
Candidate-only, logs-only, failed, stale and mutated artifacts are rejected.
Corresponding GNU source, both notices, original build recipe and the legacy
release recipe are included. The release recipe's only test adaptation is
reproduced from the anchored original and candidate render, preserving every
assertion and the GMP linker argument. The prerelease's manifest lists only
the new MPFR bottle and separately pins the prior public GMP release,
manifest, recipe, bottle bytes, and runtime closure. It claims hosted CI
verification only, not Monterey ABI or native-runtime verification.

Actions emits `mpfr-ci-only-release-package-review-before-publishing` without
write access. It contains `assets/` and the exact preview `core/Formula/m/mpfr.rb`.
Review the source manifest, GMP pin, evidence and SHA-256 of **both**
`assets/manifest.json` and `assets/SHA256SUMS`.

`publish-reviewed-mpfr-template.sh` is a separate manual template, not a
workflow. Use only after explicit release authorization and your review of
those two immutable digests. It regenerates the exact handoff rather than
taking arbitrary local files; refuses existing tags or releases (including
drafts); uploads an unpublished draft; validates every GitHub asset digest
and authenticated draft readback byte before exposing it as a prerelease;
and downloads every public asset anonymously over HTTPS to verify the exact
bytes. It will not resume, edit existing published releases, or clobber
assets. A partial draft or a failure after public visibility needs manual
reconciliation. The command never changes either main branch.

Build origin tag: `monterey-arm64-batch-49819503678` (the tag baked into the
rehearsed exact release recipe). Continue with the opt-in external-dependency
preview gate, pinning the new MPFR manifest and existing GMP manifest and
unchanged recipe separately before promoting any user-facing core preview.
