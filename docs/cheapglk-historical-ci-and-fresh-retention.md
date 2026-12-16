# CheapGlk 1.0.7: preserve historical CI evidence, then stage fresh bytes separately

[Actual hosted proof run 49866764178](https://github.com/sclsj/homebrew-12/actions/runs/49866764178/job/153665924839)
completed on a disposable macos-15 ARM64 runner at
295ae8f6337ae2b08342f37761cff87d4cc8ba8c. It was an exact local source build,
cold pour, positive ordinary formula and explicit link/run, deliberately
mismatched callback link negative, and SBOM/immutable-payload hash proof.
This is hosted CI evidence, not Monterey ABI or Monterey runtime verification.
The run's artifact list is empty. A historical hash is a fingerprint, not
an archive or a way to re-materialize bytes.

## Historical reader

The isolated read-only workflow
cheapglk-historical-evidence-49866764178.yml verifies the exact repository,
workflow path, original attempt, head, completed successful job, hosted label
and successful proof-step timestamps through GitHub Actions metadata. It reads
only the bounded plain-text job log, in memory, through the
[GitHub Actions read-only job log endpoint](https://docs.github.com/en/rest/actions/workflow-jobs#download-job-logs-for-a-workflow-run).
It never forwards its API token to the signed storage URL, prints that URL,
checks out code, downloads any artifact, or runs a build. It accepts only one
ordered final JSON/printf record block from that exact successful proof step,
validates the locked schema, all digest shapes and provenance, and emits only
the projected identity, artifact/consumer, member-ledger and SBOM hash records.
Do not copy any other log lines into an evidence ledger. Expired/missing or
ambiguous logs make exact hash recovery unavailable, not inferred.

## Future authorized fresh retention and standard release path

1. Start a separately authorized fresh run from a reviewed pin, with the same
   verified publisher source/checksum, core recipe and Brew, and no historical
   failed archive or reused package. Build a new candidate. Prove that this run's
   exact local bottle, metadata, static archive/member hashes, and dependency
   closure survived the same cold-pour, ordinary formula, positive and deliberate
   negative consumers, exact payload and SBOM checks. A new digest needs its
   own evidence; identical bytes require independent hash comparison, not
   presumed reproducibility. Keep the ordinary generic gates unchanged.
2. Unlike the historical run, arm only a separately approved retention step,
   conditional on every verification passing. Retain only the exact tested
   OSS bottle plus its matching bottle JSON, reviewed manifest/SHA256SUMS,
   provenance and minimal CI hash evidence (and preserve the MIT license).
   Use restricted staging with explicit expiry, no raw logs, receipts, compiler
   outputs, Apple runtime/SDK/cache files, or untested candidates. Independently
   read back the staged bytes and exact closure before any proposed promotion.
   No public release follows merely from retention.
3. Use the standard documented review/publication gate, on a separate approved
   tag and non-main preview branch, only if those exact retained bytes qualify
   under existing rules. Obtain any needed exact native or authorized Monterey
   ABI evidence separately; don't substitute hosted static proof for either or
   bypass an unhandled package class. If standard review cannot admit the
   candidate, keep it staging-only. After authorization, publish the reviewed
   exact bytes/manifest, verify anonymous HTTPS byte-for-byte readback, and
   only then enable the corresponding branch and verify a clean real HTTPS
   bottle pour. Prior native passes apply only to their own matching hashes.
   Never replace a different artifact under the same tag.
