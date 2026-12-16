# Aggregate reviewed matrix-source candidates without publishing
     
This offline inventory compares up to eight independently approved
source-rehearsal candidates (24 exact formulas). It reuses the same
verification rules for every candidate rather than repeating ad hoc
manifest, license and receipt evidence review. This is not one combined
release: each proved candidate retains its own independently rehearsed
postflight release URL. No assets are merged or extracted, and no active
review lock or publisher workflow is provided.

Use a JSON review with `schema: 1`, `target: "arm64_monterey"`,
`mode: "reviewed-matrix-rehearsal-aggregate-v1"` and a `candidates` list.
Each reviewed entry names the exact `rehearsal_run_id`, `run_attempt`,
`workflow_head`, `artifact_id`, raw ZIP `artifact_sha256`,
earlier `candidate_run_id` (the postflight output root), exact
`manifest_sha256`, exact `checksum_index_sha256` and formula names
as `formulas`. Use raw lowercase SHA-256 strings with no prefix.

For each rehearsal run, supply `INPUTS/<rehearsal_run_id>/run.json`
(the exact attempt endpoint), `artifact.json` (exact ready artifact
metadata), `jobs.json` (exact attempt Jobs API result including the
successful checksum name checkpoint), and authenticated original
`candidate.zip`. Then run:

```sh
python3 scripts/report-reviewed-matrix-rehearsals.py --review REVIEW.json --inputs INPUTS
```

The verifier only accepts the successful exact matrix source rehearsal
workflow with its independently pinned release-ready ZIP; diagnostic,
raw matrix/postflight, missing checkpoint, failed, or later-attempt
inputs fail. It streams and checks all indexed bytes, rejects extra
payloads, rechecks standard source provenance, original recipe URI and
archive pin, licenses and exact leaf formula scope, and rejects duplicate
candidate roots or overlapping formula names. The output is an inventory
with intact release roots and per-asset pins for later batch planning.
It does not assert that a tag or release can be created: standard remote
absence, draft-byte verification, authorization and independent public
readback all remain separate later requirements. No ABI or native
verification is claimed.
