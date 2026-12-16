# Rehearse one independently reviewed matrix postflight candidate

This read-only workflow, `monterey-matrix-source-rehearsal.yml`, is separate
from the historical leaf candidate workflow. It admits only an independently
reviewed successful matrix postflight candidate, **not** a raw matrix group
archive, preview, logs, a different matrix sibling, or failed/partial run.
The initial lane covers leaves only; existing dependency-closed and fixed
Cellar workflows are unchanged.

To launch, supply a separately reviewed
`locks/monterey-matrix-source-rehearsal-reviewed.json` on rollback or a
dedicated `dot/monterey-matrix-rehearsal-*` branch:

- `schema: 1`, `mode: "exact-matrix-postflight-source-rehearsal-v1"`,
  `core_revision`: exact frozen core revision;
- `upstream`: exact original matrix-group postflight lock (including the
  original run, attempt, workflow head, artifact, matrix and group digests);
- `postflight`: exact later successful `run_id`, `run_attempt`,
  `workflow_head`, `artifact_id`, raw ZIP `artifact_sha256`,
  `review_lock_sha256` (exact Git-tracked postflight lock bytes) and
  `candidate_manifest_sha256` (postflight's reported manifest digest);
- `sources`: exactly one reviewed row per formula in the group. Include
  `version`, pinned `recipe`, literal `url`, source archive `sha256`,
  `source_extension` and named `notices`.

The intake validates both GitHub run attempts and named artifacts and
checks the tracked postflight review and earlier matrix/group locks plus
original core recipes. Postflight provenance must match the full earlier
review and new exact manifest. Every recipe, bottle, and checksum index
must match the expected standard layout; extra files or non-leaf dependencies
are refused. Source URL/hash are matched to the pinned recipe before
downloads, and the existing additional material guard is retained.
In particular, the known text-tools group includes gpatch, whose inline
patch test fixture intentionally goes to separate exact source review
under the ordinary gate rather than silently filtering that sibling.

The historical source attachment, Brew 4.4.17 ordinary local bottle
selection, pour receipt and HTTP evidence, both formula tests, and honest
static-archive diagnostic checks all remain in force. A clean initial
cache and final URL-keyed bottle digests are checked separately. All work
takes place on disposable hosted runners; no user Homebrew or proprietary
files are used. The workflow output is CI-only.

The success-only `reviewed-matrix-leaf-release-ready-<rehearsal-run>`
artifact contains the same standard source-attached assets that ordinary
publishers expect. Its distinct workflow name and exact successful artifact
need explicit review on any later publication lock. Diagnostics/provenance
are never uploader assets. The release root remains the **postflight** run
ID, not the matrix build or source rehearsal run. This workflow neither
publishes nor verifies Monterey ABI/native execution.
