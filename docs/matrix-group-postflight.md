# Re-export one successful sealed matrix group
     
For a separately reviewed group whose exact whole matrix attempt succeeded,
create `locks/monterey-matrix-postflight-reviewed.json` on a dedicated
`dot/monterey-postflight-*` branch, or on the existing rollback branch.
There is intentionally no active reviewed lock provided with this workflow.

Use a JSON object with the following exact fields:

- `schema: 1`, `mode: "exact-successful-matrix-group-postflight-v1"`;
- `group`: the single exact group id from the reviewed build matrix;
- `matrix_run_id`, `run_attempt`, `artifact_id`: exact positive IDs;
- `workflow_head`, `matrix_sha256`, `group_lock_sha256`,
  `artifact_sha256`: exact original checkout and independently approved raw
  SHA-256 digests (GitHub ZIP digest without the `sha256:` prefix).

The workflow retrieves the exact Actions attempt and original named
successful ZIP read-only, anchors the original Git matrix/group lock and
upstream source recipes, checks the seal and per-keg audit outputs, replays
the resolver from the original measured Brew JSON, and checks every original
bottle and real Brew metadata file against its sealed digest. Another group's
ZIP, a later attempt, partial/diagnostic uploads, files outside the expected
layout and an old postflight ID are rejected. This initial adapter requires
the **whole** matrix attempt to have succeeded; it does not salvage a
successful group from a failed matrix.

The unchanged source-only exporter renders an ordinary CI-only
`release-layout/` under the **postflight workflow's own unique run ID**.
The successful artifact also has `matrix-postflight-provenance.json` binding
the exact original matrix group and candidate manifest digest. The raw
group remains separate original evidence. This does not authenticate
release authorization, attach corresponding upstream source, document
preview behavior or publish any artifact. All later source/ordinary legacy
pour/publication gates still apply; no Monterey ABI or native claim.
