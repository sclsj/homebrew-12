# Incremental bottle planning

`scripts/plan-incremental.py PLAN PROVENANCE INDEX BLOBS` reads an existing
dependency-first `resolve-batch.py` plan and emits a next build pass. It does not
run Homebrew, install packages, download files, write the cache, or publish.

- **external-pin**: staged or official dependency digest declared by the
  resolved plan. This is not a local byte check: still run the staging/executor
  digest and closure checks before using those external inputs.
- **build-ready**: a fully pinned action without an index entry. Only explicitly
  allowed source builds can enter this path.
- **awaiting-dependency-digests**: one or more upstream source builds have no
  verified output yet. Do not speculate about their eventual bytes.
- **cache-verified**: local blob matches the precise build key, content SHA-256,
  and size. This is a content/provenance match, not a compatibility verdict.

For every `build` job, provenance must contain `recipe_sha256`,
`build_policy_sha256`, `brew_revision` (40 hex digits), `compiler`, `sdk`,
`host_os`, `toolchain_sha256`, `host_tools` (declared tool name to exact
digest), and `source_artifacts` (source, resource, and patch identities to exact
digests). A trusted collector must account for build inputs beyond those direct
tools, including their full closure and material toolchain/environment changes.
A version label is not a substitute for a content hash. Recipes/resources not
accounted for by that collector must not enter the automatic reuse path.

The planner adds the exact **transitive** target bottle digests. Upgrading a
grandparent therefore invalidates dependent keys even if an intermediate bottle
happens to be byte-for-byte unchanged. Keys can survive movement to a new core
revision when all actual inputs match; still pin and review each resolved
source revision for the build itself.

Start with an empty JSON object as the local index. After a verified build,
use the planner row's complete `inputs` with the existing
`bottle-cache.py` `register()` primitive. Store the archive as
`BLOBS/<sha256>.tar.gz`. Replay the planner to resolve newly available layers.
A corrupt or missing blob for an existing index entry is an error, not an
implicit build. Future hosted orchestration must gather independent source and
tool provenance, retrieve blobs with digest validation, save an auditable index
and resolve conflicting keys explicitly. No artifact is ready for public release
on the strength of this planner alone.
