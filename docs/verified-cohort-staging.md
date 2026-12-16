# Stage the exact original bottles from a completed public CI cohort

This admission is for byte reuse as a **same-revision build dependency**.
It is not a build cache key, a new build, a publication, or a Monterey ABI
or runtime validation. Run it inside disposable CI (or in a caller-owned
scratch directory for dry validation); never run the executor on daily Brew.

Inputs prepared from GitHub for a named public compatibility baseline:

1. The original unmodified Actions **build evidence ZIP** from the same
   run named by the public release. Obtain the run JSON and artifact JSON
   from GitHub's read-only APIs. The run must be completed/successful in
   this repository, not a partial or fork run. Keep the independently
   reviewed workflow head, artifact id, and GitHub ZIP SHA-256 as input
   pins. Do not generate these expected pins from a replacement ZIP.
2. The repository's compatibility evidence, with an explicit public
   CI release event and independently pinned public manifest SHA-256.
   The ZIP's original release-layout manifest must match it. The ZIP
   must retain `results/plan.json`, `results/execution.json`,
   `results/<original bottle>.tar.gz` and the original matching
   Homebrew JSON. A download of only the public release is insufficient.

For example, the foundation run and artifact metadata currently identifies
run `49803756297`, workflow commit `ecbc1024dc18509773a4b1504edc5b509267bce7`,
artifact `17003853431`, and ZIP SHA-256
`496bcfef8af2e66ee973a1425b0ad7551fbe6115675fdbb426827f050adaaf36`.
CI signed-in artifact retrieval and an execution against that real ZIP
are distinct from unit verification with synthetic archives.

```bash
python3 scripts/verified-cohort-staging.py \
  --evidence evidence/monterey-compatibility.json \
  --baseline closed-cohort-49803756297 --run-record run.json \
  --artifact-record artifact.json --archive build.zip --output admitted \
  --artifact-id 17003853431 \
  --artifact-digest 496bcfef8af2e66ee973a1425b0ad7551fbe6115675fdbb426827f050adaaf36 \
  --workflow-head ecbc1024dc18509773a4b1504edc5b509267bce7 nettle
python3 scripts/stage-bottles.py prepare admitted/staging-lock.json staging --sources admitted
python3 scripts/stage-bottles.py verify admitted/staging-lock.json staging
```

The output includes GMP automatically because Nettle's runtime edge pins its
exact archive. The lock binds version, archive SHA-256, original Homebrew
metadata SHA-256, exact direct runtime edge digests, and artifact/manifest
provenance. The full source cohort's reviewed run, plan order and completed
execution must match the released manifest. The selected transitive closure
is complete; it cannot be inferred from a partial executor artifact. This
stage uses one reviewed cohort only and never merges untrusted dependency
graphs or manufactures bottle JSON.

The new policy tag must travel with the generated lock. The staging commands
verify locked original metadata using non-optional checks and reject downgrade
to legacy if exact-cohort markers are present. The current resolver checks
each reused bottle's edges against live same-revision core metadata, and the
executor refuses a staged plan that changes those pins. Keep existing linkage,
poured receipt, dependency-content and functional checks enabled. Extending
this policy across core revisions requires separate checked recipe/closure
identity and controlled revalidation, not manual edits to the generated lock.
