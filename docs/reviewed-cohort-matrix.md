# Run independently reviewed source-only cohorts in parallel
     
The matrix caller uses the same source-only cohort runner as the
single-group workflow. Its extra scope guard accepts only the checked-in
`locks/monterey-matrix-reviewed.json` plan with explicitly pinned
`locks/monterey-matrix/<group-id>.json` lock files. The matrix planner does
not populate this file and cannot trigger builds. No unreviewed paths,
overlapping formulas, unreachable extras, cached/official dependencies,
cross-group runtime edges, or host/target role overlap are accepted.
Each individual macOS job revalidates the source lock and independently
performs the existing live resolver, host-tool provisioning, ambient
gettext guard, exact source build/repour/audit/formula tests and unchanged
exporter eligibility checks. Each job is separately provisioned by Actions.
The hard limits are four formulas per group, four groups, ten total formulas
and two concurrent macOS jobs. A failure does not cancel other groups.

`locks/monterey-matrix-smoke-example.json` demonstrates the format using
two already-reviewed disjoint small groups (bzip2; gnu-which and gperf).
The checked-in example is intentionally inactive: validate it with
`python3 scripts/review-cohort-matrix.py matrix --repo . --example` only.
There is no live rebuild merely from adopting this infrastructure. For
an explicitly reviewed new round, activate a fresh matrix with the
dedicated reviewed plan path and new lock SHA-256 pins; the push trigger
only reacts to that plan. A manual rerun must use the correct branch and
existing tracked reviewed plan.

The legacy single-group path and prior artifact layout remain unchanged.
Matrix runs never emit or upload a publishable release layout. Exporter
checking uses private disposable scratch. The successful group artifact
contains original Brew JSON and bottles plus an identity document pinned
to the group, plan and lock hashes, head commit, workflow run ID and
attempt, and exact output metadata/archive digests. Failed groups upload
diagnostics only. No GitHub Releases, branches, tags, cache admissions,
ABI verification or native verification are performed by the matrix.
