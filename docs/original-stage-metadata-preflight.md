# Plan original-stage probes before scheduling Macs

The public archive cache is intentionally not the strict original-artifact
stage: the public bottle and release manifest cannot supply the original
Homebrew-generated bottle JSON. The unchanged strict gate needs one original
same-revision successful producer, its original ZIP and complete raw evidence.
Do not download private archives to discover candidate producers mechanically.

The opt-in planner takes an exact reviewed dependency/pin lock, canonical
public compatibility evidence, and local metadata directories. It reads only
the run/artifact API records and the raw public release manifests. It never
calls networking, GitHub, Actions, Brew, a publisher, or a cache writer.

Run:

    python3 scripts/plan-original-stage-availability.py \
      --lock reviewed-stage-metadata.json \
      --evidence evidence/monterey-compatibility.json \
      --records local-public-metadata \
      --as-of 2026-12-16T19:39:39Z

Supply root groups and independently reviewed original producer identity:
schema 1, mode original-stage-metadata-planning-only-v1, target arm64_monterey,
exact core_revision, evidence_sha256, and minimum_hours_remaining (1–72).
The producers map is keyed by the exact closed-cohort baseline; each entry
requires run_id, run_attempt, workflow_head, branch, artifact_id, the exact
monterey-closed-cohort-evidence artifact name, artifact_sha256, artifact_size,
and exact manifest_sha256. Each named group maps required formula names to
{baseline, version, sha256}. The tool derives their recursive public
closure, not extra requirements from an unreviewed formula or catalog.

Each baseline subdirectory must contain exactly run.json, artifact.json and
manifest.json—no ZIP, cache, receipt, symlinks, logs, or extra files.
Obtain fresh run/artifact metadata from legitimate read-only API sources
just before scheduling; the offline tool does not attest that callers
obtained authentic API records, or validate a supplied old clock. It reuses
the unchanged public/manifest and original-run guards, additionally
checking expected attempt, exact workflow, producer name/size, current
expiry, and minimum lifetime. Cross-producer groups are explicitly outside
this one-original scope; constrained releases, stale pins, missing evidence,
and mismatch/expiry fail closed for their groups. Only verified *metadata
matches* return a shared packet for review. That packet can replace repeated
discovery across compatible draft cohorts; it cannot replace replaying the
unchanged strict original guard with the real private ZIP and raw metadata on
each authorized disposable consumer runner.

The report emits no executable lock, no authorization, no actual cache hit,
no release/Monterey ABI/native admission. Do not treat a healthy libusb input
as approving any dependent root or override any inventory/privacy quarantine.
The existing builder, default runtime scheduling and release safety gates
are untouched.
