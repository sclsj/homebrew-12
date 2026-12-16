# Shortlist source cohorts from a pinned core snapshot

This is a review queue, not a build plan. It does not evaluate Ruby, call
Homebrew, build packages, publish releases, assign verification labels, or
prove a formula's dependency closure.

From the builder repository:

```bash
python3 scripts/shortlist-source-cohorts.py /path/to/pinned-core.git \
  a3533922a798949706845bbaf0a03f642ef1f7da \
  --evidence evidence/monterey-compatibility.json \
  --quarantine evidence/monterey-quarantine.json \
  --reserve-lock locks/expansion-reviewed-cohort.json \
  --batch-size 5 > source-shortlist.json
```

The script inventories the exact Git revision and reads exact recipe bytes
directly from its Git objects; a dirty checkout never changes its selections.
It conservatively defers declared dependency/requirement, resource or patch
markers even in inactive branches. The remaining candidates need explicit
literal HTTPS source digest and license, a supported source archive, default
network-denial declaration, and a simple version hint. Names already in
recorded public Monterey release baselines, quarantine records, or explicitly
reserved cohort locks are suppressed. Pass repeatable `--reserve-lock` paths
for any other in-flight batches. This is intentional name-level suppression
against duplicate work; using the output to plan upgrades from upstream
requires a separate revision-and-version-aware queue.

Review exact recipes, sources, notice files, license/redistribution, and actual
environment assumptions before creating a deliberately separate reviewed lock.
Confirm the real version, runtime dependency closure and build tools through
the existing hosted `resolve-reviewed-cohort.py` path. The lexical absence of
a known directive cannot prove that a formula has no dependencies or other
inputs; nor does it show that a source URL currently serves the expected bytes.
Manually prefer useful nearby batches rather than treating the alphabetical
grouping as a release plan. Preserve existing build/pour/functional gates
and exact ABI/native evidence boundaries. Never auto-publish shortlist output.

On the pinned core snapshot validated in December 2026, using the then-current
17 public names, one quarantined name and GNU cohort reservation, 385 of 8,783
formulae entered static review. That is a small fast lane, not an eligibility
ceiling: the deferred, especially the packages with declared dependencies,
remain necessary work toward complete coverage.
