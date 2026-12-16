# Non-relocatable ncurses: reviewed proof lane

This lane covers **ncurses 6.6, arm64_monterey, only**. Its canonical prefix
and Cellar are exactly `/opt/homebrew` and `/opt/homebrew/Cellar`. The normal
adapter remains relocatable-only. Never relabel an original fixed bottle
as `:any` or `:any_skip_relocation`; it may contain absolute paths.

## Sequence and evidence boundaries

1. Run `monterey-fixed-cellar-selector.yml` to test the emitted
   `sha256 cellar: "/opt/homebrew/Cellar", arm64_monterey: "..."` syntax
   in Homebrew 4.4.17 on a disposable ARM64 GitHub runner. The fixture
   calls the real `FormulaInstaller#pour_bottle?` with default options:
   the standard runner prefix must be eligible, then a genuinely
   separate Brew checkout at another prefix/Cellar must reject it.
   A same-prefix/wrong-Cellar preflight must also reject, and neither
   case may set `HOMEBREW_RELOCATE_BUILD_PREFIX`. The fixture is an
   unservable synthetic bottle definition, not a real download or pour.
   A negative means *bottle ineligible*, not that ordinary Brew would
   also refuse to build a source version. Do not use force/local-bottle
   options to work around the selection check.
2. Only after reviewing that selector proof, run the separate
   `monterey-fixed-ncurses-build.yml` for **fresh** evidence. It accepts
   only the pinned ncurses recipe/source on the correct hosted prefix;
   exercises the unchanged build, linkage, audits, original formula
   tests and re-pour; checks the raw original JSON contains the exact
   fixed Cellar; and uploads original operands only on success. It
   does not export a release. Never recover an archive out of the old
   failed/export-quarantined cohort or its diagnostic.
3. From the successful fresh run, independently retrieve its API run
   JSON, artifact JSON and reviewed ZIP digest. The proof formatter
   requires an explicit review JSON with `schema: 1`,
   `policy: ncurses-6.6-fixed-cellar-proof-v1`, `formula: ncurses`,
   `version: 6.6`, `target: arm64_monterey`, the exact core revision,
   `prefix`, `cellar`, `run_id`, `workflow_head`, `artifact_id`,
   `artifact_sha256`, `archive_sha256`, and `metadata_sha256`.
   Pin all hashes to the reviewed fresh inputs; the new adapter does
   not infer a future successful run or accept old candidate bytes.

```bash
python3 scripts/fixed-cellar-lane.py render --review fresh-reviewed.json \
  --run-record run.json --artifact-record artifact.json --archive fresh-build.zip \
  --recipe /path/to/pinned-core/Formula/n/ncurses.rb --output fixed-proof
```

The proof renderer validates the artifact identity and full successful
fresh-source evidence, checks raw metadata and archive hashes, and
emits a loopback-only layout with **the same archive bytes**. It allows
no unsupported fixed locations. It does not emit a manifest usable
by the public release exporter.

A separately reviewed follow-up must serve these exact freshly produced
bytes to ordinary Brew at the standard prefix, verify receipt and cache
hash, repeat the nonstandard eligibility check on the resulting formula,
and check source/licensing and provenance before any public HTTPS test
or release. The workflow fixtures are hosted macOS 15 using Monterey
selection, not real Monterey ABI or runtime evidence.
