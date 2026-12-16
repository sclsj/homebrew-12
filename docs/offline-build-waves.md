# Draft bounded Monterey build waves offline

`scripts/plan-build-waves.py` accepts a pinned core inventory from
`inventory-core.py`, a measured Brew JSON catalog, compatibility and
quarantine ledgers, and an optional lexical shortlist. It plans only for
the exact roots in a separate review lock and never invokes Brew, network,
GitHub Actions, release services, or the executor.

The review lock sets `schema: 1`, `target: "arm64_monterey"`,
`mode: "offline-reviewed-build-waves-v1"`, the exact `core_revision`,
`brew_sha`, `catalog_run_id`, and a dictionary `input_sha256` containing
exact raw file hashes for `inventory`, `catalog`, `evidence`,
`quarantine`, and, if used, `shortlist`. Supply `roots`,
`max_group_size` and `max_parallel_groups` (each 1–12), and
`reviewed_host_closures` (empty by default). An explicit host entry lists
that host tool itself plus all separately reviewed transitive host names;
this is a planning constraint, not a host cache key or proof of matching
versions. Use fresh isolated runner environments per concurrent group.

Collect the catalog separately using the exact pinned modern build Brew
and exact pinned clean Homebrew/core checkout on hosted ARM64 macOS, with
`HOMEBREW_NO_INSTALL_FROM_API=1`, `HOMEBREW_FAKE_MACOS=12.0` and
`MACOSX_DEPLOYMENT_TARGET=12.0`. Capture raw merged
`brew info --json=v2` `formulae` records with no duplicate names. The
envelope is `schema: 1`, `status: "measured-brew-info-catalog"`,
`core_revision`, `brew_sha`, `measurement_run_id`, `formulae`, and:

```json
{"invocation":{"command":"brew info --json=v2","host_os":"macOS",
  "host_arch":"arm64","fake_macos":"12.0","deploy_target":"12.0",
  "no_install_from_api":true,"clean_pinned_checkouts":true}}
```

Catalog coverage may be partial. Each raw row must report the exact tap
commit, recipe path in the inventory, and recipe checksum. Missing rows
are unresolved, even if the static shortlist guesses a usable recipe.
The metadata measurement's supplied run ID and hash must be reviewed from
its actual source; this offline tool does not authenticate Actions or attest
that a caller-measured catalogue really came from a runner. It rejects
stale lock, target, commit, row, and file bytes; it does not impose a
wall-clock TTL on exact locked files.

Runtime and recommended dependencies are mandatory; available dependency
rows are ordered before dependants. Missing dependencies, cycles and their
dependants, exact quarantines even after version drift (unless separately
reviewed), ambiguous/pin-drifted releases, unknown transitive host tools,
host/target collisions, optional/system/test-only dependencies, declared
conflicts/overwrites, and disabled/deprecated packages remain explicit
unresolved cases. Existing release refs must match measured version and
exact recursively recorded runtime hashes; cross-release edges also
require an older exact ledger baseline explicitly named by the event.
They are not local artifact or cache admissions. Static shortlist input
only reorders eligible names within a dependency layer.

No output is a build, stage, authorization, publication or ABI/native
record. Every draft group still requires live Brew resolution, exact source
and its build tools, an independent original artifact/staging review for
reused bottles, and normal build/repour/test/release gates. A later wave
depending on an earlier draft waits for exact successful earlier results.
