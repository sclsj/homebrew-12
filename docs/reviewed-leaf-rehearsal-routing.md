# Route a larger reviewed leaf pool without authorizing work

This separate offline command answers which exact reviewed leaves warrant
checking an already-declared official Monterey bottle before spending a
runner on a new build. The static shortlist has no such official-byte
routing; measured waves schedule dependency order rather than compare the
exact official identity. Neither existing tool is changed.

Supply an exact input lock with schema 1, mode
exact-reviewed-leaf-rehearsal-routing-v1, target arm64_monterey, core_revision,
brew_sha and catalog_run_id, and independent input_sha256 entries for
inventory, catalog, evidence, quarantine and reservations. The first two
are the same pinned inventory + actual hosted measured Brew envelope used
by the draft wave planner. Reservations is a JSON array of existing
reviewed cohort locks. Explicit recipes (1–256 ordinary names) use path,
recipe_sha256, version, source_url, source_sha256, and previously reviewed
notices (member+SHA pairs). An empty notices list is a visible blocker,
not a license inference. Nothing in this tool re-verifies notice member
bytes or makes a license judgment. It only checks pins are well-formed.

    python3 scripts/route-reviewed-leaf-rehearsals.py --lock review.json \
      --core /local/pinned-core.git --inventory inventory.json \
      --catalog measured-catalog.json --evidence evidence.json \
      --quarantine quarantine.json --reservations reserved-cohorts.json

The exact reviewed Git recipe and same measured Brew revision must agree
on source/recipe/version and standard leaf scope. Already public names,
active reviewed reservations, and quarantines remain excluded by the
existing shortlist logic. Official routing requires one literal
arm64_monterey tag and exact agreement on digest, ordinary Cellar, official
GHCR blob URL, original manifest pin if any, and measured rebuild. A
nonzero rebuild is separately held for explicit review. Tag/metadata
disagreement, fixed/implicit Cellar, nonstandard official URL/stanza,
missing rows and advanced dependencies do not silently become fresh
source candidates. No declared tag on both exact inputs yields the
existing reviewed-source route, not an automatic build. A matched all-platform
declaration always stays in all-platform review, including shorthand and mixed
tags; a one-sided all declaration is disagreement, never a fresh-source route.

For the standard **Brew 4.4.17** rehearsal (pin
`55f399c10dc7e6cc07497bdfccdecc96329e3b57`), three explicitly reviewed
original Core recipes produce
`unsupported-brew-4.4.17-dsl-compatibility-version`: ADE 0.1.2e,
GoogleTest 1.18.0 and primesieve 13.0. Each exact fixture contains an
unconditional class-body `compatibility_version` call; 4.4.17 does not
implement that Formula DSL. This is an exact Core revision/path/recipe-hash
fact, not a whole-catalog compatibility scanner. Comments, quoted text,
heredocs, and changed/unknown source do not inherit this route. The modern
Brew pin in the catalog still identifies measurement, not the separate
legacy rehearsal. Existing suppression takes precedence; the proven
legacy planning reason only replaces the generic host-tool route for these
exact originals and does not change eligibility or tests.

Recipe reads use local Git object storage only, via cat-file with lazy promisor
fetch and every Git transport disabled. Missing commits/trees/blobs refuse
rather than downloading—even from a file-only remote. Use a locally complete
snapshot; the partial-clone fixture proves the blob remains absent after refusal.

The official route is a probe queue, not availability of a public blob,
authority to mirror it, raw original metadata, stage/cache reuse, or
publisher permission. Prove exact official registry/release identity and
archive body, actual formula/source rights, notice bytes, payload/privacy,
normal pinned Brew fetch/pour/test, and the same independent approval
requirements before any future integration. The source path likewise
retains its existing recipe/source/notice/storage/legacy/test/publisher
gates. This planner preserves all existing native and ABI evidence without
asserting or applying any label.

Measured opportunity only: running the unchanged static shortlist at
core a3533922a798949706845bbaf0a03f642ef1f7da with the public evidence,
quarantine and one active cohort reservation from canonical builder
805dde4d62f2e9c07c3a4eac0a3d7552658502cb yielded 319 static candidates;
127 had a literal explicit ordinary arm64_monterey tag in exact Git
recipe bytes. These 127 are leads, not actual availability results or
verified approvals. The opt-in router still needs each reviewed pin and
real measured catalog row. Those counts quantify the manual sorting
opportunity without inventing any eligible package or saving an
unmeasured build.
