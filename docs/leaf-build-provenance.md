# Observe pinned leaf inputs on the hosted builder

`scripts/record-leaf-inputs.py` is a read-only observation step for a scoped
ARM64 macOS hosted CI build. It collects evidence, not cache admission.
Do not use it on the daily machine. It downloads or uploads nothing and never
writes to Homebrew.

Use the already-resolved `pilot-plan-only` plan and a reviewed lock with
`schema: 1`, the pinned `core_revision`, and a `sources` object. Include
exactly the plan's build jobs under `sources`. Each row has `version`, the
core-relative `recipe`, reviewed `recipe_sha256`, stable primary source
`url`, and `sha256` for those bytes. A recipe digest must come from an
independently reviewed source binding, not self-approval by the same job that
receives the recipe. For example, the existing corresponding-source lock can
be complemented with the exact audited recipes' SHA-256 values. Inspect
actual Ruby sources before approving them; the narrow regex is only an
additional rejection check, not a proof of how arbitrary Ruby behaves.

Only primary-source-only leaves are supported. Materialize each approved
source file as `SOURCES/<formula>-<sha256>.source`, using the same fetched
bytes you intend for the real build. The recorder verifies those local bytes
against the reviewed recipe and lock. It resolves declared host tools from
the actual Homebrew opt links and fingerprints their installed keg trees
and receipt-declared runtime closures. It rejects out-of-keg symlinks rather
than silently assuming other inputs. Built-ins outside Homebrew are not
included in that host-tool closure.

Example from the disposable ARM64 runner, with fake target and deployment
target both explicitly set to 12.0 for the observation:

```bash
/usr/bin/python3 scripts/record-leaf-inputs.py \
  --plan results/plan.json --approved reviewed-leaf-inputs.json \
  --core /opt/homebrew/Library/Taps/homebrew/homebrew-core \
  --sources verified-source-bytes --brew-revision '<reviewed Brew git SHA>' \
  > results/leaf-observation-before.json
```

Capture a second observation after the build in the same runner, report
differences, and archive the workflow/config identity with the receipts.
The output reports the pinned clean Brew/core commits, selected compiler
and Xcode tool binary hashes, observed host build/kernel/Xcode, SDK
version/settings digests, and a fixed list of build-policy environment
values. It does not ship SDK headers, system libraries or binaries.

An unchanged observation does not establish a hermetic build or prove
which bytes the build actually accessed. It does not fingerprint the full
SDK, Xcode transitive tooling, the host's system-library exports or all
ambient tools. It also does not establish that the executor's Brew fetch
used the observed local copy rather than fetching another copy; the source
hash pin matters, but a future cache gate needs independent input-use
evidence. For that reason this tool always emits
`status: observed-only, cache_eligible: false`. Keep it separate from
the strict `plan-incremental.py` cache registration inputs.
