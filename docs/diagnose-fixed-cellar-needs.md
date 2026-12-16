# Diagnose legitimate standard fixed-Cellar needs without publishing

A generic export failure reporting `/opt/homebrew/Cellar` shows that at
least one original raw bottle label is nonrelocatable. A cohort-level
failure does **not** establish which package has the label, which
install-name caused Brew's decision, or native Monterey behavior.
The Scheme+SAT shared run 49844683156 must not supply release, staging,
cache, or even this tool's source/bottle inputs. Its public job timeline
only establishes build/repour success followed by packaging failure.

## Minimal next move

1. Let the independent ordinary single-formula CADICAL build finish.
   If the strict normal exporter passes, keep its normal route unchanged.
   Do not treat that as evidence about Scheme, regardless of result.
   If the exporter again fails, do not reuse its wrapper or partial asset.
2. For each formula still uncertain, if useful and specifically reviewed,
   run a fresh dedicated source-only diagnostic (one leaf, no unreviewed
   host tooling) on disposable ARM64 GitHub-hosted macOS with the pinned
   standard `brew --prefix=/opt/homebrew`, `brew --cellar=/opt/homebrew/Cellar`
   and no relocation override. Exercise unchanged source build tests,
   linkage audits, repour and formula tests. Intentionally do not run a
   release exporter in the diagnostic run, so a valid fixed label is a
   reported observation rather than a predictable job failure. Upload
   original material only after success into a controlled read-only
   artifact, never a GitHub Release, generic staging store or logs-only
   asset. Do not upload SDK files or any other Apple-owned binaries.
3. Explicitly pin this fresh later exact successful run/attempt/head,
   named artifact and ZIP digest, formula/version/core/Brew/recipe/primary
   source, original bottle JSON and archive hashes. Keep exact source and
   output bytes private until separate source/license and publication
   review. The local CLI `scripts/diagnose-fixed-cellar.py` is optional
   and read-only; it cannot diagnose using failed/mixed/partial ZIPs, render
   a formula, alter metadata, pack anything or register a cache candidate.
   A fixed observation means only that Brew's original metadata and exact
   fresh artifacts require the dedicated standard-only review. A relocatable
   observation returns the work to the unchanged ordinary lane. Unknown,
   contradictory, or nonstandard prefix/cellar metadata stays blocked.

## Evidence for the diagnostic CLI

Inputs are exact API `--run`, `--artifact`, authenticated original
`--archive`, independently verified original primary `--source`,
`--core` Git repo, and exact `--review`. Review JSON includes schema 1,
mode `fresh-standard-cellar-diagnosis-only-v1`, one formula and its
version/target/core revision/Brew SHA; recipe path and checksum, literal
source URL and checksum; rejected run ID, fresh run ID and attempt,
workflow head, original named artifact ID/SHA, original archive SHA and
original JSON SHA. The named dedicated diagnostic path and artifact must
match `monterey-fixed-<formula>-build.yml` and
`monterey-fresh-fixed-<formula>-originals-NOT-PUBLISHABLE` respectively.

The fresh runner must record `results/fixed-cellar-context.json` using
*observed* values before and after build, recording both actual prefix
and Cellar, both relocation env observations (absence encoded as JSON
null), actual host architecture and hosted environment, fake target,
run/head/attempt and recipe/core/Brew/source pins; the archived
`results/` plan, execution, source/poured audit, real Brew JSON and
bottle must remain untouched. Today's original ncurses ZIP predates
that additional machine-readable seal; it remains eligible only for
its separately pinned existing ncurses path, not retroactively through
this diagnostic. Do not fabricate the seal.

## What the existing ncurses isolation proves, and what comes next

The implemented ncurses-only lane is the reference, not a generic
allowlist. `fixed-cellar-lane.py` accepts one exact recipe/source/version,
fixed Cellar label and original fresh archive, then renders only with
fixed Cellar retained and a loopback endpoint. The hosted selector
actually rejected a real different prefix/Cellar without relocation;
the later hosted proof used ordinary legacy Brew with the exact fresh
bottle. The separate packager confirmed only the endpoint changed and
preserved original source/COPYING, archive, metadata, receipt and
formula tests. The fixed-only public preview checks the independent
fixed manifest, exact sole recipe/core parent and root and same
standard location, not the generic release gate.

For a newly observed fixed formula, require that same sequence independently:
fresh scopes and byte pins; deterministic fixed label with no relocation;
ordinary legacy standard-location pour, exact URL/cache bytes/receipt,
formula tests and linkage; actual wrong-prefix and wrong-Cellar refusal;
source/licenses; dedicated independently approved fixed-only release/core
preview branch; and separate public HTTPS byte and normal-selection
readback. Source fallback at an incompatible location does not count
as the bottle being eligible or as rejection of the source formula.
Never use force-bottle, locally installing an archive to bypass selection,
metadata relabeling to any, receipt/code changes, binary relocation,
or the generic publisher. An isolated hosted success is not Monterey ABI
or native runtime verification and does not require anyone's daily Mac.
