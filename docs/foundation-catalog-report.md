# Read-only public metadata view of the exact foundation catalog

The opt-in workflow runs only on the dedicated
`dot/monterey-foundation-catalog-report` branch when its workflow path
is explicitly changed (or manually dispatched where supported). It does
not call Brew, build, download upstream package source, upload artifacts,
publish releases, or modify either repository. The only Actions artifact
it may read is the exact successful measurement 49849142414 attempt 1 at
`6bbed7e258e92dfa6c00b03f1fe7a1ac9fd7f673`, artifact 17023593126,
103,997 bytes, SHA-256
`6850b12c3779059de9c3037c5df4faf5a7aff5a8f15d5fed04524d972e2b2d20`.

The verifier uses the authenticated same-repository Actions artifact
download, checks exact run/attempt/head/name/ZIP bytes, consumes only known
member paths, and rechecks the catalog/inventory/evidence/quarantine SHA
index. It independently compares the exact evidence files to the
original collector Git checkout and reconstructs the whole formula
inventory from the pinned core Git tree. All eight reviewed exact
formula path/blob hashes must agree with the original measurement lock
and original raw Brew JSON rows. Any raw outcome disagreement or unknown
file prevents report jobs from launching.

Successful Jobs API rows look like:

    Catalog FORMULA STATUS v=VERSION r=RUNTIME b=BUILD t=TEST missing=TYPED flags=FLAGS

These are only measured metadata, not install, build, compatibility,
cache, source review, publication, ABI or native runtime results.
`r` merges required and recommended target dependencies. `b` and `t`
list direct build and test tools, not approved host environments.
`missing` marks absent inventory names or unmeasured/failed/disabled
target edges along the known runtime closure, and unresolved direct
build/test metadata with `b-` and `t-` prefixes. Cycles are explicit.
A trailing `+N` denotes the number of omitted items in that bounded
field. Unknown text outside the pinned core inventory is shown only as
`other`/an omitted count. `flags` uses only fixed category words for
system, requirement, optional or conflict metadata. Failed rows never
publish raw stderr, messages, URLs or original docs. No inspection ZIP
contents are forwarded or uploaded.

An independent live version/result from the actual Actions Jobs API
remains required after launch. Local tests use synthetic ZIPs and the
original Git recipe/input pins; no offline result substitutes for the
exact authenticated ZIP.
