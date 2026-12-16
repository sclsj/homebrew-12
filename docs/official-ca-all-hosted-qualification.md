# Official CA all-bottle qualification, hosted Brew 7 only

The isolated workflow official-ca-all-proof.yml may run only on its named
branch and a GitHub-hosted non-root Apple ARM64 runner. It initializes a new
owner-only prefix, HOME, cache and logs under the job's temporary directory.
It neither inspects nor modifies the preinstalled Brew prefix or its CA files.
If exact named Brew does not support the disposable prefix, or the disposable
prefix is not empty for this formula, stop. Never uninstall or replace another
installation's CA package.

The normal unmodified Brew and Core are pinned to the respective Git commits
b8443ca5951c6e793802490f83ebfab3c45aa338 and
a3533922a798949706845bbaf0a03f642ef1f7da. The upstream recipe version
2026-12-03 and its source and recipe digests are pinned in the verifier.
The canonical official Git origin uses Brew's own implicit trust. There are
no local metadata, forced bottle selection, alternate registry, tap-trust
overrides, substitutions, or custom TLS roots.

The verifier first independently retrieves the official public GHCR OCI index,
its only all child, and its exact archive over HTTPS using anonymous pull
authorization limited to that repository. It checks the digest, sole tag and
layer, source tab annotation, exact public payload, and bounded regular-file tar layout. No archive pathname is extracted by the verifier.
Normal named Brew fetch must then independently populate the disposable cache
with the exact stock immutable index/URL-keyed blob, not a manually seeded
file. The official artifact's tab advertises build Brew 7.0.19-2-g1cb0bdd;
the live installer is separately pinned Brew 7.0.19. These are not the
same claim.

The build uses the named install and ordinary formula test exactly once each.
It uses stock system Curl with normal TLS, a fresh HOME and cache, disabled
automatic updates, and an unreachable loopback proxy on the ordinary download
route after fetch. This is **not** claimed as OS-wide offline isolation;
the asset check is Brew's fixed digest/verified snapshot plus the unchanged
exact cache objects, exact pour marker and actual generated receipt. The
formula already declares deny-network access for its own phases, and the
standard Brew post-install and test sandbox policies remain active. A separate
benign sandbox preflight only tests sandbox availability: do not nest
sandbox-exec around Brew, disable Brew's sandbox or attestation behavior, or
call the post-install helper yourself. Any cache miss, new cache object, source
fallback, TLS or trust failure stops the lane.

Before and after, the guard checks non-root read-only stat identity of the
two baseline system keychain paths without reading their contents itself.
The exact archived script reads only those explicit system files, writes
the fresh merged output in this disposable prefix, and the recipe test writes
a separate ephemeral test bundle. No login/user keychain is used as an input
bundle; this is not a claim about private internals of Apple's trust-daemon
policy. Neither the workflow nor the verifier edits any trust settings or
trust stores. The verifier checks validity/uniqueness, public Mozilla-subset
preservation and excluded SPKIs without outputting any merged DER, names,
counts or related fingerprints. It requires a real poured tab, current exact
tap provenance and version, no runtime dependencies, and immutable installed
public script/certificate and embedded formula bytes. The generated receipt
and merged bundle digests remain in local scratch for same-job drift checks
and are removed, as are all raw post-install/test logs. Installed SPDX
metadata may contain Brew-generated metadata; it is not an input to trust
or a substitute tab.

Only fixed stage/qualification status and immutable public identifiers are
emitted; no upload, package export, certificate output, receipt or raw logs.
A pass is hosted-only evidence for this exact official CA dependency with
ordinary Brew 7. It establishes neither Monterey ABI/runtime nor any Legacy
Brew 4.4.17 compatibility; 4.4.17 lacks the exact original declarative DSL
and remains unsupported. This lane does not build OpenSSL or make changes
to the generic builder. Do not advance OpenSSL in a separate job just from
a historical report: its future hosted proof needs this real generated trust
state, established afresh in the same isolated job before the original
openssl@3 build/test.

Locally verified only: authenticated anonymous HTTPS retrieval of the pinned
public objects and exact public archive bytes, and synthetic guard regressions.
The real hosted named install and test are not yet verified.
