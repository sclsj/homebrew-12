# No-retention QBE stock bottle content and privacy review

This opt-in branch repeats exact fresh QBE source replay and modern strict build;
it never reads binaries from prior CI runs. The sole existing source artifact
still contains only the reviewed upstream source tar and bounded provenance.
No bottle, layout, observed member names, raw metadata, caches or logs are
uploaded. The macOS job erases its private outputs through the existing trap.

The gate requires original modern metadata declaring any_skip_relocation,
not fixed or a more general relocation lane. It considers the exact six stock
files derived from the QBE Makefile and pinned Brew: binary, exact README,
exact MIT license, exact stock embedded recipe after only the authentic bottle
stanza removal, bottled Tab receipt, and bottling SPDX SBOM. The recipe
transformation computed from the pinned original source is the observed
hypothesis for prior inventory's one unmatched file; only new bytes can
prove it. The Tab validator matches all known stock keys against explicit
public values/formats and exact immutable brew/core/source/version/options
identity. Unreviewed value or field, links, unknown member/archive shape,
machine-private content, or wrong literal relocation label fails closed.

Jobs API shows bounded decision enums for exact recipe, receipt and SBOM,
and only a digest of ephemeral evidence. A refusal stays a nonzero
checkpoint, not a successful compatibility result. This modern content
review does not prove receipt values on prior runs, named legacy fetch/pour,
retention approval, release admission, Monterey ABI or native runtime.
