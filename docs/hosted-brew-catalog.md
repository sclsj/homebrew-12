# Collect a bounded, measured Monterey-target Brew catalog

Run the read-only `monterey-measured-brew-catalog.yml` workflow. Its sample
lock approves five exact upstream recipe blobs: cpio, libidn, libffi,
libyaml and Guile. Guile intentionally exposes an unresolved dependency
and system/tool requirements; it is not an approved build candidate.
Any changed core or recipe pin fails before recipes are evaluated. New
measurements use fresh reviewed locks with at most eight roots.

The workflow checks out Brew 7.0.19 and the exact core revision on a
disposable hosted ARM64 macOS runner. It measures one exact
`brew info --json=v2 homebrew/core/FORMULA` invocation per listed formula
with explicit fake Monterey variables and local core recipes. It never
runs an installation, update, package build, formula test, or release.
Brew output and host identity must agree with the reviewed recipe Git
digest and checkout; failed, timed out, unsupported or disabled rows keep
their own statuses. The summary failing to measure a formula is not an
installation or compatibility result. Partial measurement is intentional;
it neither follows unlocked dependencies nor makes them eligible.

Download the successful artifact
`measured-monterey-target-brew-catalog-not-build-proof`. In addition to
`catalog.json`, it includes exact valid raw output files, diagnostics,
a complete pinned `inventory.json`, same-commit compatibility
`evidence.json` and `quarantine.json`, and their joint
`input-sha256.json` digest map. No SDK, disk image or Apple files are
copied or uploaded. Record the artifact's GitHub run ID and exact
catalog hash when constructing a separate review lock for
`plan-build-waves.py`; copy these four digest pins as-is.
Then review host closures and required missing catalog rows before another
bounded sample. Neither the metadata nor the resulting draft wave plan
is a build approval, cache admission, publication, ABI or native test.
