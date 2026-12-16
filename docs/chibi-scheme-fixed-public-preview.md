# Read-only separate Chibi fixed public HTTPS preview

The dedicated workflow lives only at
`dot/monterey-fixed-chibi-scheme-public-preview`. It does not create tags,
releases, assets, tap branches or install on the user's machine. Its
pending exact lock deliberately skips macOS; at review time there was no
approved candidate head and no body-verified public release. To enable it,
independently confirm the complete public prerelease and exact recipe
digest against the anchored package result, then set `state: ready`,
the exact actual `core_sha` and `release_recipe_sha256`. The core branch
is `dot/monterey-chibi-fixed-https-pending` and its reviewed sole parent
is `b2a80a6241d08e4e04e5de03721e51bb4c4fc65c`. A merge, moved head, stale
parent, original recipe drift, any other changed path, or dirty checkout
is refused. Standard preview and ncurses files are not touched.

- Independently anonymous-fetch the exact prerelease registry plus every
  allowed public HTTPS asset from the reviewed root. Validate immutable
  release manifest/SHA256SUMS pins, every asset size/digest and URL, the
  one approved formula/dependency/fixed location, corresponding source
  archive, real COPYING and exact original/hosted-tested recipes. The
  final recipe and preview Git byte stream must be the original hosted
  tested recipe with only a reversible download-root substitution.
- Require the real pinned legacy installer and bottle compatibility
  predicates on the standard location and inspect the ordinary named
  Homebrew resolution (no alternate tap or local bottle argument).
  An unforced `brew fetch chibi-scheme` starts with a fresh cache and
  exercises the public HTTPS URL. The pinned [Brew 4.4.17 fetch implementation](https://github.com/Homebrew/brew/blob/55f399c10dc7e6cc07497bdfccdecc96329e3b57/Library/Homebrew/cmd/fetch.rb)
  aborts instead of retrying source on a bottle fetch exception when
  developer mode is active for that fetch only. No force option is used.
- Require solely the exact URL-hash-keyed bottle bytes in that fresh
  Brew cache; additionally fail any evidence of a source fetch. Run
  ordinary named `brew install chibi-scheme` under the system
  network-denying sandbox (no source fallback can be fetched and no
  local source is admitted in the cache). Check the named poured receipt,
  original SHA, exact installed keg, unchanged formula test, linkage and
  loader witness, and zero unrelated installed-formula change. Note the
  split explicitly: real public HTTPS fetch followed by the normal named
  offline pour of the exact cache, not public online install or local
  tarball/path install.
- Prior actual independently wrong-prefix-only, wrong-Cellar-only, and
  both-wrong refusals stay anchored by package/manifest evidence and
  are never reinterpreted by the positive public selector here.

Only a fixed hosted preview summary/digest leaves the runner. No logs,
paths, raw runtime output, proof ZIPs, credentials, nor any unapproved
artifact is uploaded. This CI evidence does not establish Monterey
ABI/runtime compatibility and does not separately authorize publication.

The exact sole parent retains the historical Chibi 0.11 recipe. Its byte hash is pinned separately from the verified upstream 0.12 build recipe and the published 0.12 recipe. The staged change replaces only that one formula; the release recipe differs from the hosted-tested 0.12 recipe by its HTTPS root only.
