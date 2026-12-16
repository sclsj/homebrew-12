# Review exact source evidence for a draft leaf wave

Use `scripts/review-wave-sources.py --review REVIEW.json --core CORE --sources
ARCHIVES`. Optionally supply `--manifest CANDIDATE.json` only when the
review also pins its SHA-256. This local helper reads exact Git blobs and
already independently downloaded source archives; it never downloads,
extracts to disk, runs recipes, builds, releases, or authenticates the
reviewer. Review source licensing separately; the explicit notice list
is a pinned inclusion checklist, not a claim that no other notice may be
needed. Recipe-wide source discovery is deliberately conservative lexical
triage, not general Ruby analysis: computed, dynamic, multi-resource,
non-tar and unusual packages need a separate source review.

See `locks/monterey-source-evidence-sample.json` for the reviewed input
shape. Download exact source bytes using the supported pinned HTTPS
package URL or a separately reviewed, byte-identical upstream mirror.
Name each local file `FORMULA-VERSION-source.tar.gz` (also
`.tar.xz`, `.tar.bz2`) as applicable. The helper requires the recipe's
single exact literal versioned HTTPS URL, source SHA-256, recipe
path/checksum, and bounded regular selected notice members. The mapping
keys are safe package-prefixed .txt names for the release artifacts;
mapping values use the archive's exact case-sensitive normalized path.
Duplicate, unsafe, link, ambiguous or missing selected members fail.

On success the report's `sources` section uses exactly the existing
leaf candidate source fields: version, url, sha256, recipe,
source_extension, notices. Transfer that section only into the separate
reviewed release lock after the existing successful build/artifact gate.
If any recipe flags additional resources/patches/embedded source the
helper emits a diagnostic report with the flags and **no** source lock
entries (exit 2). Stale candidate manifest/recipe/archives refuse outright,
and a supplied manifest must already be an exact CI-only leaf candidate.
No successful report is approval to build, release, publish or claim
Monterey ABI/native evidence.

The sample's independently fetched and verified public source examples
are GNU Libidn 1.44, GitHub libffi 3.8.3 release tarball and GitHub libyaml
0.2.7 tag archive. Their literal recipe and archive hashes are in the
sample review; sources are not rebundled in this repository.
