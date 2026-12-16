# Checked MPFR publisher recovery

Publisher attempt 49826289038 and the log-read action did not expose a
diagnostic beyond process exit 1. The public release endpoint subsequently
returned 404; that does not rule out an authenticated draft. Do not assume
the reason for either exit and do not reuse an existing tag or release.

The isolated opt-in publication branch wrapper
`publish-monterey-mpfr-49819503678-checked.yml` and helper split diagnostics
by package regeneration, remote absence, draft creation/upload, draft asset
verification, publishing, and anonymous readback. Exact approved manifest
(52e42c5b...) and checksum-index (6791562c...) pins are embedded, and staging
regenerates from the successful rehearsal rather than trusting an arbitrary
prepackaged local directory. The existing GMP release remains exact and
unchanged. Remote preflight checks the authenticated full release listing
for matching drafts/public releases, plus the exact tag. The helper never
overwrites, resumes an existing draft, or makes a main-branch change.

Draft uploads and readbacks compare every filename, size, server digest and
actual bytes. The binary API request handles HTTP 200 or a credential-free
HTTPS GitHub CDN redirect. Unsupported draft binary readback is a blocker,
not a reason to skip or publish. Only the verified numeric draft ID is
activated. A second check then compares every public asset byte anonymously
and resolves the new tag to the rehearsed commit. Successful visibility is
not ABI or native Monterey verification. Any failure after visibility needs
manual reconciliation; no automated rollback or deletion is attempted.
