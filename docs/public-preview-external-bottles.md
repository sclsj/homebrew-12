# Reviewed external bottles in the public preview gate

The default gate is unchanged: each listed new release manifest must be
fully represented in the lock and every corresponding recipe must appear
in the exact branch diff. To review a newly published package that depends
on older public bottles, add a nonempty `external_releases` section to the
trusted preview lock. For the Foundation GMP example:

```json
{
  "external_releases": [{
    "baseline": "closed-cohort-49803756297",
    "tag": "monterey-arm64-batch-49803756297",
    "manifest_sha256": "c4c2a44c6153fa0f2df8410dee9ee5e79e8631c436777c312527d3d8fca8d603",
    "roots": {
      "gmp": "675eb70748348df803d3cb2fe7b78be7334ab751c60498f7bdc95c6741029f8a"
    },
    "recipes": {"gmp": "Formula/g/gmp.rb"}
  }]
}
```

This section does not replace the ordinary `releases` list or the pinned
preview and parent commits. External release records require the tracked
compatibility evidence (`--evidence evidence/monterey-compatibility.json`).
The previously published CI event and full release manifest must match
exact independently recorded bytes and identities. The selected subset
must be precisely the recursive closure of the explicit digest-pinned
external roots. Every root must also be an actual immediate dependency of
a new recipe; unrelated, repeated, overlapping, absent, and inconsistent
choices are refused. In this bounded lane all children of a root already
belong to that root's old public manifest, not a second external manifest
or the new candidate.

The gate proves external recipe bodies match their published recipe hashes
in the locked parent **and** candidate Git objects and in the checked-out
working tree. Valid external recipes are unchanged, not new or patched to
use a different URL. Only the new recipes count toward the exact Git diff.

The hosted workflow retrieves both groups of manifests over HTTPS. It
cleans and audits all selected names, but requests only new names in
`brew install`. All expected old dependencies must be pulled in by
Homebrew, with independently verified cached archive hashes, normal bottle
receipts and formula tests. Legacy locks without the new section request
the same formulae as before. An old release manifest or installed keg alone
is not an external dependency admission.

This validates hosted public preview behavior. It does not publish bottles,
approve daily Homebrew changes, or grant Monterey ABI or native-runtime
verification.
