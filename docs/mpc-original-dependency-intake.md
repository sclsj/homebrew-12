# Read-only original artifact review for future MPC

`scripts/review-mpc-original-dependencies.py` separately verifies the exact
original authored brew-build artifact for GMP (49803756297 / 17003853431) and
the exact original performed mixed build for MPFR (49819503678 / 17010179722).
The input flags require both original ZIPs, their GitHub run and artifact API
JSON, recorded public CI evidence, and the published MPFR baseline's name.
The script makes anonymous HTTPS reads of both independently pinned public
release manifests and bottles. Unpublished/draft MPFR remains ineligible
even if the local ZIP and reviewed publication layout exist.

The verifier reuses the original strict cohort recipe for GMP unchanged and
the original mixed plan, executed archive/metadata checks and linkage proof
for MPFR. The exact whole GMP lock recovered from its original artifact must
equal the GMP staging lock inside MPFR's original build evidence, including
the original real Homebrew JSON hash. Dependencies must then match the two
independent HTTPS publication manifests and both independently downloaded
bottles. Both original Homebrew JSON files and original archives are copied
verbatim only into the requested review output; no synthetic or rewritten
Brew JSON is produced.

Output is `report.json` and the two `original/<formula>/` records, not a
staging or build lock. It cannot be consumed by the existing same-cohort
stager. A future MPC build needs its own explicit reviewed validator,
build-tool/source lock, disposable hosted run and normal pour/link tests.
Existing single-cohort behavior is unchanged, and this report does not
admit cache keys, Monterey ABI or native runtime verification, or publication.
