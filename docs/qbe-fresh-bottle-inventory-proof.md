# Exact QBE 1.3 modern bottle, inventory-only

Separate branch dot/qbe-fresh-bottle-inventory-proof. Repeat the fully successful
fresh proof path on a new original archive; use no existing QBE (or Entr) binary
bytes. Observe only the original modern Brew Cellar enum (any / skip / fixed),
a hash covering all original members, and bounded counts for ARM64 QBE, exact
embedded recipe, MIT LICENSE, original README, receipt shape, SBOM shape, other
files, and other dirs. The program does not copy or extract the bottle or expose
member names, raw JSON, logs, runtime paths or any file content in the checkpoint.
The only GitHub Actions transfer remains the already reviewed official MIT
source and bounded same-run provenance.

Upstream pinned Makefile only installs bin/qbe. It does not build or install the
separate minic/yacc helper. The exact QBE source LICENSE is MIT and requires
preserving copyright and permission text; helper source in the tar refers to
that LICENSE. The source identity and exact notice remain unchanged.

A successful inventory is measurement, not proof of approved content. A later
retention-only candidate requires fresh explicitly relocatable original metadata,
complete exact inventory and metadata privacy review, same-run ordinary named
Brew 4.4.17 fetch/pour and an unchanged formula test under effective native
offline canary. It must retain nothing if fixed, unknown, unreviewed, or a test
fails. No current workflow publishes or uploads a QBE bottle.
