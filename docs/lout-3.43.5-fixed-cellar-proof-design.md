# Lout 3.43.5 fixed Cellar: independent fresh proof, not publication

The [failed generic run 49864881811](https://github.com/sclsj/homebrew-12/actions/runs/49864881811)
only establishes that generic export refused a fixed Cellar. Do not reuse
its raw bytes, cache, bottle, receipt or partial output. The proposed
experiment is one new disposable hosted ARM64 job on separately
reviewed dot/monterey-fixed-lout-diagnostic. It has no publisher,
candidate layout, binary/ZIP upload or cache retention. No change to
generic resolver/exporter, the Chibi lane or daily Homebrew.

## Exact reviewed source

Pinned [original core recipe](https://github.com/sclsj/homebrew-core/blob/a3533922a798949706845bbaf0a03f642ef1f7da/Formula/l/lout.rb),
core a3533922a798949706845bbaf0a03f642ef1f7da, Formula/l/lout.rb, SHA
465b3fcd1356ba5de22014b3141049f50590cfa7e7600064b0a92a715f41d9af.
The [official Lout 3.43.5 archive](https://github.com/william8000/lout/archive/refs/tags/3.43.5.tar.gz)
was independently downloaded: 1,679,118 bytes, SHA
4fad5c0a23d42e05e127fa236b1bd60693829d61d98dcf2bec5d80b1a212bdaf.
The original lout-3.43.5/COPYING is 35,147 bytes, SHA
8ceb4b9ee5adedde47b31e975c1d90c73ad27b6b165a1dcd80c7c545eb65b903;
it was independently read inside that exact archive. Upstream [COPYING](https://github.com/william8000/lout/blob/3.43.5/COPYING)
Git blob 94a9ed024d3859793618152ea559a168bbcbb5e2. GPL-3.0-or-later;
this is not approval of the future bottle inventory or GPL corresponding
source obligations.

The pinned recipe passes its keg library path as LOUTLIBDIR, and the
[upstream makefile](https://github.com/william8000/lout/blob/3.43.5/makefile)
supplies it as the compiled LIB_DIR macro. This is a specific expected
explanation for fixed-path resources, not proof of a fresh archive's
label. The unchanged Lout test formats a document with a shipped include
and checks its heading and text, rather than just printing a version.

## Separate future hosted steps

1. Confirm the disposable hosted macOS 15 ARM64 runner, exact standard
   /opt/homebrew and /opt/homebrew/Cellar, no pre-existing Lout keg, link
   or cache, pinned modern Brew 7.0.19
   b8443ca5951c6e793802490f83ebfab3c45aa338 and original pinned core.
   Resolve only Lout 3.43.5 with zero staged/official inputs, zero Brew
   runtime/build/test/optional dependencies and no tool exceptions,
   using existing exact source-only resolver and stage/batch gates.
   Preserve original source-build linkage/test, original bottle, regular
   exact local repour/test. Verify consumed source and GPL notice. Reject
   any override; do not run the generic exporter on the fixed case.
2. In the same fresh job/run/attempt, require exactly one original
   Brew JSON and regular bottle pair, version 3.43.5/rebuild 0/single
   ARM64 Monterey tag and literal observed /opt/homebrew/Cellar.
   Measure raw metadata and bottle SHA before/after, verify exact
   repour receipt, empty runtime closure, standard keg audit and original
   test. Fail on no fixed label, any differently fixed path or mixed input.
   Inventory is bounded; reject traversal/duplicates, unsafe symlinks,
   special/sparse/setuid entries and credential-like contents. Review
   the known Lout binary/man/doc/include/data/fonts/hyph/maps/locale
   families; unexpected content fails. Do not emit raw inventories, paths,
   raw metadata/logs or SDK contents.
3. From exact original Ruby bytes replace only its bottle stanza with
   loopback root and exact original hash, retaining the literal fixed
   Cellar and target. Independently compare the whole locally rendered
   recipe; no source/install/test changes. The private loopback server
   serves only one conventional Lout filename whose body is the exact
   original archive, not rebuilt/recompressed or relocated.
4. Pin legacy Brew 4.4.17 55f399c10dc7e6cc07497bdfccdecc96329e3b57.
   Model the real disposable launcher layout already proven by Chibi,
   not simulated environment variables. On each launcher check observed
   prefix and Cellar plus exact formula/version/target/root/Cellar/SHA;
   both Bottle#compatible_locations? and ordinary
   FormulaInstaller#pour_bottle? must agree:
   - Standard prefix and Cellar: both true.
   - Wrong prefix only, observed standard Cellar: both false.
   - Wrong Cellar only, observed standard prefix: both false.
   - Both wrong, observed same alternate pairing: both false.

   The three negatives are selectors only: no install, fallback or
   harmless test from alternate paths. Remove only links created by
   this disposable proof. The release lane and Chibi tests do not change.
5. At the standard positive location do a normal named loopback install
   with an empty legacy cache; exclude nonloopback source fallback.
   Require exact GET 200, URL-keyed cached original SHA, named poured
   receipt/empty closure, no unrelated new keg, and no relocation. The
   unchanged formula test runs once inside Brew's native test sandbox
   only after the real denied-loopback canary (live local server succeeds
   outside, fails direct TCP with EPERM/EACCES inside, succeeds outside
   after). Do not nest the native formula test in another sandbox.
   Require ordinary linkage/keg/ARM64/MinOS checks; prove the installed
   binary and its shipped data are used, with no user/include-path
   overrides or ambient resource provider.
6. Only after fresh build, positives and all three negatives succeed,
   expose a fixed Jobs-only label and exact attempt/head/source/recipe/
   notice/Brew JSON/archive hashes. No candidate retention or publication.
   If a later promote lane needs fresh output preservation, review an
   explicit scoped retention method separately. This proof is hosted
   CI only, not Monterey ABI or native runtime.

This scratch source-only CLI verifies official inputs without installing,
extracting anything to disk, loading a bottle, or initiating a workflow.
The source-review-only lock intentionally contains no invented fresh
bottle SHA or run ID.

## Implemented first stage, not an activation

The dedicated dot/monterey-fixed-lout-readiness workflow implements steps
one and two only to the extent needed for fixed metadata readiness:
exact official source/license before and after, a genuinely fresh
standard source build and modern local repour using existing unchanged
gates, exact raw JSON/bottle digest and fixed label, plus unchanged
runtime dependency and hosted installed-package inventory. It does not
relabel, inspect/approve the full redistributable bottle payload,
render any legacy recipe or run a legacy selector. Fresh archive
inventory/redistribution review and steps three through six are still
staged. A readiness hash is not a means of retrieving old bytes and
cannot be used to request a prior build artifact. No artifact/cache
service, explicit transfer, or package retention exists in this lane;
the ordinary per-job Brew working cache and raw bytes are deleted on
exit. No release/publish capability is present.
