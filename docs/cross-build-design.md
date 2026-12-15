# Cross-build design notes

## Evidence so far
- Hello 2.12.3: run 49246667178 passed after disabling optional NLS. An earlier run correctly rejected accidental host gettext linkage.
- XZ 5.8.5: run 49246819151 passed, including recursive Mach-O inspection of executables and liblzma. Both builds used Xcode 16.4 / SDK 15.5 on macOS 15 ARM64 with minos 12.0.
- Both candidate bottles remain unpublished and untested on real Monterey.

## Host/target dependency roles
Represent build tasks as (formula version/revision, role, architecture, target, recipe digest). Native build tools may use official host bottles. Runtime libraries must be verified target candidates or a compatible historical Monterey bottle; a formula required in both roles must not be conflated blindly. Homebrew's standard prefix is shared, so role collisions need isolated stages or explicit package-specific handling. Record native tool versions, target dependency artifact digests, SDK and compiler versions and formula commits in provenance.

Use topological order for the target runtime graph; detect strongly connected components before scheduling. Bootstrap cycle members from a compatible historical target bottle or a native host bottle (when host executable use is safe), or disable optional cycle-causing features temporarily. A provisional target built against a host library is not publishable; rebuild against final target libraries, check exported/imported symbols and install names, and repeat as required. Static libraries, generated configuration, compiler runtimes, plugins and dynamically loaded libraries need special scrutiny. Runtime cycles cannot be assumed to be resolvable just by repeated builds.

## Current dependency experiment
Oniguruma is built using host-native autotools, statically inspected, tested, bottled, removed, and then poured from the locally generated archive. jq is then compiled against the poured target library and tested (including regex functionality). This proves only the simple host/target separation pattern if the workflow passes, not arbitrary dependency graphs or cycles.

## SDK strategy
Homebrew's macOS SDK locator prefers an installed matching SDK, falling back to the newest available SDK. Its superenv sets HOMEBREW_SDKROOT and HOMEBREW_MACOSX_DEPLOYMENT_TARGET. Investigate a legally acquired Apple Monterey SDK on a runner or compare symbol imports against SDK stubs. Do not distribute Apple SDK archives in this repository. A newer SDK with a deployment target is insufficient to guarantee runtime support, and configure tests run on the host.

## Release gates
1. Build from pinned source and record provenance; no accidental host runtime linkage.
2. Inspect all relevant executable/shared-library slices and transitive libraries, including rpath resolution, deployment targets and symbol availability. Current Mach-O audit is preliminary (does not establish full ABI or check all static archives).
3. Pour candidates and run formula tests on the host.
4. Test on real Monterey with the user's older Homebrew client and a clean isolated package environment.
5. Only after explicit readiness, migrate to the homebrew/core identity using the user's fork as the core remote. Preserve the frozen local revision until verified; maintain a separate generated branch with consistent bottle metadata and verified dependencies. Never claim an upstream bottle checksum for a custom bottle.

No automatic publication is enabled.

## December 14 validation results
- User ran XZ 5.8.5 on their actual Monterey machine using the candidate from run 49246819151. Direct extraction initially failed because the binary retained the Homebrew Cellar relocation placeholder and dyld selected system liblzma. With DYLD_LIBRARY_PATH scoped to the extracted keg's lib directory, xz and liblzma both reported 5.8.5, compression/decompression returned the expected string, and DYLD_PRINT_LIBRARIES confirmed the candidate liblzma was loaded. This is real Monterey smoke-test evidence, not a full native bottle-pour or exhaustive runtime test.
- Run 49250045072: XZ passed uninstall, local bottle pour, post-pour recursive Mach-O audit, relocation checks, linkage tests and compression round trip on macOS 15. This is a different build artifact from the one tested locally.
- Run 49249998416: official Sequoia bottles of m4, autoconf, automake and libtool were used as host build tools. Target Oniguruma was built, checked, bottled, removed, poured and checked again. jq was built against that poured library; audit verified libonig linkage, and regex and formula tests passed. Both candidate bottles uploaded. Neither has yet been runtime-tested on real Monterey.
- Trust issue resolved experimentally by canonicalizing the tap remote and explicitly trusting the pinned project tap on disposable CI runners. No global trust disablement.

- Native Monterey follow-up: the user ran jq 1.8.2 from the extracted candidates of run 49249998416 with DYLD_LIBRARY_PATH scoped to the extracted jq and Oniguruma lib directories. Version output was jq-1.8.2, JSON field extraction returned 123, and regex match extraction returned 123. These are successful native smoke tests of the dependency-chain candidate. Actual loaded library paths were not printed in this run; a native brew pour using the frozen client is still unverified. Do not mark these bottles generally production-ready.

## Legacy client and official core identity
- Run 49310324394 passed all steps: modern Brew built XZ 5.8.5 from the pinned current core fork under homebrew/core identity; generated a legacy-compatible formula with its actual custom bottle SHA-256; switched to Brew 4.4.17 and historical core 2ccafbcacd7a2404700af32857c76a2b0578f501; ordinary brew install xz downloaded the custom HTTP archive (HTTP 200), poured it, and passed post-pour Mach-O audit and compression round trip. No force-bottle required. The runner was macOS 15 with fake OS 12, not actual Monterey; the exact user's dirty client commit was unavailable, and the disposable runner disabled installed-dependent checks. These constraints must not be carried into production unreviewed.
- Brew 7 bottle JSON can store cellar at bottle level rather than tag level. The reusable scripts/legacy-formula.py translates a single ARM64 Monterey, zero-rebuild, relocatable core bottle, verifies archive SHA, strips unsupported compatibility_version metadata and the original upstream bottle block, and creates conventional HTTP filenames. This is deliberately not a general formula compatibility translator. Every generated formula must be tested under Brew 4.
- Next experiment: xz + lz4 + zstd, with official native CMake and pinned core metadata, target graph planning and tests, build/pour each target, then legacy brew install zstd from a historical core overlay served over local HTTP. No publication. Run 49445852607 initiated; results pending.
- Real dependency resolution must ultimately include OS-conditional dependencies, dual-role tools, ABI/reverse dependencies, transitive dynamic loads and package-specific requirements. Planner tests currently cover basic layering, missing metadata, cycles blocked, aliases and dual roles; actual cycle bootstrap and cross-run caching are still unimplemented.

## Host infrastructure dependency conflict, December 15
- Run 49445852607 passed all seven planner tests and resolved the actual Monterey ARM64 core metadata: first layer lz4 and xz, second layer zstd. XZ and LZ4 were compiled, audited, bottled and poured successfully. CMake 4.5.1 was a native host tool; LZ4's formula used Make and CMake.
- Zstd source download failed after uninstalling the host zstd: the runner's Homebrew curl 8.23.0 depended on /opt/homebrew/opt/zstd/lib/libzstd.1.dylib. This is an infrastructure dependency collision, not a failure to compile zstd for Monterey. Source prefetch and independent system curl/git are the immediate mitigation. A scalable build engine needs to account for the full host tool closure, including implicit tooling, not only formula build_dependencies. Never uninstall shared dependencies from a user's actual machine to reproduce this CI test.
- Commit 25a313245f28c0952a3d9f71140969461f342f21 uses system curl/git paths, prefetches source before removing host kegs, consumes the planner's layer order, and splits build and legacy installation into two separate runners with an artifact handoff. Run 49543681995 is pending validation. This establishes a cross-job reuse experiment, not a persistent content-addressed build cache. No production publication or core branch changes.
