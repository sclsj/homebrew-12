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
