# Handoff: maintaining current Homebrew bottles for Apple Silicon Monterey

**Current operating status (2026-12-19).** The [opt-in Core preview](https://github.com/sclsj/homebrew-core/tree/monterey-arm64-ci-preview) contains reviewed experimental ARM64 bottles, not an official or production tap. Review each release's evidence separately: CI on newer macOS, Monterey ABI verification, and native runtime testing are distinct. Preserve existing native evidence by exact bottle and dependency hashes. The all-formula rollout remains incomplete.

The December 16 text below is a historical record. Its draft-only phase and proposed owner-Mac pilot are not current next steps. Keep both default branches and daily Homebrew unchanged; automate verification on GitHub Actions where feasible. Do not waive checks, promote an unverified artifact, or repeat successful native tests unnecessarily.


**Status as of 2026-12-16.** This is the primary handoff for a successor agent (including a Dot). Read this first, then [cross-build-design.md](docs/cross-build-design.md) and the actual workflows/logs. The design notes are chronological; later results supersede earlier "pending" statements.

## 1. Objective and non-negotiable constraints

The owner wants to keep macOS Monterey 12.6.7 on an M1 Max MacBook Pro while obtaining current Homebrew formula versions as precompiled ARM64 bottles. Use public GitHub Actions runners, reuse compatible official bottles and previously built custom bottles, and avoid compiling everything on the owner's Mac. The eventual UX should be ordinary brew install/upgrade with the original homebrew/core identities, not a second set of packages in a custom tap. Preserve existing old kegs and avoid disruptive upgrades.

- Builder/orchestrator: https://github.com/sclsj/homebrew-12 (this repository; main).
- Core fork: https://github.com/sclsj/homebrew-core (main remains at a3533922a798949706845bbaf0a03f642ef1f7da, verified at handoff). Do not overwrite upstream history; eventually use a separate generated Monterey branch after validation.
- Historical local core: 2ccafbcacd7a2404700af32857c76a2b0578f501 (2024-09-13).
- Target arm64_monterey, deployment target 12.0, standard prefix /opt/homebrew.
- Keep experimental release(s) as drafts. Do not publish production bottles or alter the user's live core or packages without an explicit decision and validation. CI removal/relink scripts are for disposable hosted runners, NOT local instructions.
- Do not commit raw personal machine inventory, credentials, or private data. Do not distribute Apple SDK archives.
- Use exact checksums and pinned source/recipe provenance, not matching version strings as a substitute. Fail closed on uncertain dependencies/ABI, rather than silently falling back to source builds or substituting major versions.

## 2. MOST IMPORTANT: actual native Monterey testing evidence

The following evidence came from the owner's terminal on the real macOS 12.6.7 ARM64 machine on December 14, 2026, not GitHub Actions. Commands below reproduce the previously supplied fish-shell commands; output is transcribed/summarized where appropriate, not a newly run test. These tests were performed by extracting archives into Downloads, without modifying the installed Homebrew kegs.

### XZ 5.8.5 (native executable + native library confirmed)

- Source run: [49246819151](https://github.com/sclsj/homebrew-12/actions/runs/49246819151), artifact [16731507363](https://github.com/sclsj/homebrew-12/actions/runs/49246819151/artifacts/16731507363), experimental-xz-arm64-monterey.
- Archive: xz--5.8.5.arm64_monterey.bottle.tar.gz
- SHA-256 from CI: 9d688f5e93dc94373f0290044be4f38565a9f6d2ee30d9ee17f7be0d4dfb90f4.
- Initial manual execution failed with dyld missing symbol _lzma_cputhreads, expected in /usr/lib/liblzma.5.dylib. The archive had a Homebrew relocation placeholder (@@HOMEBREW_CELLAR@@/xz/5.8.5/lib/liblzma.5.dylib). Manual extraction bypassed bottle relocation; dyld selected the older system library. Do not mistake this for evidence that the candidate itself cannot run on Monterey.
- The successful test used a scoped DYLD_LIBRARY_PATH to select the extracted candidate liblzma.

~~~fish
set xzroot ~/Downloads/experimental-xz-arm64-monterey/xz/5.8.5
env DYLD_LIBRARY_PATH="$xzroot/lib" "$xzroot/bin/xz" --version
~~~

Observed output:

~~~text
xz (XZ Utils) 5.8.5
liblzma 5.8.5
~~~

~~~fish
echo "Monterey compatibility test" | env DYLD_LIBRARY_PATH="$xzroot/lib" "$xzroot/bin/xz" -c | env DYLD_LIBRARY_PATH="$xzroot/lib" "$xzroot/bin/xz" -dc
~~~

Observed output:

~~~text
Monterey compatibility test
~~~

~~~fish
env DYLD_PRINT_LIBRARIES=1 DYLD_LIBRARY_PATH="$xzroot/lib" "$xzroot/bin/xz" --version
~~~

Observed evidence: dyld's loaded-library trace contained the extracted candidate lib/liblzma.5.dylib and system libraries, rather than system liblzma. Version output remained 5.8.5. Full dyld trace is not reproduced here; the original user-provided transcript and design notes support this summary.

**Interpretation:** genuine native Monterey execution and functional round trip with the intended candidate library. This is the strongest native evidence. It does NOT establish native brew pour, normal unmodified launch after relocation, exhaustive symbol availability, or compatibility of a different build of the same version. A later CI run [49250045072](https://github.com/sclsj/homebrew-12/actions/runs/49250045072) validated proper bottle relocation on macOS 15, but its archive differs (SHA-256 40be42c7f6e9571819f631d223860706ef351d32834dc24bc464dccfe66f9fea).

### jq 1.8.2 + Oniguruma 6.9.10 (native dependency-chain smoke test)

- Source run: [49249998416](https://github.com/sclsj/homebrew-12/actions/runs/49249998416), artifact [16733456568](https://github.com/sclsj/homebrew-12/actions/runs/49249998416/artifacts/16733456568), experimental-jq-oniguruma-arm64-monterey.
- Oniguruma archive SHA-256: 8f0007bd7cf10e66e8329a04148752e431590bd33cb7995b0fbcdef028e4ea61.
- jq archive SHA-256: 7e76267ce73fc0f7f7ff7de9e9292cccc5f3c95f838a579cafba0775688f01b9.
- CI built Oniguruma with native autotools, poured that target bottle, then compiled jq against it. Both jq executable and libjq linked to /opt/homebrew/opt/oniguruma/lib/libonig.5.dylib.

Original native test commands and observed output:

~~~fish
set root ~/Downloads/experimental-jq-oniguruma-arm64-monterey
set jqroot "$root/jq/1.8.2"
set onigroot "$root/oniguruma/6.9.10"
env DYLD_LIBRARY_PATH="$jqroot/lib:$onigroot/lib" "$jqroot/bin/jq" --version
~~~

~~~text
jq-1.8.2
~~~

~~~fish
echo '{"hello":123}' | env DYLD_LIBRARY_PATH="$jqroot/lib:$onigroot/lib" "$jqroot/bin/jq" '.hello'
~~~

~~~text
123
~~~

~~~fish
echo '"abc123"' | env DYLD_LIBRARY_PATH="$jqroot/lib:$onigroot/lib" "$jqroot/bin/jq" -r 'match("[0-9]+").string'
~~~

~~~text
123
~~~

**Interpretation:** genuine native Monterey execution of jq, including regex functionality with the candidate library directory in the search path. Unlike XZ, a native DYLD_PRINT_LIBRARIES trace was not supplied for jq, so do not claim exact loaded-library paths were independently observed. Neither package has been poured by native Homebrew. The newer generic batch builds different archives and have not been run on native Monterey.

### Evidence boundaries

- Native tested: the specific early XZ and jq/Oniguruma experimental artifacts above.
- CI-only tested: Hello, later core-identity bottles, LZ4, Zstd, SquashFS, Brotli, generic batch candidates, legacy client install and staged upgrades. All ran on macOS 15 ARM64; HOMEBREW_FAKE_MACOS=12.0 changes Brew's decisions, NOT the actual kernel, dyld, system libraries or SDK.
- Native tests did not verify the archive SHA on the owner's machine; the listed digests identify the corresponding CI artifacts.
- Actions artifacts expire. These early native-tested artifacts may eventually be unavailable; do not silently substitute later hashes and call them native-tested.
- Next native test should exercise the exact current candidates, actual relocated bottle installation, and intended dependency paths without DYLD_LIBRARY_PATH. Prefer an isolated Monterey environment or agreed, reversible pilot on the owner's Mac. Never execute the CI force-uninstall/rollback scripts on their live installation.

## 3. Local environment and scale

Owner's read-only brew inventory supplied December 14:
- macOS 12.6.7-arm64; M1 Max, 10-core; fish shell.
- Brew 4.4.17-1-g272aea1-dirty; HEAD 272aea19651bc5abc78e1a049097a81ab5c7ba53. Exact dirty client unavailable from upstream; CI uses published 4.4.17 as approximation.
- /opt/homebrew; portable Ruby 3.3.7; Clang 13.1.6, CLT 14.2, Xcode 13.4.1.
- HOMEBREW_FORCE_BREWED_CURL, HOMEBREW_NO_AUTO_UPDATE, HOMEBREW_NO_INSTALL_CLEANUP, HOMEBREW_MAKE_JOBS=10 and HOMEBREW_SORBET_RUNTIME were set. HOMEBREW_NO_INSTALL_FROM_API was discussed but not present in the supplied brew config; verify before migration.
- Roughly 737 formula entries, 2,123 installed kegs, 510 multi-version entries, 14 taps. These are approximate transcript-derived counts, not a current inventory. Many older versions and scientific/multimedia/GUI packages. A brew leaves warning about opencv@2 means the leaf listing is not a complete reliable dependency graph. Existing XZ includes 5.6.3 and older versions; jq includes 1.7.1 and 1.6; Oniguruma includes 6.9.9 and 6.9.8. Historical CI baseline is not an exact clone of this live machine.
- Preserve old versions, do not clean up or bulk upgrade. Obtain a fresh read-only local inventory from the owner if needed, keep it private.

## 4. Proven build architecture

- Hosted macos-15 ARM64 runners, modern Brew 7 (initial tests 7.0.19, commit b8443ca5951c6e793802490f83ebfab3c45aa338), Xcode 16.4 / SDK 15.5 / Clang 17 in initial tests. Record actual toolchain for every build. Set HOMEBREW_FAKE_MACOS=12.0 and MACOSX_DEPLOYMENT_TARGET=12.0 for target builds. Homebrew superenv supplies deployment settings; audit actual Mach-O headers. A 12.0 minos field alone is insufficient.
- Reuse official host-native CMake/autotools/etc. for host execution; target runtime deps must be compatible Monterey bottles. Topologically order target graph; handle host/target dual roles and cycles separately.
- System curl/git and source/patch prefetch before uninstalling anything. Brewed curl links zstd; removal of native zstd broke downloads. Registry-specific Brew downloader may bypass the system curl preference. Prefetch pinned GHCR blob via independent /usr/bin/curl with SHA check before changing host libs.
- Canonical core identity works. Trust only pinned tap in disposable CI; do not globally disable trust. Local bottle pour relocates placeholder paths. Use historical core overlay and legacy client to test ordinary installs. Modern bottle JSON cellar may be bottle-level; legacy translator handles narrow supported cases, removes unsupported compatibility_version and specific metadata syntax, and regenerates correct checksums/root URLs. Do not claim official checksums for custom blobs.
- Current scanner inspect-keg.py checks arm64, minos <=12, platform, and dependency path allowlist. It accepts relative paths provisionally; it is not a complete rpath, static archive, symbol availability or transitive loader audit. Strengthen it before broad publication.

## 5. Verified CI milestones (not native runtime proof)

All links are in this builder repo.

| Run | Result / significance |
|---|---|
| [49246667178](https://github.com/sclsj/homebrew-12/actions/runs/49246667178) | Hello proof; optional NLS disabled to avoid accidental host gettext. |
| [49246819151](https://github.com/sclsj/homebrew-12/actions/runs/49246819151) | XZ candidate subsequently tested natively above. |
| [49249998416](https://github.com/sclsj/homebrew-12/actions/runs/49249998416) | jq/Oniguruma candidates subsequently tested natively above. |
| [49250045072](https://github.com/sclsj/homebrew-12/actions/runs/49250045072) | XZ proper pour/relocation on CI. |
| [49310324394](https://github.com/sclsj/homebrew-12/actions/runs/49310324394) | Modern builder to legacy 4.4.17 ordinary brew install xz, official identity. |
| [49543681995](https://github.com/sclsj/homebrew-12/actions/runs/49543681995) | XZ/LZ4/Zstd build on one runner, install on another via ordinary brew install zstd. |
| [49549921174](https://github.com/sclsj/homebrew-12/actions/runs/49549921174) | Reused prior-run XZ/LZ4/Zstd plus official LZO; built only SquashFS; unchanged dependency fingerprints; four compression formats passed. |
| [49701307299](https://github.com/sclsj/homebrew-12/actions/runs/49701307299) | Durable draft release upload/readback, no overwrites. |
| [49701705724](https://github.com/sclsj/homebrew-12/actions/runs/49701705724) | Generic bounded executor, 8 targets: 4 staged + 1 official + 3 built (Brotli/Oniguruma/jq). |
| [49727117044](https://github.com/sclsj/homebrew-12/actions/runs/49727117044) | All 8 bottles installed via brew install squashfs jq brotli under 4.4.17; exact receipts, HTTP, audits, smoke tests passed. |
| [49738646862](https://github.com/sclsj/homebrew-12/actions/runs/49738646862) | Historical upgrade to 7 new versions; retained old payloads; original ABI consumer, old dependents and new software passed. |
| [49741840800](https://github.com/sclsj/homebrew-12/actions/runs/49741840800) | Upgrade rerun passed, before rollback step was added to workflow. |
| [49741861600](https://github.com/sclsj/homebrew-12/actions/runs/49741861600) | **FAILED** at rollback guard, not upgrade. See section 6. |

Infrastructure unit tests: 25 passed (7 planner, 8 cache, 10 resolver). Latest unit run at handoff [49741840639](https://github.com/sclsj/homebrew-12/actions/runs/49741840639) passed.

Current pilot closure and verified versions:

| Package | Historical CI baseline | Current pilot |
|---|---|---|
| xz | 5.6.2 | 5.8.5 |
| lz4 | 1.10.0 | 1.11.1 |
| zstd | 1.5.6 | 1.6.0 |
| lzo | 2.10 | 2.10 (official historical bottle) |
| squashfs | 4.6.1 | 4.7.5 |
| oniguruma | 6.9.9 | 6.9.10 |
| jq | 1.7.1 | 1.8.2 |
| brotli | 1.1.0 | 1.2.1 |

Upgrade phases: first xz/lz4/oniguruma, then zstd/squashfs/jq/brotli. Historical payloads unchanged except permissible receipt bookkeeping; opt links verified. Same unchanged compiled C consumer reported XZ 5.6.2/Zstd 1.5.6, then XZ 5.8.5/Zstd 1.5.6, then XZ 5.8.5/Zstd 1.6.0, doing actual compression/decompression. Cleanup and automatic installed-dependent checks disabled ONLY to scope this CI experiment. This is not proof of compatibility with all local reverse dependencies.

## 6. Immediate next task: rollback CI failure

Latest rollback run 49741861600, job 153232809496, commit 954cb01a46f5d17118d7cb5ec07cd72e5acea2dd: historical install and both upgrade phases succeeded, then this command failed before any explicit keg relinking:

~~~text
PILOT_SWITCH=rollback HOMEBREW_DEVELOPER=1 brew ruby scripts/pilot-switch-kegs.rb
Disposable hosted CI only
Process completed with exit code 1.
~~~

Read actual logs. The guard in pilot-switch-kegs.rb checks GITHUB_ACTIONS, RUNNER_ENVIRONMENT, prefix, cellar and HOMEBREW_FAKE_MACOS. Which condition failed is not yet known. A plausible hypothesis is Brew's environment sanitization before launching Ruby. Diagnose each guard condition with non-secret output and inspect pinned Brew 4.4.17 implementation; do NOT simply delete the guard. Use an explicitly verified disposable workflow context and retain fail-closed checks. Test exact historical relink and restore, both payload fingerprint sets, opt/global links and the unchanged consumer. No --overwrite; do not use on personal machine. Normal brew link selects newest stable keg, which is why explicit version selection is needed. This is not yet a transactional rollback (interruption, config state, locks, unrelated deps).

## 7. Repository map and artifacts

- scripts/plan-dependencies.py: graph, layers, host candidates, missing metadata/cycle blockers.
- scripts/resolve-batch.py: recursive pinned core metadata; explicitly approved staged/official/build sources, rejects special requirements/dual roles/unapproved tools.
- scripts/execute-batch.py: CI-only bounded executor, prefetch, exact digest and receipt checks, audits, re-pour, dependency fingerprint checks.
- scripts/bottle-cache.py: canonical input-key and output-digest index primitives, not yet wired to automatic remote lookup.
- scripts/stage-bottles.py, locks/staging-compression.json, .github/workflows/staging-store.yml: durable candidate bundle.
- scripts/legacy-formula.py, scripts/prepare-pilot-overlay.py, locks/pilot-legacy.json, .github/workflows/pilot-legacy.yml: old-client overlay.
- scripts/prepare-upgrade-baseline.py, scripts/check-upgrade-kegs.py, scripts/pilot-switch-kegs.rb, .github/workflows/pilot-upgrade.yml: upgrade/rollback tests.
- scripts/inspect-keg.py: preliminary Mach-O audit. tests/test-planner.py, test-cache.py, test-resolve.py: Linux unit suite.
- locks/compression-poc.json: early compression artifact pins.

Persistent draft release ID 484110593; tag monterey-compression-poc-49549921174; manifest SHA-256 349a51cf3ddc4773235aab705b45636c05661031e4067ebc289bff639954ae87. Four candidate blobs + four metadata JSONs + manifest; LZO pinned externally. Draft visibility required contents:write even for readback (contents:read yielded 403). Keep elevated token restricted to isolated staging/readback jobs, never formula execution. Workflow no-overwrite and checksum checks provide integrity, not provider-enforced immutable storage. Do not publish the draft.

Generic batch new candidates (Brotli/Oniguruma/jq) in run 49701705724 artifact 16954569743 (generic-pilot-batch-candidates), pinned in locks/pilot-legacy.json. These are CI-tested, distinct from the original native-tested jq/oniguruma artifacts. Stage them durably before expiration, preserving provenance, with a separate immutable-by-policy bundle or reviewed staging extension. Current original Actions artifacts have finite retention. Do not assume a missing/expired artifact can be recovered.

## 8. Recommended remaining work, in order

1. Diagnose/fix rollback guard and validate exact-keg switch. Then add failure-injection tests and a real migration/rollback design, including config and non-keg state.
2. Preserve verified new candidates durably; add complete provenance (recipe/patch and source checksums, actual Brew/compiler/SDK/host OS, build flags and host tool closure, runtime dependency digests). Wire build-key cache lookup to remote storage. Version equality is insufficient. Never overwrite a different blob for the same build key silently.
3. Strengthen audit: reject accidental native dylibs, resolve rpath/loader/executable paths, inspect archives and imported symbols against Monterey SDK stubs, test known-bad fixtures. New SDK and minos alone do not guarantee runtime compatibility. Do not distribute Apple SDKs; consider legally installed Xcode/SDK or a real Monterey test environment.
4. Plan safe native pilot with owner: get explicit consent and fresh read-only local inventory, isolate or snapshot/backup, validate exact older Brew client, test actual bottle relocation and loaded libraries without environment overrides, run functional tests, verify unrelated deps remain usable and rollback. Do not run destructive CI steps on live Mac. Preserve local flags/dirty Brew patch.
5. Generalize resolver/executor in small batches. Prioritize foundation libraries, networking tools, CLI, languages, science/multimedia; handle keg-only and OS-conditional dependencies, reverse deps, host/target dual roles and cycles. Detect SCCs and bootstrap explicitly; final published builds must link against final target closure. Never silently reduce features or upgrade major ABI.
6. Generate separate Monterey core branch with coherent metadata, preserve historical working baseline and upstream main. Develop public HTTPS distribution (e.g. conventional GitHub release URLs or GHCR with correct legacy metadata); draft assets are not public Brew endpoints. Prove ordinary brew install/upgrade and no silent source fallback. Only publish after agreed native and dependency safety gates.
7. Automate upstream synchronization and incremental scheduling, immutable provenance/manifest, verified reuse, bounded parallelism and failure isolation. Avoid blanket rebuilds and blanket upgrades of the user's ~737 installed formulas.

The owner has repeatedly asked to continue autonomously in GitHub Actions. Report verified results and real blockers, not speculative success or future promises. Do not mark anything production-ready until the native tests and safety gates actually pass.
