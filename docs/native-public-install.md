# Local AI: verify ordinary Homebrew installs from the public Monterey core branch

Use real Apple Silicon macOS 12.6.7 to verify the **public HTTPS install path**, not another loopback overlay. Prior native tests already verified the exact same eight archives at isolated prefixes against a local HTTP server. The public distribution uses canonical core formula names. Do not change the daily Brew, its tap/branch, any original test prefix, system settings, or global environment. Do not run force-uninstall or hosted rollback helpers on this Mac.

## Pinned inputs

- Core: `https://github.com/sclsj/homebrew-core.git`, branch `monterey-arm64-pilot`, commit `49fdce8f403aebd1a7785c10de88faf583fcbc70`, whose sole parent is historical core `2ccafbcacd7a2404700af32857c76a2b0578f501`. Only eight formula files differ.
- Brew: published `4.4.17`, commit `55f399c10dc7e6cc07497bdfccdecc96329e3b57`.
- [Public prerelease](https://github.com/sclsj/homebrew-12/releases/tag/monterey-arm64-pilot-49701705724). Validate the downloaded `manifest.json` SHA-256: `0e74ae19454e1deddf43224b2307043d99cef2bc0b24404f7f3574154a862c60`. It pins the eight release recipes and archives, versions and direct dependencies.

## Test

1. Set up a fresh separate prefix as in the earlier clean-install test or use a disposable VM. Check the reported OS, architecture, intended prefix, disk space, and Brew commit. Use a new cache, logs and temp directory. Keep the daily `/opt/homebrew` out of PATH; use the absolute test `brew`. Keep update, cleanup and API install off only for the test (`HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_INSTALL_CLEANUP=1 HOMEBREW_NO_INSTALL_FROM_API=1`). Keep installed-dependent checks enabled. Do not enable fake macOS, force bottle mode, any DYLD path override, or an alternate bottle domain.
2. Clone the **public branch itself** into the isolated canonical tap directory `<test-brew-repo>/Library/Taps/homebrew/homebrew-core`. Verify the commit and parent exactly. Verify each of the eight recipe SHA-256 digests against the manifest and that the set of changed paths is precisely those eight. Do not patch or substitute the release URL.
3. Use `brew info --json=v2 squashfs jq brotli zstd oniguruma lzo lz4 xz` to compare the selected version, runtime dependency set, `arm64_monterey` SHA-256, and public GitHub `root_url` against the manifest. Abort if a recipe or selection does not match. Leave the cache empty before the install; do not pre-download bottles into it.
4. Run ordinary `brew install squashfs jq brotli`. Require all eight receipts to have `poured_from_bottle: true` and all eight cached archive bytes to match the pinned SHA-256 values. Confirm the log uses the approved public release endpoint and does not attempt any source build or install anything outside the eight-package closure. Run the jq regex and loader trace, XZ/Brotli round trips, and SquashFS round trips for xz, lz4, lzo and zstd, as in [the earlier native plan](native-monterey-pilot.md).
5. Report the OS/arch, standard or non-standard prefix, exact Brew and core revisions, receipts, archive checks and smoke outcomes. Keep host-specific paths and full machine inventories private. A pass in a host sandbox proves the public end-to-end flow there; it does not approve changing daily Homebrew or establish native rollback or compatibility with unrelated installed dependents.
