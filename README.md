# Homebrew 12 (experimental)

Personal ARM64 bottle tap for macOS Monterey (minimum target 12.0, standard /opt/homebrew prefix). Not affiliated with Homebrew.

## Architecture
- sclsj/homebrew-core: upstream formula mirror; do not edit it for the initial experiment.
- This repository: selected formulas, compatibility patches and CI.
- GitHub-hosted macOS ARM64 builds with Homebrew's cross-build target, followed by static checks.
- Actual Monterey runtime verification is mandatory before publishing any bottle. Passing CI on a newer host is not equivalent to passing on Monterey.

## Phase 1
GNU hello, a small no-dependency C formula, is the first proof of concept. The workflow checks the host architecture, target tag, minimum OS load command and linked libraries, and produces an unpublished bottle and JSON artifact. The target is macOS 12.0 even though the intended machine runs 12.6.7.

No automatic releases, publishing, installation overrides or dependency reuse until the experiment passes. Later phases will address build-tool versus runtime dependencies, ABI/symbol availability, clean installation on Monterey, and pinned source/toolchain provenance. Do not use experimental artifacts for production.
