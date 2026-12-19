# Homebrew 12 (experimental)

An opt-in Apple Silicon bottle preview targeting macOS Monterey (`arm64_monterey`, deployment target 12.0). It is incomplete and is **not** the official Homebrew tap. It is not a production rollout.

- [Opt-in Core preview](https://github.com/sclsj/homebrew-core/tree/monterey-arm64-ci-preview)
- [Experimental releases](https://github.com/sclsj/homebrew-12/releases)
- [Example: Entr 5.9](https://github.com/sclsj/homebrew-12/releases/tag/monterey-arm64-batch-50312784455), a hosted-CI-verified prerelease

## What verification means

- **CI-verified:** The artifact passed the checks named in its release on GitHub-hosted runners. A newer macOS runner targeting Monterey is not a Monterey runtime.
- **Monterey ABI-verified:** The artifact was checked against an authorized Monterey system-library inventory. Synthetic binary fixtures, deployment metadata, or compiler diagnostics alone do not establish this.
- **Native-runtime-verified:** Only the exact bottle and dependency hashes tested on Monterey qualify, and only for the recorded test scope. Do not transfer the label to another build of the same version.

Existing checks still apply. Do not change your daily Homebrew or run the disposable CI setup there. See [HANDOFF.md](HANDOFF.md) for the current boundary and the archived test record.

## Original proof of concept (historical)

The initial GNU Hello work produced an unpublished artifact. Its architecture and constraints are preserved in the [original README](https://github.com/sclsj/homebrew-12/blob/f0d266d6e10da0f489608eebdd72b9d9026840aa/README.md).
