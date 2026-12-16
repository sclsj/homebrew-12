#!/usr/bin/env bash
# Recreate the release package from exact source evidence, without remote writes.
set -Eeuo pipefail
test "$#" = 2
inputs="$1"
output="$2"
test ! -e "$inputs"
test ! -e "$output"
mkdir "$inputs"
repo=sclsj/homebrew-12
test "${GITHUB_REPOSITORY:-$repo}" = "$repo"
gh api "repos/$repo/actions/runs/49824624353" > "$inputs/run.json"
gh api "repos/$repo/actions/artifacts/17012627130" > "$inputs/artifact.json"
gh api "repos/$repo/actions/artifacts/17012627130/zip" > "$inputs/rehearsed.zip"
proof="$inputs/gmp-public-proof.json"
python3 scripts/cache-public-bottles.py evidence/monterey-compatibility.json \
  closed-cohort-49803756297 "$inputs/public-cache" gmp > "$proof"
python3 scripts/package-mpfr-release.py --archive "$inputs/rehearsed.zip" --run "$inputs/run.json" \
  --artifact "$inputs/artifact.json" --evidence evidence/monterey-compatibility.json \
  --gmp-manifest "$inputs/public-cache/manifests/$(jq -er '.release_manifest_sha256' "$proof").json" \
  --gmp-archive "$inputs/public-cache/$(jq -er '.bottles.gmp.blob' "$proof")" \
  --output "$output"
