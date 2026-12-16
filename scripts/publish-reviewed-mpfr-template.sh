#!/usr/bin/env bash
# MANUAL template. Remote writes only after explicit invocation, user authorization and review.
set -Eeuo pipefail
if [ "$#" != 4 ] || [ "$1" != "--authorized-prerelease" ]; then
  printf >&2 '%s\n' "Usage: $0 --authorized-prerelease REVIEWED_MANIFEST_SHA REVIEWED_SHA256SUMS_SHA ABSENT_WORK_DIR"
  exit 2
fi
manifest_sha="$2"
checksums_sha="$3"
work="$4"
[[ "$manifest_sha" =~ ^[a-f0-9]{64}$ && "$checksums_sha" =~ ^[a-f0-9]{64}$ ]]
test ! -e "$work"
mkdir "$work"
repo=sclsj/homebrew-12
test "${GITHUB_REPOSITORY:-$repo}" = "$repo"
tag=monterey-arm64-batch-49819503678
head=10d4cb6f1832acd1eb993511a6bd4aa719972ff1
root="https://github.com/$repo/releases/download/$tag"
# Recreate from the pinned run and official HTTPS GMP readback rather than
# trusting a supplied release package, a branch head, or a mutable archive.
bash scripts/prepare-mpfr-release.sh "$work/inputs" "$work/package"
src="$work/package/assets"
test "$(sha256sum "$src/manifest.json" | cut -d' ' -f1)" = "$manifest_sha"
test "$(sha256sum "$src/SHA256SUMS" | cut -d' ' -f1)" = "$checksums_sha"
(cd "$src" && sha256sum -c SHA256SUMS)
jq -e --arg root "$root" '.release_root_url == $root and .run_id == 49819503678 and
     .status == "ci-only-candidate-layout" and (.bottles|keys) == ["mpfr"] and
     .bottles.mpfr.dependencies.gmp == .external_dependencies.gmp.sha256 and
     .verification.rehearsal_run_id == 49824624353 and
     .verification.ci_verified == true and .verification.monterey_abi_verified == false and
     .verification.native_runtime_verified == false' "$src/manifest.json" >/dev/null

# Fail on any existing release (including drafts) or existing tag; do not edit,
# delete, clobber, or resume an ambiguous state. Fail on read errors.
list_release() {
  gh api --paginate --slurp "repos/$repo/releases?per_page=100" |
    jq -c --arg tag "$tag" '[.[][] | select(.tag_name == $tag)]'
}
test "$(list_release)" = '[]'
refs="$(git ls-remote --refs "https://github.com/$repo.git" "refs/tags/$tag")"
test -z "$refs"
printf 'Publishing exactly the reviewed package %s (checksums %s) via a verified draft\n' "$manifest_sha" "$checksums_sha"
assets=("$src"/*)
gh release create "$tag" "${assets[@]}" --repo "$repo" --target "$head" --draft --prerelease --latest=false \
  --title "Monterey ARM64 MPFR 4.2.2 (experimental CI-only)" \
  --notes "MPFR 4.2.2, hosted CI verified with legacy Brew 4.4.17 and the exact already-published GMP 6.3.0 dependency. Not verified on native Monterey and not Monterey ABI-certified. Exact source, notices and build evidence are included. Neither repository's main branch changes."
draft="$(list_release)"
id="$(jq -er --arg head "$head" 'if length == 1 and
      .[0].draft == true and .[0].prerelease == true and .[0].target_commitish == $head
      then .[0].id else error("Draft identity mismatch") end' <<< "$draft")"
[[ "$id" =~ ^[1-9][0-9]*$ ]]
gh api --paginate --slurp "repos/$repo/releases/$id/assets?per_page=100" |
  jq -ec 'add | map({id,name,state,digest,size}) | sort_by(.name)' > "$work/draft-assets.json"
test "$(jq -er length "$work/draft-assets.json")" = "${#assets[@]}"
mkdir "$work/draft-readback"
for local_asset in "${assets[@]}"; do
  name="${local_asset##*/}"
  sha="$(sha256sum "$local_asset" | cut -d' ' -f1)"
  asset_id="$(jq -er --arg name "$name" --arg sha "sha256:$sha" '
    [.[] | select(.name == $name)] |
    if length == 1 and .[0].state == "uploaded" and .[0].digest == $sha then .[0].id
    else error("Draft asset SHA or upload state mismatch: " + $name) end' "$work/draft-assets.json")"
  [[ "$asset_id" =~ ^[1-9][0-9]*$ ]]
  gh api -H 'Accept: application/octet-stream' "repos/$repo/releases/assets/$asset_id" > "$work/draft-readback/$name"
  cmp -s "$local_asset" "$work/draft-readback/$name"
done
(cd "$work/draft-readback" && sha256sum -c SHA256SUMS)
# Recheck the complete asset IDs/state/digests immediately before publication.
gh api --paginate --slurp "repos/$repo/releases/$id/assets?per_page=100" |
  jq -ec 'add | map({id,name,state,digest,size}) | sort_by(.name)' > "$work/draft-assets-recheck.json"
cmp -s "$work/draft-assets.json" "$work/draft-assets-recheck.json"
gh api --method PATCH "repos/$repo/releases/$id" -F draft=false -F prerelease=true -f make_latest=false |
  jq -e --arg tag "$tag" --arg head "$head" '.tag_name == $tag and .target_commitish == $head and
             .draft == false and .prerelease == true' >/dev/null
# Anonymous public HTTPS readback. On failure report and stop for manual review;
# never silently replace/remove a visible release or reuse a partial draft.
mkdir "$work/public-readback"
for file in "${assets[@]}"; do
  name="${file##*/}"
  /usr/bin/curl --disable -fsSL --retry 5 --retry-all-errors --max-time 120 --max-redirs 5 \
    --proto '=https' --proto-redir '=https' "$root/$name" -o "$work/public-readback/$name"
  cmp -s "$file" "$work/public-readback/$name"
done
(cd "$work/public-readback" && sha256sum -c SHA256SUMS)
test "$(git ls-remote --refs "https://github.com/$repo.git" "refs/tags/$tag")" = "$head"$'\t'"refs/tags/$tag"
printf 'Verified public CI-only prerelease: https://github.com/%s/releases/tag/%s\n' "$repo" "$tag"
