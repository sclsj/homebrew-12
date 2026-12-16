#!/usr/bin/env bash
# One explicitly driven CI-only publication. No auto-resume and no overwrite.
set -Eeuo pipefail
umask 077
phase=arguments
note() {
  local title="$1" value="$2"
  value="${value//%/%25}"; value="${value//$'\r'/%0D}"; value="${value//$'\n'/%0A}"
  printf '::notice title=%s::%s\n' "$title" "$value"
}
fail() {
  local value="$*"
  value="${value//%/%25}"; value="${value//$'\r'/%0D}"; value="${value//$'\n'/%0A}"
  printf >&2 '::error title=MPFR publisher %s::%s\n' "$phase" "$value"
  exit 1
}
trap 'rc=$?; fail "Command failed at script line $LINENO (exit $rc). No automatic cleanup or resume. Inspect this phase and remote state."' ERR
advance() { phase="$1"; note "MPFR publication phase" "$phase"; }
run_gh() {
  # GitHub's error/progress text goes directly to the normal job log, without
  # shell tracing or auth/header disclosure. Error summary includes the phase.
  local name="$1"
  shift
  gh "$@" || fail "$name failed; inspect GitHub CLI detail above."
}
sha() { sha256sum -- "$1" | cut -d' ' -f1; }
manifest=52e42c5bf72995182db73f017ba4e14b2a99909857dddc83145249e445f5d8d1
sums=6791562cd9a05faa24fb9c494ec433abb048cf412145ae5966b1fd7284efffa0
repo=sclsj/homebrew-12
tag=monterey-arm64-batch-49819503678
target=10d4cb6f1832acd1eb993511a6bd4aa719972ff1
root="https://github.com/$repo/releases/download/$tag"
test "$#" = 4 && test "$1" = --authorized-prerelease || fail "Explicit authorization switch and two approved hashes are required."
test "$2" = "$manifest" && test "$3" = "$sums" || fail "Argument hashes are not the two approved package pins."
work="$4"
test ! -e "$work" && test ! -L "$work" || fail "Working directory must not exist."
test "${GITHUB_REPOSITORY:-$repo}" = "$repo" || fail "Unexpected enclosing repository."
test -n "${GH_TOKEN:-}" || fail "GitHub Actions token is missing."
mkdir "$work"

advance exact-package-and-public-gmp
bash scripts/prepare-mpfr-release.sh "$work/inputs" "$work/package"
src="$work/package/assets"
test "$(sha "$src/manifest.json")" = "$manifest" || fail "Generated manifest digest differs."
test "$(sha "$src/SHA256SUMS")" = "$sums" || fail "Generated checksums digest differs."
(cd "$src" && sha256sum --strict -c SHA256SUMS)
jq -e --arg root "$root" '
    .release_root_url == $root and .run_id == 49819503678 and .status == "ci-only-candidate-layout" and
    (.bottles|keys) == ["mpfr"] and (.external_dependencies|keys) == ["gmp"] and
    .bottles.mpfr.dependencies.gmp == "675eb70748348df803d3cb2fe7b78be7334ab751c60498f7bdc95c6741029f8a" and
    .bottles.mpfr.dependencies.gmp == .external_dependencies.gmp.sha256 and
    .external_dependencies.gmp.release_manifest_sha256 == "c4c2a44c6153fa0f2df8410dee9ee5e79e8631c436777c312527d3d8fca8d603" and
    .verification.rehearsal_run_id == 49824624353 and .verification.ci_verified == true and
    .verification.monterey_abi_verified == false and .verification.native_runtime_verified == false
' "$src/manifest.json" >/dev/null || fail "Wrong release identity, external dependency, or verification label."
assets=("$src"/*)
note "MPFR package pins" "Approved manifest $manifest; approved index $sums; ${#assets[@]} assets validated."

# These list endpoints do see private drafts for writable credentials. Use
# jq's slurp independently of gh's --slurp implementation across versions.
list_matching_releases() {
  local pagefile="$work/release-pages.$1"
  run_gh "List all repository releases (including authenticated drafts)" api --paginate "repos/$repo/releases?per_page=100" > "$pagefile"
  jq -ecs --arg tag "$tag" '
    if length == 0 or any(.[];type != "array") then error("Unexpected paginated response")
    else [.[][]|select(.tag_name == $tag)] end' "$pagefile"
}
verify_tag_absent() {
  local refs
  refs="$(git ls-remote --refs "https://github.com/$repo.git" "refs/tags/$tag")" ||
    fail "Could not verify whether the exact Git tag already exists."
  test -z "$refs" || fail "Exact tag already exists; no write attempted."
}
list_assets() {
  local id="$1" label="$2"
  run_gh "List release assets by exact release ID" api --paginate "repos/$repo/releases/$id/assets?per_page=100" > "$work/asset-pages.$label"
  jq -ecs '
    if length == 0 or any(.[];type != "array") then error("Unexpected paginated asset response")
    else add|map({id,name,state,size,digest})|sort_by(.name) end' "$work/asset-pages.$label"
}

advance remote-preflight
run_gh "Verify exact target commit is present" api "repos/$repo/commits/$target" > "$work/target.json"
jq -e --arg target "$target" '.sha == $target' "$work/target.json" >/dev/null ||
  fail "Tag target does not identify the rehearsed commit."
list_matching_releases before > "$work/existing.json"
test "$(jq -er length "$work/existing.json")" = 0 ||
  fail "A draft/public release already claims $tag. No write attempted and no automatic resume."
verify_tag_absent
note "MPFR preflight" "No draft, published release or Git tag for $tag."

advance create-pinned-draft
# The standard gh release operations are kept separate for useful error
# attribution. No assets are ever uploaded to a public release.
jq -n --arg tag "$tag" --arg target "$target" '{
  tag_name:$tag, target_commitish:$target, name:"Monterey ARM64 MPFR 4.2.2 (experimental CI-only)",
  body:"Hosted CI verified with Brew 4.4.17 and the exact existing GMP 6.3.0. Not Monterey ABI-verified or native-runtime-verified. Original source, notices and recipe included.",
  draft:true, prerelease:true, make_latest:"false"
}' > "$work/create-payload.json"
status="$(/usr/bin/curl --disable --silent --show-error --max-time 35 --proto '=https' \
  -H "Authorization: Bearer $GH_TOKEN" -H "Accept: application/vnd.github+json" \
  -H "X-GitHub-Api-Version: 2022-11-28" -H "Content-Type: application/json" \
  --data-binary "@$work/create-payload.json" --output "$work/create-response.json" \
  --write-out '%{http_code}' "https://api.github.com/repos/$repo/releases")" ||
  fail "Draft request transport failed; check remote state before another attempt."
if [ "$status" != 201 ]; then
  message="$(jq -er '.message // "no structured message"' "$work/create-response.json" 2>/dev/null | cut -c1-200)" || message="no structured message"
  fail "GitHub returned HTTP $status for draft creation: $message"
fi
jq -e --arg tag "$tag" --arg target "$target" '
  .tag_name == $tag and .target_commitish == $target and .draft == true and .prerelease == true and
  (.id|type == "number") and (.assets|length == 0)' "$work/create-response.json" >/dev/null ||
  fail "GitHub did not return the expected empty pinned draft."

list_matching_releases created > "$work/draft.json"
release_id="$(jq -er --arg target "$target" '
    if length == 1 and .[0].draft == true and .[0].prerelease == true and
       .[0].target_commitish == $target then .[0].id
    else error("Expected one correctly pinned unpublished draft") end' "$work/draft.json")"
[[ "$release_id" =~ ^[1-9][0-9]*$ ]] || fail "Invalid newly created release ID."
test "$release_id" = "$(jq -er .id "$work/create-response.json")" || fail "Created draft and authenticated listing IDs differ."
list_assets "$release_id" empty > "$work/empty-draft.json"
test "$(jq -er length "$work/empty-draft.json")" = 0 || fail "Expected a newly created empty draft."
note "MPFR draft" "Release ID $release_id (unpublished)."

advance upload-draft-assets
run_gh "Upload exact assets without clobbering any names" release upload "$tag" "${assets[@]}" --repo "$repo"

advance validate-draft-metadata-and-bytes
list_assets "$release_id" after-upload > "$work/assets.json"
test "$(jq -er length "$work/assets.json")" = "${#assets[@]}" ||
  fail "Uploaded asset count differs; draft stays unpublished."
mkdir "$work/draft-bytes"
for file in "${assets[@]}"; do
  name="${file##*/}"
  sum="$(sha "$file")"
  size="$(wc -c < "$file" | tr -d '[:space:]')"
  asset_id="$(jq -er --arg name "$name" --arg sha "sha256:$sum" --argjson size "$size" '
    [.[]|select(.name == $name)] |
    if length == 1 and .[0].state == "uploaded" and .[0].size == $size and .[0].digest == $sha
    then .[0].id else error("Draft metadata mismatch: " + $name) end' "$work/assets.json")"
  [[ "$asset_id" =~ ^[1-9][0-9]*$ ]] || fail "Invalid draft asset ID for $name."
  # Separate authenticated GitHub API and credential-free CDN requests.
  # Neither signed redirect URLs nor request headers go to logs.
  code="$(/usr/bin/curl --disable --silent --show-error --proto '=https' --max-time 120 \
      -H "Authorization: Bearer $GH_TOKEN" -H 'Accept: application/octet-stream' \
      -H 'X-GitHub-Api-Version: 2022-11-28' -D "$work/redirect.headers" \
      -o "$work/draft-bytes/$name" -w '%{http_code}' "https://api.github.com/repos/$repo/releases/assets/$asset_id")" ||
    fail "Authenticated binary draft readback transport failed for $name."
  if [ "$code" = 302 ] || [ "$code" = 307 ]; then
    redirect="$(python3 - "$work/redirect.headers" <<'PY'
import sys
from urllib.parse import urlsplit
from pathlib import Path

locations = [line.split(":", 1)[1].strip() for line in Path(sys.argv[1]).read_text().splitlines()
             if line.lower().startswith("location:")]
if len(locations) != 1:
    sys.exit("Expected exactly one draft asset Location header")
u = urlsplit(locations[0])
if (u.scheme != "https" or u.hostname not in {"release-assets.githubusercontent.com", "objects.githubusercontent.com"}
        or u.username or u.password or u.port is not None):
    sys.exit("Unrecognized GitHub draft asset CDN URL")
print(locations[0])
PY
)"
    /usr/bin/curl --disable -fsS --proto '=https' --max-time 120 "$redirect" -o "$work/draft-bytes/$name" ||
      fail "GitHub CDN draft readback failed for $name."
  elif [ "$code" != 200 ]; then
    fail "GitHub returned HTTP $code for draft asset $name. No publication."
  fi
  cmp -s "$file" "$work/draft-bytes/$name" || fail "Fetched bytes differ for draft asset $name."
  note "MPFR verified draft asset" "$name ($size bytes, SHA-256 $sum)"
done
(cd "$work/draft-bytes" && sha256sum --strict -c SHA256SUMS)
# Refuse any same-tag competing state or asset set changes between upload and
# activation. A draft itself does not create the Git tag.
list_matching_releases recheck > "$work/draft-recheck.json"
jq -e --argjson id "$release_id" --arg target "$target" '
    length == 1 and .[0].id == $id and .[0].draft == true and
    .[0].prerelease == true and .[0].target_commitish == $target
' "$work/draft-recheck.json" >/dev/null || fail "Draft identity changed before publication."
list_assets "$release_id" recheck > "$work/assets-recheck.json"
cmp -s "$work/assets.json" "$work/assets-recheck.json" || fail "Draft assets changed before publication."
verify_tag_absent

advance expose-as-prerelease
run_gh "Publish only the validated exact draft ID" api --method PATCH "repos/$repo/releases/$release_id" \
  -F draft=false -F prerelease=true -f make_latest=false > "$work/published.json"
jq -e --argjson id "$release_id" --arg tag "$tag" --arg target "$target" '
    .id == $id and .tag_name == $tag and .target_commitish == $target and
    .draft == false and .prerelease == true
' "$work/published.json" >/dev/null || fail "GitHub did not confirm exact prerelease identity; inspect publicly before any action."

advance anonymous-public-verification
mkdir "$work/public-bytes"
for file in "${assets[@]}"; do
  name="${file##*/}"
  /usr/bin/curl --disable -fsSL --retry 5 --retry-all-errors --max-time 120 --max-redirs 5 \
    --proto '=https' --proto-redir '=https' "$root/$name" -o "$work/public-bytes/$name" ||
      fail "Anonymous download failed for $name. Inspect the visible release; do not resume publication."
  cmp -s "$file" "$work/public-bytes/$name" || fail "Anonymous public bytes differ for $name."
done
(cd "$work/public-bytes" && sha256sum --strict -c SHA256SUMS)
refs="$(git ls-remote --refs "https://github.com/$repo.git" "refs/tags/$tag")"
test "$refs" = "$target"$'\t'"refs/tags/$tag" || fail "Public tag target differs from exact approved commit."
note "MPFR CI-only prerelease verified" "https://github.com/$repo/releases/tag/$tag"
