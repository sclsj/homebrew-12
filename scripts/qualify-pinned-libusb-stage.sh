#!/bin/bash
# Ephemeral original-stage validation only. Never installs or releases.
set -Eeuo pipefail
umask 077
phase=scoped-job
trap 'printf "::error title=libusb stage qualification::%s failed at line %s\n" "$phase" "$LINENO" >&2' ERR
test "$#" = 1
test "$GITHUB_ACTIONS/$RUNNER_ENVIRONMENT/$GITHUB_REPOSITORY" = true/github-hosted/sclsj/homebrew-12
case "$GITHUB_REF" in
  refs/heads/dot/monterey-libusb-original-stage-proof)
    workflow=monterey-libusb-original-stage-proof.yml
    platform=linux ;;
  refs/heads/dot/monterey-libusb-two-root-mixed-proof)
    workflow=monterey-libusb-two-root-mixed-proof.yml
    platform=mac
    test "$(/usr/bin/uname -m)" = arm64
    test "$(/usr/bin/sw_vers -productVersion | cut -d . -f 1)" = 15 ;;
  refs/heads/dot/monterey-libusb-two-root-candidate-inventory)
    workflow=monterey-libusb-two-root-candidate-inventory.yml
    platform=mac
    test "$(/usr/bin/uname -m)" = arm64
    test "$(/usr/bin/sw_vers -productVersion | cut -d . -f 1)" = 15
    test "$GITHUB_RUN_ID" -gt 49881762912 ;;
  *) exit 1 ;;
esac
test "$GITHUB_WORKFLOW_REF" = "sclsj/homebrew-12/.github/workflows/$workflow@$GITHUB_REF"
test "$GITHUB_WORKFLOW_SHA" = "$GITHUB_SHA"
test "$(/usr/bin/git rev-parse HEAD)" = "$GITHUB_SHA"
[[ "$GITHUB_RUN_ID" =~ ^[1-9][0-9]{0,19}$ && "$GITHUB_RUN_ATTEMPT" =~ ^[1-9][0-9]{0,5}$ ]]
test "$GITHUB_RUN_ID" -gt 49870488151
if [ "$platform" = mac ]; then test "$GITHUB_RUN_ID" -gt 49880854871; fi
work="$RUNNER_TEMP/libusb-original-stage-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT"
repo="$GITHUB_WORKSPACE"
owner=sclsj/homebrew-12
source_run=49869998456
source_head=2eb1ad90c04690238d58b8d321edb93ab192f84a
artifact=17033047788
zip_sha=90fc27c1d1aeabef9c86832930013b963ea4c958eb4639ddd5c10ec4f0bbd8d4
manifest_sha=b9e7d9715da68d31bec55cbc47546aea9eb66d7bbc4094b350f885e02beefff8
bottle_sha=d63de6117f69f07d9228fd5f4570b36cfa19bb1440c9305aaf8fea5be9ef9360
source_recipe_sha=9cd0a424c7c3cde14c3f218d8ee48faf290e7a5447550d73358b8c0372bbfa53
core=a3533922a798949706845bbaf0a03f642ef1f7da
baseline=closed-cohort-49869998456
public_root=https://github.com/sclsj/homebrew-12/releases/download/monterey-arm64-batch-49869998456
hash_stream() {
  if [ "$platform" = mac ]; then /usr/bin/shasum -a 256; else /usr/bin/sha256sum; fi | /usr/bin/cut -d ' ' -f 1
}
sha() { hash_stream < "$1"; }
size() {
  if [ "$platform" = mac ]; then /usr/bin/stat -f '%z' "$1"; else /usr/bin/stat -c '%s' -- "$1"; fi
}
jq() { command jq "$@" 2>/dev/null; }
case "$1" in
cleanup)
  if [[ -d "$work" && ! -L "$work" ]]; then /bin/rm -rf -- "$work"; fi
  exit 0 ;;
retrieve)
  test -n "$GH_TOKEN"
  test ! -e "$work" && test ! -L "$work"
  /bin/mkdir -m 700 "$work"
  phase=exact-producer-and-attempt-api
  # Never send metadata/redirect/log bodies to Actions logs. Exact GETs only.
  gh api --method GET "repos/$owner/actions/runs/$source_run" > "$work/run.json" 2>"$work/acquire.err"
  jq -e --arg h "$source_head" --arg owner "$owner" '
    .id == 49869998456 and .status == "completed" and .conclusion == "success" and
    .path == ".github/workflows/monterey-closed-cohort.yml" and .workflow_id == 456509094 and
    .run_attempt == 1 and .head_sha == $h and .repository.full_name == $owner and .head_repository.full_name == $owner and
    .head_branch == "dot/monterey-cohort-isolated-libusb"
  ' "$work/run.json" >/dev/null
  gh api --method GET "repos/$owner/actions/runs/$source_run/attempts/1/jobs" > "$work/jobs.json" 2>>"$work/acquire.err"
  jq -e '.total_count == 1 and (.jobs | length) == 1 and
    (.jobs[0] | .name == "build" and .status == "completed" and .conclusion == "success" and
     ([.steps[] | select(.conclusion == "success") | .name] as $done |
      [$done[] | select(. == "Build and repour the exact dependency-first cohort" or
                        . == "Package verified bytes and exact internal runtime pins without publishing" or
                        . == "Run actions/upload-artifact@v4")] | length == 3))
  ' "$work/jobs.json" >/dev/null

  phase=exact-unexpired-artifact-api-metadata
  gh api --method GET "repos/$owner/actions/artifacts/$artifact" > "$work/artifact.json" 2>>"$work/acquire.err"
  jq -e --arg d "sha256:$zip_sha" --arg h "$source_head" '
    .id == 17033047788 and .name == "monterey-closed-cohort-evidence" and .expired == false and
    .size_in_bytes == 408398 and .digest == $d and .expires_at == "2027-03-16T18:17:59Z" and
    .workflow_run.id == 49869998456 and .workflow_run.head_sha == $h
  ' "$work/artifact.json" >/dev/null

  phase=authenticated-exact-original-zip-bytes
  (
    ulimit -f 2048
    gh api --method GET "repos/$owner/actions/artifacts/$artifact/zip" > "$work/original.zip"
  ) 2>>"$work/acquire.err"
  test "$(size "$work/original.zip")" = 408398
  test "$(sha "$work/original.zip")" = "$zip_sha"
  exit 0 ;;
qualify)
  test -z "${GH_TOKEN:-}" && test -z "${GITHUB_TOKEN:-}"
  test -d "$work" && test ! -L "$work"
  test "$(size "$work/original.zip")" = 408398
  test "$(sha "$work/original.zip")" = "$zip_sha"
  ;;
*) exit 1;;
esac

phase=independent-anonymous-exact-public-bodies
public_get() {
  /usr/bin/env -i PATH=/usr/bin:/bin /usr/bin/curl -q --silent --show-error --fail \
    --location --max-redirs 2 --proto '=https' --proto-redir '=https' \
    --connect-timeout 10 --max-time 40 --max-filesize "$3" \
    --output "$2" --write-out '%{http_code} %{ssl_verify_result}\n' "$1"
}
test "$(public_get "$public_root/manifest.json" "$work/public-manifest.json" 2048 2>"$work/public.err")" = "200 0"
test "$(public_get "$public_root/libusb-1.0.30.arm64_monterey.bottle.tar.gz" "$work/public-bottle.tar.gz" 200000 2>>"$work/public.err")" = "200 0"
test "$(public_get "https://raw.githubusercontent.com/sclsj/homebrew-core/$core/Formula/lib/libusb.rb" "$work/public-recipe.rb" 4096 2>>"$work/public.err")" = "200 0"
test "$(size "$work/public-manifest.json")" = 728
test "$(sha "$work/public-manifest.json")" = "$manifest_sha"
test "$(size "$work/public-bottle.tar.gz")" = 198618
test "$(sha "$work/public-bottle.tar.gz")" = "$bottle_sha"
test "$(sha "$work/public-recipe.rb")" = "$source_recipe_sha"
jq -e --arg core "$core" --arg recipe "$source_recipe_sha" --arg root "$public_root" --arg bottle "$bottle_sha" '
  .schema == 1 and .target == "arm64_monterey" and .run_id == 49869998456 and .core_revision == $core and
  .release_root_url == $root and (.bottles | keys) == ["libusb"] and
  (.bottles.libusb | .version == "1.0.30" and .sha256 == $bottle and .source_recipe_sha256 == $recipe and
   .dependencies == {} and .filename == "libusb-1.0.30.arm64_monterey.bottle.tar.gz")
' "$work/public-manifest.json" >/dev/null

phase=unchanged-original-cohort-admission-guard
for src in scripts/verified-cohort-staging.py scripts/cache-public-bottles.py scripts/stage-bottles.py; do
  # Frozen code from the reviewed canonical builder, not alternate intake.
  test "$(sha "$repo/$src")" = "$(jq -er --arg s "$src" '.guard_sha256[$s]' "$repo/locks/libusb-original-stage-proof.json")"
done
/usr/bin/python3 "$repo/scripts/verified-cohort-staging.py" \
  --evidence "$repo/evidence/monterey-compatibility.json" --baseline "$baseline" \
  --run-record "$work/run.json" --artifact-record "$work/artifact.json" --archive "$work/original.zip" \
  --artifact-id "$artifact" --artifact-digest "$zip_sha" --workflow-head "$source_head" \
  --output "$work/admission" libusb > "$work/admit.log" 2>&1

phase=unchanged-staging-and-independent-byte-readback
lock="$work/admission/staging-lock.json"
stage="$work/stage"
/usr/bin/python3 "$repo/scripts/stage-bottles.py" prepare "$lock" "$stage" --sources "$work/admission" \
  > "$work/stage.log" 2>&1
/usr/bin/python3 -O "$repo/scripts/stage-bottles.py" verify "$lock" "$stage" >> "$work/stage.log" 2>&1
meta="$(jq -er '.sources[0].bottles.libusb.metadata_sha256' "$lock")"
[[ "$meta" =~ ^[0-9a-f]{64}$ ]]
jq -e --arg core "$core" --arg head "$source_head" --arg zip "$zip_sha" --arg m "$manifest_sha" \
      --arg b "$bottle_sha" --arg meta "$meta" '
  .schema == 1 and .target == "arm64_monterey" and .stage == "reviewed-published-ci-reuse" and
  .official_dependencies == {} and .core_revision == $core and (.sources | length) == 1 and
  (.sources[0] | .directory == "original" and .run_id == 49869998456 and .artifact_id == 17033047788 and
   .workflow_head == $head and .artifact_sha256 == $zip and .release_manifest_sha256 == $m and
   (.bottles | keys) == ["libusb"] and (.bottles.libusb | .version == "1.0.30" and .sha256 == $b and
     .metadata_sha256 == $meta and .dependencies == {}))
' "$lock" >/dev/null
jq -e --arg b "$bottle_sha" --arg meta "$meta" '
   (.bottles|keys) == ["libusb"] and
   (.bottles.libusb | .version == "1.0.30" and .sha256 == $b and .metadata_sha256 == $meta and
    .dependencies == {} and .run_id == 49869998456 and .bytes == 198618 and .blob == ($b + ".tar.gz"))
' "$stage/manifest.json" >/dev/null
cmp -s "$stage/$bottle_sha.tar.gz" "$work/public-bottle.tar.gz"
test "$(sha "$stage/$bottle_sha.json")" = "$meta"
cmp -s "$stage/$bottle_sha.json" "$work/admission/original/libusb--1.0.30.arm64_monterey.bottle.json"

phase=finite-success-proof-only
digest="$(printf 'libusb-original-stage-proof-v1\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n' \
  "$GITHUB_SHA" "$GITHUB_RUN_ID" "$GITHUB_RUN_ATTEMPT" "$zip_sha" "$manifest_sha" "$bottle_sha" \
  "$(sha "$lock")" "$(sha "$stage/manifest.json")" | hash_stream)"
[[ "$digest" =~ ^[0-9a-f]{64}$ ]]
printf 'proof=%s\n' "$digest" >> "$GITHUB_OUTPUT"
