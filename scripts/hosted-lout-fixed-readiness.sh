#!/bin/bash
# The only package/cache bytes are temporary bytes on this one hosted runner.
set -Eeuo pipefail
umask 077
phase=exact-host
trap 'printf "::error title=Lout fixed readiness::%s failed at line %s\n" "$phase" "$LINENO" >&2' ERR
test "$GITHUB_ACTIONS" = true
test "$RUNNER_ENVIRONMENT" = github-hosted
test "$GITHUB_REPOSITORY" = sclsj/homebrew-12
case "${1:-readiness}" in
  readiness)
    test "$#" = 0
    test "$GITHUB_REF" = refs/heads/dot/monterey-fixed-lout-readiness
    ;;
  inventory)
    test "$#" = 1
    test "$GITHUB_REF" = refs/heads/dot/monterey-fixed-lout-inventory-proof
    test "$GITHUB_WORKFLOW_REF" = "sclsj/homebrew-12/.github/workflows/monterey-lout-fixed-inventory-proof.yml@$GITHUB_REF"
    test "$GITHUB_RUN_ID" -gt 49867113275
    ;;
  legacy)
    test "$#" = 1
    test "$GITHUB_REF" = refs/heads/dot/monterey-fixed-lout-legacy-proof
    test "$GITHUB_WORKFLOW_REF" = "sclsj/homebrew-12/.github/workflows/monterey-lout-fixed-legacy-proof.yml@$GITHUB_REF"
    test "$GITHUB_RUN_ID" -gt 49870444672
    if compgen -e | /usr/bin/grep -Fx LOUTLIB >/dev/null; then exit 1; fi
    ;;
  *) exit 1 ;;
esac
test "$(/usr/bin/uname -m)" = arm64
test "$(/usr/bin/sw_vers -productVersion | cut -d . -f 1)" = 15
test "$(/usr/bin/git rev-parse HEAD)" = "$GITHUB_SHA"
test "$GITHUB_RUN_ID" -gt 49864881811
for key in GH_TOKEN GITHUB_TOKEN HOMEBREW_RELOCATE_BUILD_PREFIX HOMEBREW_NO_RELOCATE_BUILD_PREFIX HOMEBREW_FORCE_BOTTLE \
  HOMEBREW_BOTTLE_DOMAIN HOMEBREW_ARTIFACT_DOMAIN HOMEBREW_ARTIFACT_DOMAIN_NO_FALLBACK HOMEBREW_INSTALL_FROM_API \
  HOMEBREW_BUILD_FROM_SOURCE HOMEBREW_NO_SANDBOX HOMEBREW_CURLRC DYLD_INSERT_LIBRARIES DYLD_LIBRARY_PATH \
  DYLD_FALLBACK_LIBRARY_PATH DYLD_FRAMEWORK_PATH DYLD_FALLBACK_FRAMEWORK_PATH \
  HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy; do
  if compgen -e | /usr/bin/grep -Fx "$key" >/dev/null; then
    printf '::error title=Lout fixed readiness::Unexpected protected override name\n' >&2
    exit 1
  fi
done
export PATH="/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin"
export HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_INSTALL_CLEANUP=1 HOMEBREW_NO_INSTALL_FROM_API=1 HOMEBREW_NO_ANALYTICS=1
export HOMEBREW_CURL_PATH=/usr/bin/curl HOMEBREW_GIT_PATH=/usr/bin/git GIT_TERMINAL_PROMPT=0
brew=/opt/homebrew/bin/brew
python=/usr/bin/python3
core=/opt/homebrew/Library/Taps/homebrew/homebrew-core
core_rev=a3533922a798949706845bbaf0a03f642ef1f7da
brew_rev=b8443ca5951c6e793802490f83ebfab3c45aa338
repo="$GITHUB_WORKSPACE"
recipe="$core/Formula/l/lout.rb"
lock="$repo/locks/lout-3.43.5-fixed-readiness-cohort.json"
audit="$repo/scripts/check-lout-fixed-readiness.py"
keg=/opt/homebrew/Cellar/lout/3.43.5
work="$RUNNER_TEMP/lout-fixed-readiness-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT"
test ! -e "$work" && test ! -L "$work"
/bin/mkdir -m 700 "$work" "$work/results"
trap 'rm -rf -- "$work"' EXIT
export HOMEBREW_CACHE="$work/cache"

phase=fixtures-and-exact-no-installed-lout
"$python" "$repo/tests/test-verify-lout-fixed-source.py"
"$python" "$repo/tests/test-check-lout-fixed-readiness.py"
"$python" "$audit" lock --lock "$lock"
test "$("$brew" --prefix)" = /opt/homebrew
test "$("$brew" --cellar)" = /opt/homebrew/Cellar
test ! -e /opt/homebrew/Cellar/lout && test ! -L /opt/homebrew/Cellar/lout
test ! -e /opt/homebrew/opt/lout && test ! -L /opt/homebrew/opt/lout
phase=core-and-modern-brew-pins
/bin/mkdir -p "$core"
if [ ! -e "$core/.git" ]; then /usr/bin/git -C "$core" init -q; fi
remote=https://github.com/sclsj/homebrew-core.git
if /usr/bin/git -C "$core" remote get-url origin >/dev/null 2>&1; then
  /usr/bin/git -C "$core" remote set-url origin "$remote"
else
  /usr/bin/git -C "$core" remote add origin "$remote"
fi
/usr/bin/git -C "$core" fetch --depth=1 origin "$core_rev"
test "$(/usr/bin/git -C "$core" rev-parse FETCH_HEAD)" = "$core_rev"
/usr/bin/git -C "$core" checkout --detach "$core_rev"
test -z "$(/usr/bin/git -C "$core" status --porcelain=v1)"
/usr/bin/git -C /opt/homebrew fetch --depth=1 https://github.com/Homebrew/brew.git refs/tags/7.0.19
test "$(/usr/bin/git -C /opt/homebrew rev-parse FETCH_HEAD)" = "$brew_rev"
/usr/bin/git -C /opt/homebrew checkout --detach "$brew_rev"
"$brew" trust homebrew/core
test "$("$brew" --repository homebrew/core)" = "$core"
test "$("$brew" --prefix)" = /opt/homebrew
test "$("$brew" --cellar)" = /opt/homebrew/Cellar
test -z "$(/usr/bin/git -C "$core" status --porcelain=v1)"
test "$(shasum -a 256 "$recipe" | cut -d ' ' -f 1)" = 465b3fcd1356ba5de22014b3141049f50590cfa7e7600064b0a92a715f41d9af

phase=ordinary-tools-before-source-only-build
HOMEBREW_CACHE="$work/tools" "$brew" install-bundler-gems --add-groups=formula_test,bottle > "$work/tools.log" 2>&1
export HOMEBREW_FAKE_MACOS=12.0 MACOSX_DEPLOYMENT_TARGET=12.0 HOMEBREW_FORMULA_TEST_NETWORK=deny
phase=fresh-reviewed-resolver-and-empty-staging
"$python" "$repo/scripts/resolve-reviewed-cohort.py" --lock "$lock" --core "$core" --core-revision "$core_rev" \
  --metadata-out "$work/results/target-metadata.json" > "$work/results/plan.json"
"$python" "$audit" plan --lock "$lock" --plan "$work/results/plan.json"
"$python" "$repo/scripts/stage-bottles.py" prepare "$lock" "$work/staging" --sources "$work"
phase=exact-upstream-source-and-copying
"$brew" fetch --build-from-source homebrew/core/lout > "$work/source-fetch.log" 2>&1
source_path="$("$brew" --cache --build-from-source homebrew/core/lout)"
source_path="$("$python" -c 'import pathlib,sys; print(pathlib.Path(sys.argv[1]).resolve(strict=True))' "$source_path")"
[[ "$source_path" == "$HOMEBREW_CACHE"/downloads/* ]]
"$python" "$repo/scripts/verify-lout-fixed-source.py" --source "$source_path" --core "$core" > "$work/source-before.json"
"$brew" list --formula --versions | LC_ALL=C sort > "$work/before.txt"

phase=fresh-standard-source-build-native-test-audits-and-exact-local-repour
# Normal Brew source/test sandboxes stay in place; the verified fresh source
# cache is now the only usable source, with no external fallback via proxies.
export HTTP_PROXY=http://127.0.0.1:9 HTTPS_PROXY=http://127.0.0.1:9 ALL_PROXY=http://127.0.0.1:9
export http_proxy="$HTTP_PROXY" https_proxy="$HTTPS_PROXY" all_proxy="$ALL_PROXY"
unset NO_PROXY no_proxy
"$python" "$repo/scripts/execute-batch.py" "$work/results/plan.json" "$work/staging" "$lock" "$work/results" > "$work/execute.log" 2>&1

phase=original-fixed-metadata-readiness-only
"$python" "$repo/scripts/verify-lout-fixed-source.py" --source "$source_path" --core "$core" > "$work/source-after.json"
cmp -s "$work/source-before.json" "$work/source-after.json"
test "$(shasum -a 256 "$recipe" | cut -d ' ' -f 1)" = 465b3fcd1356ba5de22014b3141049f50590cfa7e7600064b0a92a715f41d9af
test "$(/usr/bin/git -C "$core" rev-parse HEAD)" = "$core_rev"
test "$(/usr/bin/git -C /opt/homebrew rev-parse HEAD)" = "$brew_rev"
test -z "$(/usr/bin/git -C "$core" status --porcelain=v1)"
test "$("$brew" --prefix)" = /opt/homebrew
test "$("$brew" --cellar)" = /opt/homebrew/Cellar
"$brew" list --formula --versions | LC_ALL=C sort > "$work/after.txt"
test "$(grep -Fxc 'lout 3.43.5' "$work/after.txt")" = 1
diff -u "$work/before.txt" <(grep -vxF 'lout 3.43.5' "$work/after.txt") > "$work/collateral.diff"
"$python" "$audit" outcome --lock "$lock" --results "$work/results" --receipt "$keg/INSTALL_RECEIPT.json" > "$work/readiness.json"
state="$(jq -er .status "$work/readiness.json")"
archive="$(jq -er .archive_sha256 "$work/readiness.json")"
metadata="$(jq -er .metadata_sha256 "$work/readiness.json")"
[[ "$state" =~ ^(fixed-standard|relocatable-not-fixed|unexpected-cellar-not-admitted)$ ]]
[[ "$archive" =~ ^[0-9a-f]{64}$ && "$metadata" =~ ^[0-9a-f]{64}$ ]]
if [[ "$state" != fixed-standard ]]; then
  printf '::error title=Lout fixed readiness::%s\n' "$state" >&2
  exit 1
fi
printf 'state=%s\narchive=%s\nmetadata=%s\n' "$state" "$archive" "$metadata" >> "$GITHUB_OUTPUT"
if [[ "${1:-readiness}" == inventory ]]; then
  phase=independent-fresh-fixed-archive-inventory-only
  "$python" "$repo/scripts/check-lout-fresh-fixed-inventory.py" --work "$work" --source "$source_path" > "$work/inventory.json"
  shape="$(jq -er .state "$work/inventory.json")"
  pin="$(jq -er .path_type_mode_sha256 "$work/inventory.json")"
  [[ "$shape" =~ ^(measured-family-review-required|unclassified-family-review-required)$ && "$pin" =~ ^[a-f0-9]{64}$ ]]
  counts="$(jq -er '.counts|[."core-bin",."brew-record",."upstream-top",.library,.documentation,.manual,.unclassified]|join("-")' "$work/inventory.json")"
  [[ "$counts" =~ ^[0-9]{1,4}(-[0-9]{1,4}){6}$ ]]
  printf 'inventory=%s\nlayout=%s\ncounts=%s\n' "$shape" "$pin" "$counts" >> "$GITHUB_OUTPUT"
  subtypes="$(jq -er '.unknown_subtype_counts|[."upstream-helper-arm64",."named-helper-bad-header",."flat-primary-man-exact",."flat-helper-man-exact",."flat-named-man-different",."other-unclassified"]|join("-")' "$work/inventory.json")"
  relation="$(jq -er .prior_layout_relation "$work/inventory.json")"
  [[ "$subtypes" =~ ^[0-9]{1,4}(-[0-9]{1,4}){5}$ ]]
  [[ "$relation" =~ ^(same-observed-layout|fresh-layout-different)$ ]]
  printf 'subtypes=%s\nrelation=%s\n' "$subtypes" "$relation" >> "$GITHUB_OUTPUT"
  printf '\n### Fresh fixed Lout archive inventory only\n\n' >> "$GITHUB_STEP_SUMMARY"
  cat "$work/inventory.json" >> "$GITHUB_STEP_SUMMARY"
fi
if [[ "${1:-readiness}" == legacy ]]; then
  phase=legacy-branch-fresh-strict-inventory
  "$python" "$repo/scripts/check-lout-fresh-fixed-inventory.py" --legacy --work "$work" --source "$source_path" > "$work/inventory.json"
  /bin/bash "$repo/scripts/hosted-lout-fixed-legacy-proof.sh" "$work" "$source_path"
fi
