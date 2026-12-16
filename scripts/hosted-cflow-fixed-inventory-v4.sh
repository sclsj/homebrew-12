#!/bin/bash
# The only package/cache bytes are temporary bytes on this one hosted runner.
set -Eeuo pipefail
umask 077
phase=60 # exact-host
trap 'exit "$phase"' ERR
test "$GITHUB_ACTIONS" = true
test "$RUNNER_ENVIRONMENT" = github-hosted
test "$GITHUB_REPOSITORY" = sclsj/homebrew-12
test "$GITHUB_REF" = refs/heads/dot/monterey-fixed-cflow-inventory-v4
test "$(/usr/bin/uname -m)" = arm64
test "$(/usr/bin/sw_vers -productVersion | cut -d . -f 1)" = 15
test "$(/usr/bin/git rev-parse HEAD)" = "$GITHUB_SHA"
[[ "$GITHUB_RUN_ID" =~ ^[1-9][0-9]{5,}$ && "$GITHUB_RUN_ATTEMPT" =~ ^[1-9][0-9]*$ ]]
test "$GITHUB_EVENT_NAME" = push
test -z "${GITHUB_OUTPUT+x}${GITHUB_ENV+x}${GITHUB_PATH+x}${GITHUB_STATE+x}${GITHUB_STEP_SUMMARY+x}"
test "$GITHUB_WORKSPACE" = "$(pwd -P)"
test -z "$(git status --porcelain=v1)"
for key in GH_TOKEN GITHUB_TOKEN HOMEBREW_RELOCATE_BUILD_PREFIX HOMEBREW_NO_RELOCATE_BUILD_PREFIX HOMEBREW_FORCE_BOTTLE \
  HOMEBREW_BOTTLE_DOMAIN HOMEBREW_ARTIFACT_DOMAIN HOMEBREW_ARTIFACT_DOMAIN_NO_FALLBACK HOMEBREW_INSTALL_FROM_API \
  HOMEBREW_BUILD_FROM_SOURCE HOMEBREW_NO_SANDBOX HOMEBREW_CURLRC DYLD_INSERT_LIBRARIES DYLD_LIBRARY_PATH \
  DYLD_FALLBACK_LIBRARY_PATH DYLD_FRAMEWORK_PATH DYLD_FALLBACK_FRAMEWORK_PATH \
  HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy; do
  if compgen -e | /usr/bin/grep -Fx "$key" >/dev/null; then
    exit "$phase"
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
recipe="$core/Formula/c/cflow.rb"
lock="$repo/locks/cflow-1.8-fixed-readiness-cohort.json"
audit="$repo/scripts/check-cflow-fixed-readiness.py"
keg=/opt/homebrew/Cellar/cflow/1.8
test "$RUNNER_TEMP" = "$(cd "$RUNNER_TEMP" && pwd -P)"
work="$RUNNER_TEMP/cflow-fixed-readiness-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT"
test ! -e "$work"
test ! -L "$work"
/bin/mkdir -m 700 "$work" "$work/results"
trap '/bin/rm -rf -- "$work"' EXIT
export HOMEBREW_CACHE="$work/cache"
export PYTHONDONTWRITEBYTECODE=1

phase=61 # fixtures-and-exact-no-installed-cflow
"$python" "$repo/tests/test-verify-cflow-fixed-source.py"
"$python" "$repo/tests/test-check-cflow-fixed-readiness.py"
"$python" "$audit" lock --lock "$lock"
test "$("$brew" --prefix)" = /opt/homebrew
test "$("$brew" --cellar)" = /opt/homebrew/Cellar
test ! -e /opt/homebrew/Cellar/cflow && test ! -L /opt/homebrew/Cellar/cflow
test ! -e /opt/homebrew/opt/cflow && test ! -L /opt/homebrew/opt/cflow
phase=62 # core-and-modern-brew-pins
/bin/mkdir -p "$core"
if [ ! -e "$core/.git" ]; then /usr/bin/git -C "$core" init -q; fi
remote=https://github.com/Homebrew/homebrew-core.git
if /usr/bin/git -C "$core" remote get-url origin >/dev/null 2>&1; then
  test "$(/usr/bin/git -C "$core" remote get-url origin)" = "$remote" || \
    test "$(/usr/bin/git -C "$core" remote get-url origin)" = "${remote%.git}"
else
  /usr/bin/git -C "$core" remote add origin "$remote"
fi
/usr/bin/git -C "$core" fetch --depth=1 "$remote" "$core_rev"
test "$(/usr/bin/git -C "$core" rev-parse FETCH_HEAD)" = "$core_rev"
/usr/bin/git -C "$core" checkout --detach "$core_rev"
test -z "$(/usr/bin/git -C "$core" status --porcelain=v1)"
/usr/bin/git -C /opt/homebrew fetch --depth=1 https://github.com/Homebrew/brew.git refs/tags/7.0.19
test "$(/usr/bin/git -C /opt/homebrew rev-parse FETCH_HEAD)" = "$brew_rev"
/usr/bin/git -C /opt/homebrew checkout --detach "$brew_rev"
test "$("$brew" --repository homebrew/core)" = "$core"
test "$("$brew" --prefix)" = /opt/homebrew
test "$("$brew" --cellar)" = /opt/homebrew/Cellar
test -z "$(/usr/bin/git -C "$core" status --porcelain=v1)"
test "$(shasum -a 256 "$recipe" | cut -d ' ' -f 1)" = 6e5cb2b64b6c95b082d253e5e4c753c68052243ed5bd456ae280ea2c8c484104

phase=63 # ordinary-tools-before-source-only-build
HOMEBREW_CACHE="$work/tools" "$brew" install-bundler-gems --add-groups=formula_test,bottle > "$work/tools.log" 2>&1
export HOMEBREW_FAKE_MACOS=12.0 MACOSX_DEPLOYMENT_TARGET=12.0 HOMEBREW_FORMULA_TEST_NETWORK=deny
phase=64 # canonical-fresh-reviewed-resolver-and-empty-staging
for pin in \
  "513f8d0e60bbec2e9f423d25f35c4f7b87157706 scripts/execute-batch.py" \
  "1ae2421b7ac0aca159ca844a5afc50865de53fd4 scripts/resolve-reviewed-cohort.py" \
  "c74c20ba2bdbb22ee1ea1cb08bfb84398624c0c3 scripts/stage-bottles.py"; do
  test "$(/usr/bin/git hash-object "${pin#* }")" = "${pin%% *}"
done
"$python" "$repo/scripts/resolve-reviewed-cohort.py" --lock "$lock" --core "$core" --core-revision "$core_rev" \
  --metadata-out "$work/results/target-metadata.json" > "$work/results/plan.json"
"$python" "$audit" plan --lock "$lock" --plan "$work/results/plan.json"
"$python" "$repo/scripts/stage-bottles.py" prepare "$lock" "$work/staging" --sources "$work"
phase=65 # existing-ambient-gettext-isolation
jq -e 'all(.jobs[]; .name != "gettext" and
  ((.dependencies + .host_tools) | index("gettext") == null))' "$work/results/plan.json" > "$work/gettext-graph.log"
if test -d /opt/homebrew/Cellar/gettext; then
  "$brew" unlink gettext > "$work/gettext-unlink.log" 2>&1
fi

phase=66 # exact-upstream-source-and-gpl-gfdl
"$brew" fetch --build-from-source homebrew/core/cflow > "$work/source-fetch.log" 2>&1
source_path="$("$brew" --cache --build-from-source homebrew/core/cflow)"
source_path="$("$python" -c 'import pathlib,sys; print(pathlib.Path(sys.argv[1]).resolve(strict=True))' "$source_path")"
[[ "$source_path" == "$HOMEBREW_CACHE"/downloads/* ]]
"$python" "$repo/scripts/verify-cflow-fixed-source.py" --source "$source_path" --core "$core" > "$work/source-before.json"
"$brew" list --formula --versions | LC_ALL=C sort > "$work/before.txt"

phase=67 # fresh-standard-source-build-native-test-audits-and-exact-local-repour
# Normal Brew source/test sandboxes stay in place; the verified fresh source
# cache is now the only usable source, with no external fallback via proxies.
export HTTP_PROXY=http://127.0.0.1:9 HTTPS_PROXY=http://127.0.0.1:9 ALL_PROXY=http://127.0.0.1:9
export http_proxy="$HTTP_PROXY" https_proxy="$HTTPS_PROXY" all_proxy="$ALL_PROXY"
unset NO_PROXY no_proxy
"$python" "$repo/scripts/execute-batch.py" "$work/results/plan.json" "$work/staging" "$lock" "$work/results" > "$work/execute.log" 2>&1

phase=68 # original-fixed-metadata-readiness-only
"$python" "$repo/scripts/verify-cflow-fixed-source.py" --source "$source_path" --core "$core" > "$work/source-after.json"
cmp -s "$work/source-before.json" "$work/source-after.json"
test "$(shasum -a 256 "$recipe" | cut -d ' ' -f 1)" = 6e5cb2b64b6c95b082d253e5e4c753c68052243ed5bd456ae280ea2c8c484104
test "$(/usr/bin/git -C "$core" rev-parse HEAD)" = "$core_rev"
test "$(/usr/bin/git -C /opt/homebrew rev-parse HEAD)" = "$brew_rev"
test -z "$(/usr/bin/git -C "$core" status --porcelain=v1)"
test "$("$brew" --prefix)" = /opt/homebrew
test "$("$brew" --cellar)" = /opt/homebrew/Cellar
"$brew" list --formula --versions | LC_ALL=C sort > "$work/after.txt"
test "$(grep -Fxc 'cflow 1.8' "$work/after.txt")" = 1
diff -u "$work/before.txt" <(grep -vxF 'cflow 1.8' "$work/after.txt") > "$work/collateral.diff"
"$python" "$audit" outcome --lock "$lock" --results "$work/results" --receipt "$keg/INSTALL_RECEIPT.json" > "$work/readiness.json"
state="$(jq -er .status "$work/readiness.json")"
archive="$(jq -er .archive_sha256 "$work/readiness.json")"
metadata="$(jq -er .metadata_sha256 "$work/readiness.json")"
[[ "$state" =~ ^(fixed-standard|relocatable-not-fixed|unexpected-cellar-not-admitted)$ ]]
[[ "$archive" =~ ^[0-9a-f]{64}$ && "$metadata" =~ ^[0-9a-f]{64}$ ]]
[[ "$state" == fixed-standard ]]

phase=70 # after all original v2 gates, before its unchanged scratch cleanup
inventory_status=0
"$python" -I -B "$repo/scripts/classify-cflow-fresh-inventory-v4.py" --source "$source_path" --core "$core" \
  --results "$work/results" --receipt "$keg/INSTALL_RECEIPT.json" > "$work/fresh-inventory.json" || inventory_status=$?
projection=0
"$python" -I -B "$repo/scripts/cflow-inventory-v4-telemetry.py" --project-inventory \
  "$work/fresh-inventory.json" "$inventory_status" || projection=$?
if [[ "$projection" != 0 ]]; then
  [[ "$projection" =~ ^(7[0-9]|8[01])$ ]] || projection=70
  exit "$projection"
fi

phase=69 # cleanup
/bin/rm -rf -- "$work"
test ! -e "$work"
test ! -L "$work"
trap - EXIT
