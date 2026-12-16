#!/bin/bash
# Unchanged batch consumes only a same-job strictly admitted libusb. No export.
set -Eeuo pipefail
umask 077
phase=scope
trap 'printf "::error title=libusb mixed modern proof::%s failed at line %s\n" "$phase" "$LINENO" >&2' ERR
test "$GITHUB_ACTIONS/$RUNNER_ENVIRONMENT/$GITHUB_REPOSITORY" = true/github-hosted/sclsj/homebrew-12
workflow=monterey-libusb-two-root-mixed-proof.yml
case "$GITHUB_REF" in
  refs/heads/dot/monterey-libusb-two-root-mixed-proof) ;;
  refs/heads/dot/monterey-libusb-two-root-candidate-inventory)
    workflow=monterey-libusb-two-root-candidate-inventory.yml
    test "$GITHUB_RUN_ID" -gt 49881762912 ;;
  *) exit 1 ;;
esac
test "$GITHUB_WORKFLOW_REF" = "sclsj/homebrew-12/.github/workflows/$workflow@$GITHUB_REF"
test "$GITHUB_WORKFLOW_SHA" = "$GITHUB_SHA"
test "$GITHUB_RUN_ID" -gt 49880854871
test "$(git rev-parse HEAD)" = "$GITHUB_SHA"
test "$(uname -m)" = arm64 && test "$(sw_vers -productVersion | cut -d . -f 1)" = 15
if compgen -e | grep -Eq '^(GH_TOKEN|GITHUB_TOKEN|HOMEBREW_NO_SANDBOX|HOMEBREW_FORMULA_(TEST|BUILD)_NETWORK|HOMEBREW_(FORCE_BOTTLE|BUILD_FROM_SOURCE|RELOCATE_BUILD_PREFIX|NO_RELOCATE_BUILD_PREFIX|BOTTLE_DOMAIN|ARTIFACT_DOMAIN.*|INSTALL_FROM_API|CURLRC)|HTTP_PROXY|HTTPS_PROXY|ALL_PROXY|http_proxy|https_proxy|all_proxy|DYLD_.*)$'; then
    printf '::error title=libusb mixed modern proof::protected-input-override\n' >&2
    exit 1
fi
[[ "$STAGE_PROOF" =~ ^[0-9a-f]{64}$ ]]
work="$RUNNER_TEMP/libusb-original-stage-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT"
test -d "$work/stage" && test ! -L "$work/stage"
lock="$work/admission/staging-lock.json"
test -f "$lock" && test ! -L "$lock"
stage="$work/stage"
repo="$GITHUB_WORKSPACE"
python=/usr/bin/python3
brew=/opt/homebrew/bin/brew
core=/opt/homebrew/Library/Taps/homebrew/homebrew-core
core_rev=a3533922a798949706845bbaf0a03f642ef1f7da
brew_rev=b8443ca5951c6e793802490f83ebfab3c45aa338
checker="$repo/scripts/check-libusb-two-root-mixed-proof.py"
sha() { /usr/bin/shasum -a 256 "$1" | cut -d ' ' -f 1; }
orig_lock_sha="$(sha "$lock")"
orig_stage_sha="$(sha "$stage/manifest.json")"
# Require the exact proof emitted by the previous closed guard in this job.
stage_check="$(printf 'libusb-original-stage-proof-v1\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n' \
  "$GITHUB_SHA" "$GITHUB_RUN_ID" "$GITHUB_RUN_ATTEMPT" \
  90fc27c1d1aeabef9c86832930013b963ea4c958eb4639ddd5c10ec4f0bbd8d4 \
  b9e7d9715da68d31bec55cbc47546aea9eb66d7bbc4094b350f885e02beefff8 \
  d63de6117f69f07d9228fd5f4570b36cfa19bb1440c9305aaf8fea5be9ef9360 "$orig_lock_sha" "$orig_stage_sha" \
  | /usr/bin/shasum -a 256 | cut -d ' ' -f 1)"
test "$stage_check" = "$STAGE_PROOF"
"$python" -O "$repo/scripts/stage-bottles.py" verify "$lock" "$stage" > "$work/prebuild-stage.log" 2>&1

phase=same-pinned-stock-brew-and-core
mkdir -m 700 "$work/results" "$work/build-cache" "$work/tool-cache"
export PATH=/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin
export HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_INSTALL_FROM_API=1 HOMEBREW_NO_ANALYTICS=1 HOMEBREW_NO_INSTALL_CLEANUP=1
export HOMEBREW_CURL_PATH=/usr/bin/curl HOMEBREW_GIT_PATH=/usr/bin/git GIT_TERMINAL_PROMPT=0
test "$("$brew" --prefix)" = /opt/homebrew && test "$("$brew" --cellar)" = /opt/homebrew/Cellar
mkdir -p "$core"
if [ ! -e "$core/.git" ]; then git -C "$core" init -q; fi
if git -C "$core" remote get-url origin >/dev/null 2>&1; then
  git -C "$core" remote set-url origin https://github.com/sclsj/homebrew-core.git
else
  git -C "$core" remote add origin https://github.com/sclsj/homebrew-core.git
fi
git -C "$core" fetch --depth=1 origin "$core_rev" > "$work/core-checkout.log" 2>&1
test "$(git -C "$core" rev-parse FETCH_HEAD)" = "$core_rev"
git -C "$core" checkout --detach "$core_rev" >> "$work/core-checkout.log" 2>&1
git -C /opt/homebrew fetch --depth=1 https://github.com/Homebrew/brew.git refs/tags/7.0.19 > "$work/brew-checkout.log" 2>&1
test "$(git -C /opt/homebrew rev-parse FETCH_HEAD)" = "$brew_rev"
git -C /opt/homebrew checkout --detach "$brew_rev" >> "$work/brew-checkout.log" 2>&1
HOMEBREW_CACHE="$work/tool-cache" "$brew" trust homebrew/core > "$work/brew-trust.log" 2>&1
HOMEBREW_CACHE="$work/tool-cache" "$brew" install-bundler-gems --add-groups=formula_test,bottle > "$work/brew-gems.log" 2>&1
pins() {
  test "$(git -C /opt/homebrew rev-parse HEAD)" = "$brew_rev"
  git -C /opt/homebrew diff --quiet "$brew_rev"
  test "$(git -C "$core" rev-parse HEAD)" = "$core_rev"
  test -z "$(git -C "$core" status --porcelain=v1)"
  test "$("$brew" --repository homebrew/core)" = "$core"
  test "$("$brew" --prefix)" = /opt/homebrew && test "$("$brew" --cellar)" = /opt/homebrew/Cellar
}
pins
export HOMEBREW_CACHE="$(cd "$work/build-cache" && pwd -P)"
export HOMEBREW_FAKE_MACOS=12.0 MACOSX_DEPLOYMENT_TARGET=12.0
export HOMEBREW_FORMULA_BUILD_NETWORK=deny HOMEBREW_FORMULA_TEST_NETWORK=deny
phase=stock-live-resolver-with-exact-two-root-and-no-host-tool-authorization
"$python" "$repo/scripts/resolve-batch.py" --lock "$lock" --core-revision "$core_rev" \
  --metadata-out "$work/results/target-metadata.json" --allow-build dfu-programmer --allow-build exodriver \
  dfu-programmer exodriver > "$work/results/plan.json" 2>"$work/resolve.log"
"$python" "$checker" plan --lock "$lock" --core "$core" --plan "$work/results/plan.json"
# Match the existing closed-cohort isolation against ambient gettext leakage.
if test -d /opt/homebrew/Cellar/gettext; then
  "$brew" unlink gettext > "$work/ambient-gettext.log" 2>&1
fi
for f in /opt/homebrew/include/libintl.h /opt/homebrew/lib/libintl*.dylib; do
  test ! -e "$f"
done
"$brew" list --formula --versions | LC_ALL=C sort > "$work/before-formulas.txt"

phase=stock-named-source-fetch-exact-archive-and-original-notice
for n in dfu-programmer exodriver; do
  "$brew" fetch --build-from-source "homebrew/core/$n" > "$work/source-$n.log" 2>&1
  path="$("$brew" --cache --build-from-source "homebrew/core/$n")"
  "$python" "$checker" source --formula "$n" --source "$path" --cache "$HOMEBREW_CACHE" > "$work/source-$n-before.json"
done
phase=unchanged-strict-batch-source-tests-original-libusb-and-dependent-repours
# Source bytes already verified. The stock Brew build/test network guard stays
# active; proxy sink limits ordinary child transfers. No nested sandbox.
export HTTP_PROXY=http://127.0.0.1:9 HTTPS_PROXY=http://127.0.0.1:9 ALL_PROXY=http://127.0.0.1:9
export http_proxy="$HTTP_PROXY" https_proxy="$HTTPS_PROXY" all_proxy="$ALL_PROXY"
unset NO_PROXY no_proxy
"$python" "$repo/scripts/execute-batch.py" "$work/results/plan.json" "$stage" "$lock" "$work/results" \
  > "$work/execute.log" 2>&1
phase=independent-postflight-no-retention
pins
"$python" "$checker" plan --lock "$lock" --core "$core" --plan "$work/results/plan.json"
test "$(sha "$lock")" = "$orig_lock_sha"
test "$(sha "$stage/manifest.json")" = "$orig_stage_sha"
"$python" -O "$repo/scripts/stage-bottles.py" verify "$lock" "$stage" > "$work/postbuild-stage.log" 2>&1
for n in dfu-programmer exodriver; do
  path="$("$brew" --cache --build-from-source "homebrew/core/$n")"
  "$python" "$checker" source --formula "$n" --source "$path" --cache "$HOMEBREW_CACHE" > "$work/source-$n-after.json"
  cmp -s "$work/source-$n-before.json" "$work/source-$n-after.json"
done
"$brew" list --formula --versions | LC_ALL=C sort > "$work/after-formulas.txt"
grep -Ev '^(libusb|dfu-programmer|exodriver) ' "$work/before-formulas.txt" > "$work/unrelated-before.txt"
grep -Ev '^(libusb|dfu-programmer|exodriver) ' "$work/after-formulas.txt" > "$work/unrelated-after.txt"
cmp -s "$work/unrelated-before.txt" "$work/unrelated-after.txt"
"$python" "$checker" outcome --results "$work/results" > "$work/mixed-proof.json"
proof="$(printf 'libusb-two-root-modern-mixed-proof-v1\n%s\n%s\n%s\n%s\n%s\n' \
  "$GITHUB_SHA" "$GITHUB_RUN_ID" "$GITHUB_RUN_ATTEMPT" "$STAGE_PROOF" "$(sha "$work/mixed-proof.json")" |
  /usr/bin/shasum -a 256 | cut -d ' ' -f 1)"
[[ "$proof" =~ ^[a-f0-9]{64}$ ]]
printf 'proof=%s\n' "$proof" >> "$GITHUB_OUTPUT"

if [ "$workflow" = monterey-libusb-two-root-candidate-inventory.yml ]; then
  phase=first-candidate-inventory-privacy-no-retention
  "$python" "$repo/tests/test-libusb-two-root-candidate-inventory.py" -v
  "$python" "$repo/scripts/check-libusb-two-root-candidate-inventory.py" --work "$work" --cache "$HOMEBREW_CACHE" \
    --core "$core" > "$work/private-inventory.json"
  summary="$(jq -er '[.decision,.dfu,.exo]|join(" ")' "$work/private-inventory.json")"
  read -r decision dfu exo <<< "$summary"
  [[ "$decision" =~ ^(reviewed|refused)$ && "$dfu" =~ ^[0-7]{5}$ && "$exo" =~ ^[0-7]{5}$ ]]
  digest="$(sha "$work/private-inventory.json")"
  [[ "$digest" =~ ^[a-f0-9]{64}$ ]]
  printf 'decision=%s\ndfu=%s\nexo=%s\ninventory=%s\n' "$decision" "$dfu" "$exo" "$digest" >> "$GITHUB_OUTPUT"
fi
