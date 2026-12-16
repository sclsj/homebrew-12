#!/bin/bash
# Fresh ephemeral build invoked only after the same hosted Mac's exact replay.
set -Eeuo pipefail
umask 077
phase=exact-host
trap 'printf "::error title=QBE fresh build proof::%s failed at line %s\n" "$phase" "$LINENO" >&2' ERR
test "$#" -eq 3
test "$GITHUB_ACTIONS/$RUNNER_ENVIRONMENT/$GITHUB_REPOSITORY" = true/github-hosted/sclsj/homebrew-12
inventory=()
case "$3" in
  --build-proof) test "$GITHUB_REF" = refs/heads/dot/qbe-fresh-reviewed-source-build-proof ;;
  --inventory-proof)
    test "$GITHUB_REF" = refs/heads/dot/qbe-fresh-receipt-schema-diagnostic
    test "$GITHUB_RUN_ID" -gt 49876984625
    inventory=(--inventory-proof) ;;
  *) exit 1 ;;
esac
test "$GITHUB_RUN_ID" -gt 49867847478
test "$1" = "$RUNNER_TEMP/qbe-hosted-source-replay-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT"
test "$HOMEBREW_CACHE" = "$(cd "$1/cache" && pwd -P)"
test "$(uname -m)" = arm64 && test "$(sw_vers -productVersion | cut -d . -f 1)" = 15
test "$(git rev-parse HEAD)" = "$GITHUB_SHA"
work="$1"
expected="$2"
repo="$GITHUB_WORKSPACE"
brew=/opt/homebrew/bin/brew
python=/usr/bin/python3
core=/opt/homebrew/Library/Taps/homebrew/homebrew-core
core_rev=a3533922a798949706845bbaf0a03f642ef1f7da
brew_rev=b8443ca5951c6e793802490f83ebfab3c45aa338
recipe="$core/Formula/q/qbe.rb"
source_lock="$repo/locks/qbe-1.3-reviewed-stable-source-replay.json"
lock="$repo/locks/qbe-1.3-fresh-source-build-cohort.json"
replay="$repo/scripts/reviewed-stable-source-replay.py"
verify="$repo/scripts/check-qbe-fresh-source-build-proof.py"
receipt=/opt/homebrew/Cellar/qbe/1.3/INSTALL_RECEIPT.json
sandbox='(version 1) (allow default) (deny network*)'
SCOPE=(--scope qbe --build-proof --recipe "$recipe" --lock "$source_lock" --cache "$HOMEBREW_CACHE")
"$python" "$repo/tests/test-check-qbe-fresh-source-build-proof.py" -v
"$python" "$verify" lock --lock "$lock"
test ! -e /opt/homebrew/Cellar/qbe && test ! -L /opt/homebrew/Cellar/qbe
test ! -e /opt/homebrew/opt/qbe && test ! -L /opt/homebrew/opt/qbe
pins() {
  test "$(git -C "$core" rev-parse HEAD)" = "$core_rev"
  test -z "$(git -C "$core" status --porcelain=v1)"
  test "$(git -C /opt/homebrew rev-parse HEAD)" = "$brew_rev"
  test -z "$(git -C /opt/homebrew status --porcelain=v1 --untracked-files=no)"
  test "$("$brew" --repository homebrew/core)" = "$core"
  test "$("$brew" --prefix)" = /opt/homebrew && test "$("$brew" --cellar)" = /opt/homebrew/Cellar
}
pins
phase=bootstrap-tools-in-separate-cache
(
  unset HOMEBREW_FAKE_MACOS MACOSX_DEPLOYMENT_TARGET
  HOMEBREW_CACHE="$work/tooling" "$brew" install-bundler-gems --add-groups=formula_test,bottle
) > "$work/tooling.log" 2>&1
pins
phase=unchanged-resolver-and-empty-staging
mkdir -m 700 "$work/results" "$work/empty-staging-input"
"$python" "$repo/scripts/resolve-reviewed-cohort.py" --lock "$lock" --core "$core" --core-revision "$core_rev" \
  --metadata-out "$work/results/target-metadata.json" > "$work/results/plan.json"
"$python" "$verify" plan --lock "$lock" --plan "$work/results/plan.json"
"$python" "$repo/scripts/stage-bottles.py" prepare "$lock" "$work/staging" --sources "$work/empty-staging-input"
"$brew" list --formula --versions | LC_ALL=C sort > "$work/before.txt"

confirm_cache() {
  local selected
  selected="$(/usr/bin/sandbox-exec -p "$sandbox" "$brew" --cache --build-from-source homebrew/core/qbe)"
  test "$selected" = "$expected"
  "$python" "$replay" before "${SCOPE[@]}" ${inventory[@]+"${inventory[@]}"} --brew-path "$selected"
}
phase=denied-network-verify-source-before-build
confirm_cache > "$work/pre-build-source.json"
cmp -s "$work/pre-verified.json" "$work/pre-build-source.json"

phase=strict-fresh-build-ordinary-local-repour-linkage-and-original-tests
# Pinned QBE denies network. Use native Brew network denial for build/test
# and a transfer proxy sink. Do not nest Brew's native sandboxes.
export HOMEBREW_FORMULA_BUILD_NETWORK=deny HOMEBREW_FORMULA_TEST_NETWORK=deny
export HTTP_PROXY=http://127.0.0.1:9 HTTPS_PROXY=http://127.0.0.1:9 ALL_PROXY=http://127.0.0.1:9
export http_proxy="$HTTP_PROXY" https_proxy="$HTTPS_PROXY" all_proxy="$ALL_PROXY"
unset NO_PROXY no_proxy
"$python" "$repo/scripts/execute-batch.py" "$work/results/plan.json" "$work/staging" "$lock" "$work/results" \
  > "$work/execute.log" 2>&1

phase=denied-network-reverify-exact-source-after-build
confirm_cache > "$work/post-build-source.json"
cmp -s "$work/pre-build-source.json" "$work/post-build-source.json"
pins
"$brew" list --formula --versions | LC_ALL=C sort > "$work/after.txt"
test "$(grep -Fxc 'qbe 1.3' "$work/after.txt")" = 1
diff -u "$work/before.txt" <(grep -vxF 'qbe 1.3' "$work/after.txt") > "$work/collateral.diff"
phase=proof-only-original-ephemeral-bottle-and-modern-repour-hashes
"$python" "$verify" outcome --lock "$lock" --results "$work/results" --receipt "$receipt" \
  --work "$work" --cache "$HOMEBREW_CACHE" --recipe "$recipe" --source-lock "$source_lock" ${inventory[@]+"${inventory[@]}"} > "$work/fresh-proof.json"
digest="$(shasum -a 256 "$work/fresh-proof.json" | cut -d ' ' -f 1)"
[[ "$digest" =~ ^[0-9a-f]{64}$ ]]
printf 'digest=%s\n' "$digest" >> "$GITHUB_OUTPUT"

if [ "$3" = --inventory-proof ]; then
  phase=exact-bottle-content-review-no-retention
  "$python" "$repo/tests/test-check-qbe-retention-inventory.py" -v
  "$python" "$repo/scripts/hosted-qbe-bottle-content-review.py" \
    --work "$work" --cache "$HOMEBREW_CACHE" --recipe "$recipe" > "$work/private-content-review.json"
  summary="$("$python" - "$work/private-content-review.json" <<'PY2'
import json,sys
j=json.load(open(sys.argv[1]))
print(f"{j['result']} {j['recipe']} {j['receipt']} {j['sbom']} {j['receipt_stage']}")
PY2
)"
  read -r result recipe_enum receipt_enum sbom_enum receipt_stage <<< "$summary"
  [[ "$result" =~ ^(content-reviewed|review-refused)$ && "$recipe_enum" =~ ^(exact-stock|unassessed)$ &&
    "$receipt_enum" =~ ^(approved-schema|schema-refused|unassessed)$ && "$sbom_enum" =~ ^(exact-stock|schema-refused|unassessed)$ ]]
  [[ "$receipt_stage" =~ ^r[0-9]$ ]]
  hash="$(shasum -a 256 "$work/private-content-review.json" | cut -d ' ' -f 1)"
  [[ "$hash" =~ ^[a-f0-9]{64}$ ]]
  printf 'result=%s\nrecipe=%s\nreceipt=%s\nsbom=%s\ninventory=%s\nreceipt_stage=%s\n' "$result" "$recipe_enum" "$receipt_enum" "$sbom_enum" "$hash" "$receipt_stage" >> "$GITHUB_OUTPUT"
fi
