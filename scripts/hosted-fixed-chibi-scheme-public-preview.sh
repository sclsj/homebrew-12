#!/bin/bash
# No GitHub writes. Fresh ARM64 hosted runner only; no user Mac.
set -Eeuo pipefail
phase=exact-host-and-lock
trap 'printf "::error title=Chibi fixed public preview::%s failed at line %s\n" "$phase" "$LINENO" >&2' ERR
test "$GITHUB_ACTIONS" = true
test "$RUNNER_ENVIRONMENT" = github-hosted
test "$GITHUB_REPOSITORY" = sclsj/homebrew-12
test "$GITHUB_REF" = refs/heads/dot/monterey-fixed-chibi-scheme-public-preview
test "$(/usr/bin/uname -m)" = arm64
test "$(/usr/bin/sw_vers -productVersion | cut -d . -f 1)" = 15
test "$HOMEBREW_FAKE_MACOS" = 12.0
test "$(/usr/bin/git rev-parse HEAD)" = "$GITHUB_SHA"
brew=/opt/homebrew/bin/brew
lock=locks/chibi-scheme-fixed-public-preview.json
checker=/usr/bin/python3
script=scripts/check-fixed-chibi-scheme-public-preview.py
"$checker" "$script" preflight --lock "$lock" | /usr/bin/grep -Fx ready
export HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_INSTALL_CLEANUP=1 HOMEBREW_NO_INSTALL_FROM_API=1 HOMEBREW_NO_ANALYTICS=1
export HOMEBREW_CURL_PATH=/usr/bin/curl HOMEBREW_GIT_PATH=/usr/bin/git GIT_TERMINAL_PROMPT=0
for key in GH_TOKEN GITHUB_TOKEN HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy HOMEBREW_CURLRC \
  HOMEBREW_FORCE_BOTTLE HOMEBREW_BUILD_FROM_SOURCE HOMEBREW_BOTTLE_DOMAIN HOMEBREW_ARTIFACT_DOMAIN \
  HOMEBREW_RELOCATE_BUILD_PREFIX HOMEBREW_NO_RELOCATE_BUILD_PREFIX DYLD_INSERT_LIBRARIES DYLD_LIBRARY_PATH \
  DYLD_FALLBACK_LIBRARY_PATH DYLD_FRAMEWORK_PATH DYLD_FALLBACK_FRAMEWORK_PATH; do
  if compgen -e | /usr/bin/grep -Fx "$key" >/dev/null; then printf 'Unexpected protected preview override name\n' >&2; exit 1; fi
done
fresh="$RUNNER_TEMP/chibi-fixed-public-preview-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT"
test ! -e "$fresh"
/bin/mkdir "$fresh"
[[ "${CHIBI_PUBLIC_BODIES_RECEIPT:-}" =~ ^[0-9a-f]{64}$ ]]
prefix=/opt/homebrew
cellar=/opt/homebrew/Cellar
keg="$cellar/chibi-scheme/0.12"
core="$prefix/Library/Taps/homebrew/homebrew-core"
ref="$(jq -er .core_branch "$lock")"
rev="$(jq -er .core_sha "$lock")"
parent="$(jq -er .core_parent "$lock")"
core_remote="$(jq -er .core_remote "$lock")"
brew_rev="$(jq -er .brew "$lock")"
phase=clean-standard-core-parent-and-legacy-brew
test "$("$brew" --prefix)" = "$prefix"
test "$("$brew" --cellar)" = "$cellar"
test ! -e "$cellar/chibi-scheme" && test ! -L "$cellar/chibi-scheme"
test ! -e "$prefix/opt/chibi-scheme" && test ! -L "$prefix/opt/chibi-scheme"
/bin/mkdir -p "$core"
/usr/bin/git -C "$core" init -q
if /usr/bin/git -C "$core" remote get-url origin >/dev/null 2>&1; then
  /usr/bin/git -C "$core" remote set-url origin "$core_remote"
else
  /usr/bin/git -C "$core" remote add origin "$core_remote"
fi
test "$(/usr/bin/git -C "$core" ls-remote --exit-code origin "refs/heads/$ref")" = "$(printf '%s\trefs/heads/%s' "$rev" "$ref")"
/usr/bin/git -C "$core" fetch --depth=2 origin "refs/heads/$ref"
test "$(/usr/bin/git -C "$core" rev-parse FETCH_HEAD)" = "$rev"
/usr/bin/git -C "$core" checkout --detach "$rev"
test "$(/usr/bin/git -C "$core" rev-parse HEAD^)" = "$parent"
# Trust the existing core tap on disposable runner with image Brew. No recipe changes.
/usr/bin/git -C /opt/homebrew fetch --depth=1 https://github.com/Homebrew/brew.git refs/tags/4.4.17
test "$(/usr/bin/git -C /opt/homebrew rev-parse FETCH_HEAD)" = "$brew_rev"
"$brew" trust homebrew/core
/usr/bin/git -C /opt/homebrew checkout --detach "$brew_rev"
test "$(/usr/bin/git -C /opt/homebrew rev-parse HEAD)" = "$brew_rev"
test "$("$brew" --prefix)" = "$prefix"
test "$("$brew" --cellar)" = "$cellar"
base=(--lock "$lock" --public-receipt "$CHIBI_PUBLIC_BODIES_RECEIPT" --core "$core" --prefix "$prefix" --cellar "$cellar")
"$checker" "$script" recipes "${base[@]}"
phase=legacy-test-bootstrap
bootstrap="$fresh/bootstrap-cache"
test ! -e "$bootstrap"
HOMEBREW_CACHE="$bootstrap" "$brew" ruby -e 'require "utils/gems"; Homebrew.install_bundler_gems!(groups: ["formula_test"], setup_path: false)' > "$fresh/bootstrap.log" 2>&1
phase=standard-named-eligibility
export HOMEBREW_CACHE="$fresh/public-cache"
test ! -e "$HOMEBREW_CACHE"
"$brew" info --json=v2 chibi-scheme > "$fresh/info.json"
"$checker" "$script" metadata "${base[@]}" --metadata "$fresh/info.json"
HOMEBREW_DEVELOPER=1 "$brew" ruby -- tests/fixed-chibi-public-selector.rb chibi-scheme > "$fresh/selector.log"
grep -Fxq fixed-chibi-public-standard-eligible "$fresh/selector.log"
test ! -e "$HOMEBREW_CACHE/downloads"
"$brew" list --formula --versions | LC_ALL=C sort > "$fresh/before.txt"
phase=ordinary-named-public-https-fetch
# Exact Brew 4.4.17 aborts on failed bottle fetch in developer mode rather
# than retrying from source; actual eligible bottle was checked above. This
# setting is for fetch alone and does not override selection.
HOMEBREW_DEVELOPER=1 "$brew" fetch chibi-scheme > "$fresh/fetch.log" 2>&1
checks=("${base[@]}" --metadata "$fresh/info.json" --cache "$HOMEBREW_CACHE" --fetch-log "$fresh/fetch.log")
"$checker" "$script" fetched "${checks[@]}"
phase=ordinary-named-no-network-install
test -x /usr/bin/sandbox-exec
sandbox='(version 1) (allow default) (deny network*)'
/usr/bin/sandbox-exec -p "$sandbox" /usr/bin/true
# Only independently verified public-HTTPS cache bytes are available. Use no
# force or local-file install; network-denied phase prevents source fallback.
/usr/bin/sandbox-exec -p "$sandbox" "$brew" install chibi-scheme > "$fresh/install.log" 2>&1
"$checker" "$script" poured "${checks[@]}" --install-log "$fresh/install.log"
phase=unchanged-formula-test-native-sandbox-control
export HOMEBREW_FORMULA_TEST_NETWORK=deny
test -z "${HOMEBREW_NO_SANDBOX+x}"
native_sources=(Library/Homebrew/dev-cmd/test.rb Library/Homebrew/test.rb
  Library/Homebrew/formula.rb Library/Homebrew/sandbox.rb Library/Homebrew/env_config.rb
  Library/Homebrew/extend/os/mac/sandbox.rb)
test "$(/usr/bin/git --no-replace-objects -C /opt/homebrew rev-parse HEAD)" = "$brew_rev"
# Guard the exact Brew source which selects and enforces the native sandbox.
/usr/bin/git --no-replace-objects -C /opt/homebrew diff --quiet "$brew_rev" -- "${native_sources[@]}"
recipe_pin="$(jq -er .release_recipe_sha256 "$lock")"
[[ "$recipe_pin" =~ ^[0-9a-f]{64}$ ]]
record_native_failure() {
  local origin="$1" label="$2"
  printf '%s:%s\n' "$origin" "$label" > "$fresh/native-status.txt"
  printf '::error title=Chibi native %s::%s\n' "$origin" "$label" >&2
  exit 1
}
fail_closed_redacted() {
  local origin="$1" log="$2" label
  label="$("$checker" scripts/classify-chibi-native-test-log.py "$log")"
  [[ "$label" =~ ^[a-z-]{8,60}$ ]]
  record_native_failure "$origin" "$label"
}
if ! HOMEBREW_DEVELOPER=1 "$brew" ruby -- tests/fixed-chibi-native-test-network.rb "$recipe_pin" > "$fresh/native-network.log" 2>&1; then
  fail_closed_redacted sandbox-control "$fresh/native-network.log"
fi
# Homebrew's native PTY may write CRLF. Require the denial marker as well
# as the initial and final live-listener verification and clean exit.
if ! /usr/bin/grep -Eq $'^CHIBI_NATIVE_LOOPBACK_PERMISSION_DENIED\r?$' "$fresh/native-network.log" ||
   ! /usr/bin/grep -Fxq CHIBI_NATIVE_NETWORK_CANARY_COMPLETE "$fresh/native-network.log"; then
  record_native_failure sandbox-control native-denial-witness-missing
fi
phase=unchanged-formula-test-native-sandbox
# For tests only, match the earlier named-loopback proof's proxy defense in
# addition to the real native sandbox denial proven above. Do not nest it
# in another sandbox-exec. No retry, alternate formula, or fallback test.
if ! (
  export HTTP_PROXY=http://127.0.0.1:9 HTTPS_PROXY=http://127.0.0.1:9 ALL_PROXY=http://127.0.0.1:9
  export http_proxy="$HTTP_PROXY" https_proxy="$HTTPS_PROXY" all_proxy="$ALL_PROXY"
  export NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
  "$brew" test chibi-scheme
) > "$fresh/test.log" 2>&1; then
  fail_closed_redacted formula-test "$fresh/test.log"
fi
/usr/bin/git --no-replace-objects -C /opt/homebrew diff --quiet "$brew_rev" -- "${native_sources[@]}"
phase=unchanged-linkage-and-loader
/usr/bin/sandbox-exec -p "$sandbox" "$brew" linkage --test chibi-scheme > "$fresh/linkage.log" 2>&1
"$checker" scripts/inspect-keg.py "$keg" --formula chibi-scheme > "$fresh/macho.json"
DYLD_PRINT_LIBRARIES=1 "$keg/bin/chibi-scheme" -mchibi -e "(for-each write '(0 1 2 3 4 5 6 7 8 9))" > "$fresh/runtime.txt" 2> "$fresh/dyld.log"
"$brew" list --formula --versions | LC_ALL=C sort > "$fresh/after.txt"
test "$(grep -Fxc 'chibi-scheme 0.12' "$fresh/after.txt")" = 1
diff -u "$fresh/before.txt" <(grep -vxF 'chibi-scheme 0.12' "$fresh/after.txt")
test "$("$brew" --prefix)" = "$prefix" && test "$("$brew" --cellar)" = "$cellar"
test "$(/usr/bin/git -C "$core" ls-remote --exit-code origin "refs/heads/$ref")" = "$(printf '%s\trefs/heads/%s' "$rev" "$ref")"
"$checker" "$script" finish "${checks[@]}" --install-log "$fresh/install.log" --test-log "$fresh/test.log" \
  --audit "$fresh/macho.json" --runtime "$fresh/runtime.txt" --dyld "$fresh/dyld.log" > "$fresh/public-summary.json"
pin="$(shasum -a 256 "$fresh/public-summary.json" | cut -d ' ' -f 1)"
[[ "$pin" =~ ^[0-9a-f]{64}$ ]]
printf 'digest=%s\n' "$pin" >> "$GITHUB_OUTPUT"
cat "$fresh/public-summary.json" >> "$GITHUB_STEP_SUMMARY"
