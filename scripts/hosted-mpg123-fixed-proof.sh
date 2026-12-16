#!/bin/bash
set -Eeuo pipefail
umask 077
phase=host-ref
trap 'printf "failure=%s\n" "$phase" >&2' ERR
test "$GITHUB_ACTIONS:$RUNNER_ENVIRONMENT:$GITHUB_REPOSITORY:$GITHUB_REF" = \
  'true:github-hosted:sclsj/homebrew-12:refs/heads/dot/monterey-mpg123-fixed-proof'
test "$(/usr/bin/uname -s):$(/usr/bin/uname -m)" = Darwin:arm64
test "$(/usr/bin/sw_vers -productVersion | cut -d. -f1)" = 15
test "$(/usr/bin/git rev-parse HEAD)" = "$GITHUB_SHA"
test "$HOMEBREW_FAKE_MACOS:$MACOSX_DEPLOYMENT_TARGET" = 12.0:12.0
for k in HOMEBREW_RELOCATE_BUILD_PREFIX HOMEBREW_NO_RELOCATE_BUILD_PREFIX HOMEBREW_FORCE_BOTTLE \
    HOMEBREW_BOTTLE_DOMAIN HOMEBREW_ARTIFACT_DOMAIN HOMEBREW_CC HOMEBREW_CXX MPG123_MODDIR \
    CFLAGS CXXFLAGS CPPFLAGS LDFLAGS PKG_CONFIG_PATH PKG_CONFIG_LIBDIR SDKROOT DEVELOPER_DIR HOMEBREW_NO_SANDBOX \
    HOMEBREW_FORMULA_BUILD_NETWORK HOMEBREW_FORMULA_POSTINSTALL_NETWORK HOMEBREW_FORMULA_TEST_NETWORK \
    HOMEBREW_CURLRC HOMEBREW_DEVELOPER HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy NO_PROXY no_proxy \
    SSL_CERT_FILE SSL_CERT_DIR CURL_CA_BUNDLE; do
  if /usr/bin/printenv "$k" >/dev/null; then false; fi
done
if compgen -e | grep '^DYLD_' >/dev/null; then false; fi
work="$1"
test -d "$work" && test ! -L "$work" && test "$(/usr/bin/stat -f '%Lp' "$work")" = 700
export PATH=/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin
export HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_INSTALL_CLEANUP=1 HOMEBREW_NO_INSTALL_FROM_API=1 HOMEBREW_NO_ANALYTICS=1
export HOMEBREW_CURL_PATH=/usr/bin/curl HOMEBREW_GIT_PATH=/usr/bin/git
export HOMEBREW_FORMULA_BUILD_NETWORK=deny HOMEBREW_FORMULA_POSTINSTALL_NETWORK=deny HOMEBREW_FORMULA_TEST_NETWORK=deny
export HOMEBREW_CACHE="$work/cache" HOMEBREW_LOGS="$work/logs"
test ! -e "$HOMEBREW_CACHE"
repo="$GITHUB_WORKSPACE"
brew=/opt/homebrew/bin/brew
prefix=/opt/homebrew
core="$prefix/Library/Taps/homebrew/homebrew-core"
brew_rev=b8443ca5951c6e793802490f83ebfab3c45aa338
core_rev=a3533922a798949706845bbaf0a03f642ef1f7da
formula=homebrew/core/mpg123
keg="$prefix/Cellar/mpg123/1.34.1"
checker="$repo/scripts/check-mpg123-fixed-inventory.py"
fixture="$prefix/Library/Homebrew/test/support/fixtures/test.mp3"
phase=fresh-keg
fresh() {
  for p in "$prefix/Cellar/mpg123" "$prefix/opt/mpg123"; do test ! -e "$p" && test ! -L "$p"; done
}
fresh
test ! -L "$prefix" && test ! -L "$prefix/Cellar"
test "$("$brew" --prefix):$("$brew" --cellar)" = "$prefix:$prefix/Cellar"
phase=pinned-checkouts
mkdir -p "$core"
if [ ! -e "$core/.git" ]; then /usr/bin/git -C "$core" init; fi
if /usr/bin/git -C "$core" remote get-url origin >/dev/null 2>&1; then
  /usr/bin/git -C "$core" remote set-url origin https://github.com/Homebrew/homebrew-core.git
else
  /usr/bin/git -C "$core" remote add origin https://github.com/Homebrew/homebrew-core.git
fi
/usr/bin/git -C "$core" fetch --depth=1 origin "$core_rev"
test "$(/usr/bin/git -C "$core" rev-parse FETCH_HEAD)" = "$core_rev"
/usr/bin/git -C "$core" checkout --detach "$core_rev"
/usr/bin/git -C "$prefix" fetch --depth=1 https://github.com/Homebrew/brew.git refs/tags/7.0.19
test "$(/usr/bin/git -C "$prefix" rev-parse FETCH_HEAD)" = "$brew_rev"
/usr/bin/git -C "$prefix" checkout --detach "$brew_rev"
pins() {
  test "$(/usr/bin/git -C "$core" rev-parse HEAD)" = "$core_rev"
  test -z "$(/usr/bin/git -C "$core" status --porcelain)"
  test "$(/usr/bin/git -C "$prefix" rev-parse HEAD)" = "$brew_rev"
  /usr/bin/git -C "$prefix" diff --quiet HEAD --
  test "$("$brew" --prefix):$("$brew" --cellar)" = "$prefix:$prefix/Cellar"
}
pins
"$brew" trust homebrew/core
phase=stock-test-tooling
HOMEBREW_CACHE="$work/tooling-cache" "$brew" install-bundler-gems --add-groups=formula_test
pins
phase=exact-empty-dependency-metadata
"$brew" info --json=v2 "$formula" > "$work/info.json"
/usr/bin/python3 - "$work/info.json" <<'PY'
import json,sys
d,=json.load(open(sys.argv[1]))["formulae"]
assert d["name"]=="mpg123" and d["tap"]=="homebrew/core" and d["versions"]["stable"]=="1.34.1"
assert all(d[k]==[] for k in ("dependencies","build_dependencies","recommended_dependencies","optional_dependencies","uses_from_macos"))
PY
phase=official-source-and-fixture
"$brew" fetch --build-from-source "$formula"
sandbox='(version 1) (allow default) (deny network*)'
/usr/bin/sandbox-exec -p "$sandbox" /usr/bin/true
cache_path() {
  local path
  path="$(/usr/bin/sandbox-exec -p "$sandbox" "$brew" --cache --build-from-source "$formula")"
  /usr/bin/python3 -c 'from pathlib import Path; import sys; print(Path(sys.argv[1]).resolve(strict=True))' "$path"
}
source_cache="$(cache_path)"
[[ "$source_cache" == "$HOMEBREW_CACHE"/downloads/* ]]
source_proven() {
  test "$(cache_path)" = "$source_cache"
  /usr/bin/python3 "$checker" source "$core/Formula/m/mpg123.rb" "$fixture" "$source_cache"
}
source_proven
phase=offline-source-replay
# Fetch and cache queries do not enter the native install/test sandbox.
# Replay the ordinary exact URL-keyed fetch under OS network denial.
/usr/bin/sandbox-exec -p "$sandbox" "$brew" fetch --build-from-source --verbose "$formula" \
  > "$work/offline-source.log" 2> "$work/offline-source.stderr"
/usr/bin/python3 "$checker" replay "$HOMEBREW_CACHE" "$source_cache" "$work/offline-source.log"
source_proven
# Closed proxy is defense in depth, not the native sandbox observation.
export HTTP_PROXY=http://127.0.0.1:9 HTTPS_PROXY=http://127.0.0.1:9 ALL_PROXY=http://127.0.0.1:9
export http_proxy="$HTTP_PROXY" https_proxy="$HTTPS_PROXY" all_proxy="$ALL_PROXY"
native_canary() {
  HOMEBREW_DEVELOPER=1 "$brew" ruby -- "$repo/tests/mpg123-native-test-network.rb" > "$work/native-canary.log" 2>&1
  /usr/bin/tr -d '\r' < "$work/native-canary.log" > "$work/native-canary-lines.log"
  /usr/bin/grep -Fxq 'mpg123-native-tcp-eperm' "$work/native-canary-lines.log"
  /usr/bin/grep -Fxq 'mpg123-native-test-loopback-denied' "$work/native-canary-lines.log"
}
phase=native-test-network-control
native_canary
pins
fresh
phase=stock-source-build-test
"$brew" install --build-bottle "$formula"
source_proven
audit() {
  /usr/bin/python3 scripts/inspect-keg.py "$keg" --formula mpg123
  "$brew" linkage --test "$formula"
  # The pinned Brew policy owns its own formula sandbox; do not nest.
  "$brew" test "$formula"
}
audit
phase=bottle-workdir
mkdir "$work/bottle"
phase=bottle-command
(cd "$work/bottle"; "$brew" bottle --json --no-rebuild "$formula")
phase=bottle-expected-pair-absent
stem="$work/bottle/mpg123--1.34.1.arm64_monterey.bottle"
# Absence only; existing links or inappropriate file modes remain the original
# inspect/read predicates' responsibility. Never glob and select other output.
for candidate in "$stem.tar.gz" "$stem.json"; do test -e "$candidate" || test -L "$candidate"; done
phase=original-fixed-archive
if ! /usr/bin/python3 "$checker" inspect "$stem.tar.gz" "$stem.json"; then
  observation="$(/usr/bin/python3 "$repo/scripts/diagnose-mpg123-original-archive.py" "$stem.tar.gz" "$stem.json")"
  case "$observation" in
    bottle-archive-read-refused|bottle-metadata-read-refused|bottle-metadata-formula-refused|bottle-metadata-target-refused|bottle-archive-digest-refused|bottle-metadata-filenames-refused|bottle-fixed-location-refused|bottle-metadata-parse-refused|bottle-member-path-refused|bottle-member-link-refused|bottle-static-inventory-refused|bottle-module-inventory-refused|bottle-mach-inventory-refused|bottle-container-or-required-inventory-refused|bottle-original-refusal-not-reproduced|bottle-diagnostic-refused) phase="$observation";;
    *) phase=bottle-diagnostic-refused;;
  esac
  false
fi
phase=local-proof-repour-test
"$brew" uninstall "$formula"
fresh
"$brew" install "$stem.tar.gz"
source_proven
phase=native-test-network-control
native_canary
phase=poured-audit
audit
phase=poured-inventory
status="$(/usr/bin/python3 "$checker" inspect "$stem.tar.gz" "$stem.json" --installed "$keg")"
case "$status" in module-payload-observed|no-module-payload-observed) ;; *) false;; esac
pins
source_proven
printf '%s\n' "$status" > "$work/result"
