#!/bin/bash
# Reuse the stock resolver, executor and exporter, on one disposable host only.
set -Eeuo pipefail
umask 077
# The supervisor separately closes every inherited extra descriptor, blocks
# stdin/stdout/stderr, and supplies only explicitly allowlisted host metadata.
exec >/dev/null 2>&1
phase=60 # host-scope
work=
finish() {
  rc=$?
  if [[ -n "$work" ]] && ! /bin/rm -rf -- "$work"; then
    exit 68 # cleanup
  fi
  if [[ "$rc" != 0 ]]; then exit "$phase"; fi
  exit 0
}
trap finish EXIT
test "$GITHUB_ACTIONS:$RUNNER_ENVIRONMENT:$GITHUB_REPOSITORY:$GITHUB_REF" = \
  'true:github-hosted:sclsj/homebrew-12:refs/heads/dot/monterey-original-stock-discovery'
test "$(/usr/bin/uname -s):$(/usr/bin/uname -m)" = Darwin:arm64
test "$(/usr/bin/id -u)" -ne 0
test "$(/usr/bin/sw_vers -productVersion | /usr/bin/cut -d. -f1)" = 15
export PATH=/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin
export GIT_TERMINAL_PROMPT=0 PYTHONDONTWRITEBYTECODE=1
export HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_INSTALL_CLEANUP=1 HOMEBREW_NO_ANALYTICS=1 HOMEBREW_NO_INSTALL_FROM_API=1
export HOMEBREW_CURL_PATH=/usr/bin/curl HOMEBREW_GIT_PATH=/usr/bin/git
export HOMEBREW_FORMULA_BUILD_NETWORK=deny HOMEBREW_FORMULA_TEST_NETWORK=deny HOMEBREW_FORMULA_POSTINSTALL_NETWORK=deny
unset HOMEBREW_FAKE_MACOS MACOSX_DEPLOYMENT_TARGET HOMEBREW_FORCE_BREWED_CURL HOMEBREW_FORCE_BREWED_GIT
repo="$(pwd -P)"
phase=61 # reviewed-lock
review() {
  /usr/bin/python3 -B "$repo/scripts/review-monterey-discovery.py" "$1" --repo "$repo" \
    --lane "$DISCOVERY_LANE" --head "$GITHUB_SHA" --scratch "$work" --run "$GITHUB_RUN_ID"
}
lock="$repo/$(review select)"
work="$(/usr/bin/mktemp -d "$RUNNER_TEMP/monterey-discovery.XXXXXXXX")"
work="$(cd "$work" && pwd -P)"
test "$(/usr/bin/stat -f '%Lp' "$work")" = 700
mkdir "$work/results"
export HOMEBREW_CACHE="$work/cache" HOMEBREW_LOGS="$work/brew-logs" HOMEBREW_TEMP="$work/brew-temp"
mkdir "$HOMEBREW_TEMP"
cd "$work"
phase=62 # pinned-brew-and-core
test "$(brew --prefix)" = /opt/homebrew
core=/opt/homebrew/Library/Taps/homebrew/homebrew-core
core_url=https://github.com/Homebrew/homebrew-core.git
core_sha=a3533922a798949706845bbaf0a03f642ef1f7da
brew_sha=b8443ca5951c6e793802490f83ebfab3c45aa338
mkdir -p "$core"
if [[ ! -e "$core/.git" ]]; then /usr/bin/git -C "$core" init; fi
if /usr/bin/git -C "$core" remote get-url origin >/dev/null; then
  test "$(/usr/bin/git -C "$core" remote get-url origin)" = "$core_url" || \
    test "$(/usr/bin/git -C "$core" remote get-url origin)" = "${core_url%.git}"
else
  /usr/bin/git -C "$core" remote add origin "$core_url"
fi
/usr/bin/git -C "$core" fetch --depth=1 "$core_url" "$core_sha"
/usr/bin/git -C "$core" checkout --detach "$core_sha"
test "$(/usr/bin/git -C "$core" rev-parse HEAD)" = "$core_sha"
/usr/bin/git -C /opt/homebrew fetch --depth=1 https://github.com/Homebrew/brew.git refs/tags/7.0.19
test "$(/usr/bin/git -C /opt/homebrew rev-parse FETCH_HEAD)" = "$brew_sha"
/usr/bin/git -C /opt/homebrew checkout --detach "$brew_sha"
test "$(/usr/bin/git -C /opt/homebrew rev-parse HEAD)" = "$brew_sha"
# Canonical Homebrew Core origin is trusted implicitly by pinned Tap; do not mutate trust stores.
test "$(brew --repository homebrew/core)" = "$core"
phase=63 # reviewed-source-plan
/usr/bin/python3 -B "$repo/scripts/stage-bottles.py" prepare "$lock" staging --sources "$repo"
HOMEBREW_FAKE_MACOS=12.0 MACOSX_DEPLOYMENT_TARGET=12.0 \
  /usr/bin/python3 -B "$repo/scripts/resolve-reviewed-cohort.py" --lock "$lock" --core "$core" \
    --core-revision "$core_sha" --metadata-out results/target-metadata.json > results/plan.json
review plan
phase=64 # real-os-cmake
case "$(jq -ce '.host_tools' results/plan.json)" in
  '[]') ;;
  '["cmake"]')
    if ! brew list --versions cmake | /usr/bin/grep -q '^cmake '; then brew install homebrew/core/cmake; fi
    brew list --versions cmake | /usr/bin/grep '^cmake '
    ;;
  *) exit 1 ;;
esac
phase=65 # ambient-gettext
# Same existing disposable-runner guard; none of these locks admit gettext.
if [[ -d /opt/homebrew/Cellar/gettext ]]; then brew unlink gettext; fi
for p in /opt/homebrew/include/libintl.h /opt/homebrew/lib/libintl*.dylib; do test ! -e "$p"; done
phase=66 # stock-build-audit-test-and-repour
HOMEBREW_FAKE_MACOS=12.0 MACOSX_DEPLOYMENT_TARGET=12.0 \
  /usr/bin/python3 -B "$repo/scripts/execute-batch.py" results/plan.json staging "$lock" results
phase=67 # private-stock-export-check
/usr/bin/python3 -B "$repo/scripts/export-leaf-batch.py" results --allow-dependency-closed \
  --core "$core" --run-id "$GITHUB_RUN_ID" --output layout
(cd layout/assets && /usr/bin/shasum -a 256 -c SHA256SUMS)
review verify
