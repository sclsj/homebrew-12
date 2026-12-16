#!/bin/bash
# This standalone proof driver has no generic resolver/exporter privilege.
set -Eeuo pipefail
phase=preflight
trap 'printf "::error title=libedit hosted system ncurses proof::%s failed at line %s\n" "$phase" "$LINENO" >&2' ERR
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted && "${GITHUB_REPOSITORY:-}" == sclsj/homebrew-12 ]]
[[ "${RUNNER_OS:-}" == macOS ]]
case "${1:-proof}" in
  proof)
    [[ $# == 0 && "${GITHUB_REF:-}" == refs/heads/dot/monterey-libedit-system-ncurses ]]
    ;;
  --redacted-loader-diagnostic)
    [[ $# == 1 && "${GITHUB_REF:-}" == refs/heads/dot/monterey-libedit-loader-diagnostic ]]
    [[ "${GITHUB_WORKFLOW_REF:-}" == sclsj/homebrew-12/.github/workflows/monterey-libedit-loader-diagnostic.yml@refs/heads/dot/monterey-libedit-loader-diagnostic ]]
    ;;
  *) exit 1 ;;
esac
[[ "$(/usr/bin/uname -m)" == arm64 ]]
[[ "$(/usr/bin/sw_vers -productVersion)" == 15.* ]]
[[ "$(/usr/bin/git rev-parse HEAD)" == "$GITHUB_SHA" ]]
[[ "${HOMEBREW_FAKE_MACOS:-}" == 12.0 && "${MACOSX_DEPLOYMENT_TARGET:-}" == 12.0 ]]
for key in HOMEBREW_RELOCATE_BUILD_PREFIX HOMEBREW_NO_RELOCATE_BUILD_PREFIX HOMEBREW_FORCE_BOTTLE HOMEBREW_BOTTLE_DOMAIN HOMEBREW_ARTIFACT_DOMAIN \
    HOMEBREW_DEVELOPER HOMEBREW_NO_ENV_HINTS HOMEBREW_OPTFLAGS HOMEBREW_ARCH HOMEBREW_CC HOMEBREW_CXX \
    HOMEBREW_BUILD_FROM_SOURCE PKG_CONFIG_PATH PKG_CONFIG_LIBDIR PKG_CONFIG_SYSROOT_DIR CFLAGS CXXFLAGS \
    CPPFLAGS LDFLAGS LIBRARY_PATH CPATH C_INCLUDE_PATH CPLUS_INCLUDE_PATH SDKROOT DEVELOPER_DIR CC CXX \
    DYLD_LIBRARY_PATH DYLD_FALLBACK_LIBRARY_PATH DYLD_FRAMEWORK_PATH DYLD_FALLBACK_FRAMEWORK_PATH \
    DYLD_INSERT_LIBRARIES DYLD_ROOT_PATH DYLD_IMAGE_SUFFIX DYLD_VERSIONED_LIBRARY_PATH DYLD_PRINT_LIBRARIES; do
  if /usr/bin/printenv "$key" >/dev/null; then
    printf '::error title=libedit hosted setup::Unexpected %s override\n' "$key"
    exit 1
  fi
done
export PATH=/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin
export HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_INSTALL_CLEANUP=1 HOMEBREW_NO_INSTALL_FROM_API=1 HOMEBREW_NO_ANALYTICS=1
export HOMEBREW_CURL_PATH=/usr/bin/curl HOMEBREW_GIT_PATH=/usr/bin/git
export HOMEBREW_CACHE="$RUNNER_TEMP/libedit-system-ncurses-cache-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT"
test ! -e "$HOMEBREW_CACHE"
evidence="$RUNNER_TEMP/libedit-system-ncurses-proof-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT"
/bin/mkdir "$evidence" "$evidence/bottle"
repo="$GITHUB_WORKSPACE"
brew=/opt/homebrew/bin/brew
core=/opt/homebrew/Library/Taps/homebrew/homebrew-core
core_sha=a3533922a798949706845bbaf0a03f642ef1f7da
brew_sha=b8443ca5951c6e793802490f83ebfab3c45aa338
q=homebrew/core/libedit
keg=/opt/homebrew/Cellar/libedit/20260512-3.1
review="$repo/locks/libedit-system-ncurses-proof-review.json"
audit=(/usr/bin/python3 "$repo/scripts/audit-libedit-system-ncurses.py")
record=(/usr/bin/python3 "$repo/scripts/record-libedit-system-ncurses.py")
baseline="$evidence/installed-before.json"

check_locations() {
  [[ "$("$brew" --prefix)" == /opt/homebrew && "$("$brew" --cellar)" == /opt/homebrew/Cellar ]]
  [[ -d /opt/homebrew/Cellar && ! -L /opt/homebrew/Cellar && ! -L /opt/homebrew ]]
}
check_pins() {
  [[ "$("$brew" --repository homebrew/core)" == "$core" ]]
  [[ "$(/usr/bin/git -C "$core" rev-parse HEAD)" == "$core_sha" ]]
  [[ "$(/usr/bin/git -C "$core" remote get-url origin)" == https://github.com/sclsj/homebrew-core.git ]]
  [[ -z "$(/usr/bin/git -C "$core" status --porcelain=v1)" ]]
  [[ "$(/usr/bin/git -C /opt/homebrew rev-parse HEAD)" == "$brew_sha" ]]
  /usr/bin/git -C /opt/homebrew diff --quiet HEAD --
  check_locations
}
assert_fresh() {
  test ! -e /opt/homebrew/Cellar/libedit && test ! -L /opt/homebrew/Cellar/libedit
  test ! -e /opt/homebrew/opt/libedit && test ! -L /opt/homebrew/opt/libedit
}
validate_metadata() {
  local label="$1"
  "$brew" info --json=v2 "$q" > "$evidence/$label-target-metadata-raw.json"
  "${audit[@]}" metadata --metadata "$evidence/$label-target-metadata-raw.json" --recipe "$core/Formula/lib/libedit.rb" --review "$review" > "$evidence/$label-target-metadata.json"
}
standard_audit() {
  local label="$1"
  test "$("$brew" --prefix "$q")" == /opt/homebrew/opt/libedit
  /usr/bin/python3 "$repo/scripts/inspect-keg.py" "$keg" --formula libedit > "$evidence/$label-inspect.json"
  "$brew" linkage --test "$q"
  "$brew" test "$q"
  "${audit[@]}" keg --keg "$keg" > "$evidence/$label-keg.json"
}

phase=fixtures
/usr/bin/python3 "$repo/tests/test-audit-libedit-system-ncurses.py" -v
/usr/bin/python3 "$repo/tests/test-record-libedit-system-ncurses.py" -v
phase=ambient-curses-precondition
check_locations
assert_fresh
"${record[@]}" inventory > "$baseline"
phase=pin-host-brew-and-resolver-input
/bin/mkdir -p "$core"
if [ ! -e "$core/.git" ]; then /usr/bin/git -C "$core" init; fi
if /usr/bin/git -C "$core" remote get-url origin >/dev/null 2>&1; then
  /usr/bin/git -C "$core" remote set-url origin https://github.com/sclsj/homebrew-core.git
else
  /usr/bin/git -C "$core" remote add origin https://github.com/sclsj/homebrew-core.git
fi
/usr/bin/git -C "$core" fetch --depth=1 origin "$core_sha"
test "$(/usr/bin/git -C "$core" rev-parse FETCH_HEAD)" = "$core_sha"
/usr/bin/git -C "$core" checkout --detach "$core_sha"
/usr/bin/git -C /opt/homebrew fetch --depth=1 https://github.com/Homebrew/brew.git refs/tags/7.0.19
test "$(/usr/bin/git -C /opt/homebrew rev-parse FETCH_HEAD)" = "$brew_sha"
/usr/bin/git -C /opt/homebrew checkout --detach "$brew_sha"
check_pins
"$brew" trust homebrew/core
phase=exact-target-metadata-and-toolchain
validate_metadata validated
sdk="$(/usr/bin/xcrun --sdk macosx --show-sdk-path)"
clang="$(/usr/bin/xcrun --sdk macosx --find clang)"
test -f "$sdk/SDKSettings.json" && test -x "$clang"
/usr/bin/python3 - "$sdk" "$clang" > "$evidence/host.json" <<'PY'
import hashlib, json, subprocess, sys
from pathlib import Path
sdk, clang = map(Path, sys.argv[1:])
def o(*p): return subprocess.check_output(p, text=True).strip()
def h(p):
    result = hashlib.sha256()
    with p.open('rb') as f:
        for chunk in iter(lambda: f.read(1024**2), b''):
            result.update(chunk)
    return result.hexdigest()
print(json.dumps({"actual_macos": o("/usr/bin/sw_vers", "-productVersion"), "actual_build": o("/usr/bin/sw_vers", "-buildVersion"),
                  "architecture": "arm64", "target_override": "12.0", "prefix": "/opt/homebrew", "cellar": "/opt/homebrew/Cellar",
                  "sdk_version": o("/usr/bin/xcrun", "--sdk", "macosx", "--show-sdk-version"),
                  "sdk_settings_sha256_not_full_sdk": h(sdk / "SDKSettings.json"), "clang_sha256": h(clang),
                  "clang_version": o(clang, "--version")}, sort_keys=True))
PY
phase=original-source-cache-and-notice
"$brew" fetch --build-from-source "$q"
source="$("$brew" --cache --build-from-source "$q")"
[[ "$source" == "$HOMEBREW_CACHE"/downloads/* ]]
# Brew cache --cache may point at a convenience symlink on some build clients.
source="$(/usr/bin/python3 -c 'import pathlib, sys; print(pathlib.Path(sys.argv[1]).resolve(strict=True))' "$source")"
[[ "$source" == "$HOMEBREW_CACHE"/downloads/* ]]
"${audit[@]}" source --archive "$source" > "$evidence/validated-original-source.json"
"${record[@]}" compare --baseline "$baseline"
phase=exact-source-build-with-no-brewed-curses
"$brew" install --build-bottle --verbose "$q"
"${record[@]}" compare --baseline "$baseline" --installed > "$evidence/source-inventory.json"
"${record[@]}" source-receipt > "$evidence/source-receipt.json"
standard_audit source
phase=generate-original-exact-bottle
( cd "$evidence/bottle"; "$brew" bottle --json --no-rebuild "$q" )
stem=libedit--20260512-3.1.arm64_monterey.bottle
meta="$evidence/bottle/$stem.json"
archive="$evidence/bottle/$stem.tar.gz"
"${record[@]}" bottle --metadata "$meta" --archive "$archive"
phase=normal-local-repour-of-original-bytes
"$brew" uninstall "$q"
assert_fresh
"${record[@]}" compare --baseline "$baseline"
"$brew" install "$archive"
"${record[@]}" compare --baseline "$baseline" --installed > "$evidence/poured-inventory.json"
"${record[@]}" poured-receipt > "$evidence/poured-receipt.json"
standard_audit poured
phase=runtime-provider
test -f "$keg/include/histedit.h"
cat > "$evidence/caller.c" <<'C'
#include <stdio.h>
#include <histedit.h>
int main(void) {
  EditLine *el = el_init("libedit-system-ncurses-diagnostic", stdin, stdout, stderr);
  if (!el) return 3;
  el_end(el);
  return 0;
}
C
/usr/bin/xcrun --sdk macosx clang -arch arm64 -mmacosx-version-min=12.0 -isysroot "$sdk" \
  -I "$keg/include" "$evidence/caller.c" "$keg/lib/libedit.0.dylib" -o "$evidence/caller"
/usr/bin/lipo -archs "$evidence/caller" > "$evidence/caller.arch"
/usr/bin/otool -l "$evidence/caller" > "$evidence/caller.loads"
"${record[@]}" caller --arch "$evidence/caller.arch" --loads "$evidence/caller.loads" > "$evidence/caller-static.json"
DYLD_PRINT_LIBRARIES=1 "$evidence/caller" >/dev/null 2>"$evidence/caller.dyld"
if [[ "${1:-proof}" == --redacted-loader-diagnostic ]]; then
  # A later independent step can classify only a successfully executed caller.
  printf '%s\n' "$GITHUB_SHA" > "$evidence/caller-exited-zero.sha"
  # The unmodified strict provider check still runs and its exit status is
  # preserved. Do not share raw exception content in the diagnostic lane.
  "${audit[@]}" loader --log "$evidence/caller.dyld" > "$evidence/caller-dyld.json" 2>/dev/null
  # Never create a proof outcome here, even if the original gate passes.
  exit 0
fi
"${audit[@]}" loader --log "$evidence/caller.dyld" > "$evidence/caller-dyld.json"
phase=verified-proof-only-outcome
check_pins
validate_metadata rechecked
"${audit[@]}" source --archive "$source" >/dev/null
"${record[@]}" compare --baseline "$baseline" --installed >/dev/null
outcome="$evidence/diagnostic-outcome.json"
"${record[@]}" outcome --metadata "$meta" --archive "$archive" --evidence "$evidence" \
  --run-id "$GITHUB_RUN_ID" --attempt "$GITHUB_RUN_ATTEMPT" --head "$GITHUB_SHA" > "$outcome.tmp"
/bin/mv "$outcome.tmp" "$outcome"
digest="$(/usr/bin/shasum -a 256 "$outcome" | /usr/bin/cut -d ' ' -f 1)"
[[ "$digest" =~ ^[0-9a-f]{64}$ ]]
printf 'digest=%s\n' "$digest" >> "$GITHUB_OUTPUT"
{ printf '\n### libedit hosted diagnostic proof only\n\n```json\n'; cat "$outcome"; printf '```\n'; } >> "$GITHUB_STEP_SUMMARY"
