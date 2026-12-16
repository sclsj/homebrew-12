#!/bin/bash
# Default remains source-only. Explicit fresh-build mode retains nothing.
set -Eeuo pipefail
umask 077
phase=exact-hosted-replay
trap 'printf "::error title=QBE exact source-only replay::%s failed at line %s\n" "$phase" "$LINENO" >&2' ERR
test "$GITHUB_ACTIONS" = true
test "$RUNNER_ENVIRONMENT" = github-hosted
test "$GITHUB_REPOSITORY" = sclsj/homebrew-12
mode=()
case "$#:$*" in
  0:) test "$GITHUB_REF" = refs/heads/dot/qbe-exact-source-replay ;;
  1:--build-proof)
    test "$GITHUB_REF" = refs/heads/dot/qbe-fresh-reviewed-source-build-proof
    test "$GITHUB_RUN_ID" -gt 49867847478
    mode=(--build-proof) ;;
  1:--inventory-proof)
    test "$GITHUB_REF" = refs/heads/dot/qbe-fresh-receipt-schema-diagnostic
    test "$GITHUB_RUN_ID" -gt 49876984625
    mode=(--build-proof --inventory-proof) ;;
  *) exit 1 ;;
esac
test "$(/usr/bin/uname -m)" = arm64
test "$(/usr/bin/sw_vers -productVersion | cut -d . -f 1)" = 15
test "$(/usr/bin/git rev-parse HEAD)" = "$GITHUB_SHA"
for key in GH_TOKEN GITHUB_TOKEN HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy \
  HOMEBREW_RELOCATE_BUILD_PREFIX HOMEBREW_NO_RELOCATE_BUILD_PREFIX HOMEBREW_FORCE_BOTTLE HOMEBREW_BOTTLE_DOMAIN \
  HOMEBREW_ARTIFACT_DOMAIN HOMEBREW_ARTIFACT_DOMAIN_NO_FALLBACK HOMEBREW_INSTALL_FROM_API HOMEBREW_CURLRC \
  HOMEBREW_FORCE_BREWED_CURL HOMEBREW_FORCE_BREWED_GIT HOMEBREW_BUILD_FROM_SOURCE DYLD_INSERT_LIBRARIES \
  DYLD_LIBRARY_PATH DYLD_FALLBACK_LIBRARY_PATH DYLD_FRAMEWORK_PATH DYLD_FALLBACK_FRAMEWORK_PATH; do
  if compgen -e | /usr/bin/grep -Fx "$key" >/dev/null; then
    printf '::error title=QBE exact source replay::Unexpected protected override name\n' >&2
    exit 1
  fi
done
export PATH="/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin"
export HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_INSTALL_FROM_API=1 HOMEBREW_NO_ANALYTICS=1 HOMEBREW_NO_INSTALL_CLEANUP=1
export HOMEBREW_CURL_PATH=/usr/bin/curl HOMEBREW_GIT_PATH=/usr/bin/git GIT_TERMINAL_PROMPT=0
if [ "$#" -eq 1 ]; then
  for key in HOMEBREW_NO_SANDBOX HOMEBREW_FORMULA_BUILD_NETWORK HOMEBREW_FORMULA_TEST_NETWORK; do
    if compgen -e | /usr/bin/grep -Fx "$key" >/dev/null; then
      printf '::error title=QBE fresh build::Unexpected protected override name\n' >&2
      exit 1
    fi
  done
fi
brew=/opt/homebrew/bin/brew
python=/usr/bin/python3
root="$RUNNER_TEMP/qbe-hosted-source-replay-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT"
transfer="$RUNNER_TEMP/qbe-source-transfer-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT"
test ! -e "$root" && test ! -L "$root"
mkdir -m 700 "$root" "$root/cache" "$root/tooling"
trap 'rm -rf -- "$root" "$transfer"' EXIT
core=/opt/homebrew/Library/Taps/homebrew/homebrew-core
core_rev=a3533922a798949706845bbaf0a03f642ef1f7da
brew_rev=b8443ca5951c6e793802490f83ebfab3c45aa338
recipe="$core/Formula/q/qbe.rb"
checker="$GITHUB_WORKSPACE/scripts/reviewed-stable-source-replay.py"
lock="$GITHUB_WORKSPACE/locks/qbe-1.3-reviewed-stable-source-replay.json"

phase=pin-local-core-and-modern-brew
test "$("$brew" --prefix)" = /opt/homebrew
test "$("$brew" --cellar)" = /opt/homebrew/Cellar
test ! -e /opt/homebrew/Cellar/qbe && test ! -L /opt/homebrew/Cellar/qbe
test ! -e /opt/homebrew/opt/qbe && test ! -L /opt/homebrew/opt/qbe
mkdir -p "$core"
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
HOMEBREW_CACHE="$root/tooling" "$brew" --version > "$root/version.log" 2>&1
HOMEBREW_CACHE="$root/tooling" "$brew" trust homebrew/core
test "$("$brew" --repository homebrew/core)" = "$core"
test -z "$(/usr/bin/git -C "$core" status --porcelain=v1)"
test "$("$brew" --prefix)" = /opt/homebrew && test "$("$brew" --cellar)" = /opt/homebrew/Cellar

phase=exact-same-run-source-transport-and-url-keyed-seed
export HOMEBREW_CACHE="$(cd "$root/cache" && pwd -P)"
export HOMEBREW_FAKE_MACOS=12.0 MACOSX_DEPLOYMENT_TARGET=12.0
base=(--scope qbe --recipe "$recipe" --lock "$lock" --cache "$HOMEBREW_CACHE")
if [ "$#" -eq 1 ]; then base+=("${mode[@]}"); fi
expected="$("$python" "$checker" seed "${base[@]}" --transport "$transfer")"

phase=deny-network-named-brew-pre-cache
sandbox='(version 1) (allow default) (deny network*)'
test -x /usr/bin/sandbox-exec
/usr/bin/sandbox-exec -p "$sandbox" /usr/bin/true
reported="$(/usr/bin/sandbox-exec -p "$sandbox" "$brew" --cache --build-from-source homebrew/core/qbe)"
test "$reported" = "$expected"
"$python" "$checker" before "${base[@]}" --brew-path "$reported" > "$root/pre-verified.json"

phase=deny-network-named-brew-verbose-fetch
/usr/bin/sandbox-exec -p "$sandbox" "$brew" fetch --build-from-source --verbose homebrew/core/qbe \
  > "$root/fetch.log" 2> "$root/fetch.stderr"

phase=independent-post-cache-check-and-source-only-proof
reported_after="$(/usr/bin/sandbox-exec -p "$sandbox" "$brew" --cache --build-from-source homebrew/core/qbe)"
test "$reported_after" = "$expected"
test "$(/usr/bin/git -C "$core" rev-parse HEAD)" = "$core_rev"
test "$(/usr/bin/git -C /opt/homebrew rev-parse HEAD)" = "$brew_rev"
test -z "$(/usr/bin/git -C "$core" status --porcelain=v1)"
test ! -e /opt/homebrew/Cellar/qbe && test ! -L /opt/homebrew/Cellar/qbe
test ! -e /opt/homebrew/opt/qbe && test ! -L /opt/homebrew/opt/qbe
"$python" "$checker" after "${base[@]}" --brew-path "$reported_after" --pre-proof "$root/pre-verified.json" \
  --fetch-log "$root/fetch.log" > "$root/replay-proof.json"
if [ "$#" -eq 1 ]; then
  phase=modern-batch-and-post-build-source-verification
  /bin/bash "$GITHUB_WORKSPACE/scripts/hosted-qbe-fresh-source-build-proof.sh" "$root" "$expected" "$1"
  exit 0
fi
digest="$(shasum -a 256 "$root/replay-proof.json" | cut -d ' ' -f 1)"
[[ "$digest" =~ ^[0-9a-f]{64}$ ]]
printf 'digest=%s\n' "$digest" >> "$GITHUB_OUTPUT"
cat "$root/replay-proof.json" >> "$GITHUB_STEP_SUMMARY"
