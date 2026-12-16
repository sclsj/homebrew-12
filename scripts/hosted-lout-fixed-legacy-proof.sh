#!/bin/bash
# Continuation only of the same fresh exact modern-bottle job. No saved artifact.
set -Eeuo pipefail
phase=exact-private-legacy-continuation
trap 'printf "::error title=Lout fixed legacy proof::%s failed at line %s\n" "$phase" "$LINENO" >&2' ERR
test "$#" = 2
test "$GITHUB_ACTIONS" = true
test "$RUNNER_ENVIRONMENT" = github-hosted
test "$GITHUB_REPOSITORY" = sclsj/homebrew-12
test "$GITHUB_REF" = refs/heads/dot/monterey-fixed-lout-legacy-proof
test "$GITHUB_WORKFLOW_REF" = "sclsj/homebrew-12/.github/workflows/monterey-lout-fixed-legacy-proof.yml@$GITHUB_REF"
test "$(/usr/bin/uname -m)" = arm64
test "$(/usr/bin/sw_vers -productVersion | cut -d . -f 1)" = 15
test "$HOMEBREW_FAKE_MACOS" = 12.0
# The exact upstream z01.c permits LOUTLIB to shadow the compiled fixed path.
if compgen -e | /usr/bin/grep -Fx LOUTLIB >/dev/null; then exit 1; fi
test "$GITHUB_RUN_ID" -gt 49870444672
work="$1"
source="$2"
leg="$work/legacy"
python=/usr/bin/python3
brew=/opt/homebrew/bin/brew
repo="$GITHUB_WORKSPACE"
core=/opt/homebrew/Library/Taps/homebrew/homebrew-core
recipe="$core/Formula/l/lout.rb"
checker="$repo/scripts/prove-fresh-fixed-lout-legacy.py"
core_rev=a3533922a798949706845bbaf0a03f642ef1f7da
modern=b8443ca5951c6e793802490f83ebfab3c45aa338
legacy=55f399c10dc7e6cc07497bdfccdecc96329e3b57
test "$(/usr/bin/git -C /opt/homebrew rev-parse HEAD)" = "$modern"
test "$(/usr/bin/git -C "$core" rev-parse HEAD)" = "$core_rev"
test -z "$(/usr/bin/git -C "$core" status --porcelain=v1)"
test "$("$brew" --prefix)" = /opt/homebrew
test "$("$brew" --cellar)" = /opt/homebrew/Cellar
"$python" "$checker" prepare --work "$work" --recipe "$recipe" --source "$source" > "$work/legacy-prepared.json"
mv -- "$work/legacy-prepared.json" "$leg/prepared.json"
leg="$(cd "$leg" && pwd -P)"
archive="$(jq -er .bottle_sha256 "$leg/prepared.json")"
recipe_sha="$(jq -er .legacy_recipe_sha256 "$leg/prepared.json")"
[[ "$archive" =~ ^[0-9a-f]{64}$ && "$recipe_sha" =~ ^[0-9a-f]{64}$ ]]
server=""
alias=/opt/homebrew/bin/lout-legacy-alternate-cellar-brew
alternate="$leg/alternate"
wrongprefix="$leg/wrong-prefix"
# Only our exact disposable tap file and own temporary launcher may be restored.
cleanup() {
  if [ -n "$server" ]; then kill "$server" 2>/dev/null || true; fi
  if [ "$(readlink "$alias" 2>/dev/null || true)" = "$alternate/bin/brew" ]; then rm -- "$alias"; fi
  if [ -f "$leg/original-lout.rb" ] && [ ! -L "$recipe" ] &&
     [ "$(shasum -a 256 "$leg/original-lout.rb" | cut -d ' ' -f 1)" = 465b3fcd1356ba5de22014b3141049f50590cfa7e7600064b0a92a715f41d9af ]; then
    cp "$leg/original-lout.rb" "$recipe"
  fi
}
trap cleanup EXIT
phase=uninstall-only-current-modern-lout-and-pin-legacy
"$brew" uninstall lout > "$leg/uninstall.log" 2>&1
test ! -e /opt/homebrew/Cellar/lout && test ! -L /opt/homebrew/Cellar/lout
test ! -e /opt/homebrew/opt/lout && test ! -L /opt/homebrew/opt/lout
unset HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy NO_PROXY no_proxy
/usr/bin/git -C /opt/homebrew fetch --depth=1 https://github.com/Homebrew/brew.git refs/tags/4.4.17 > "$leg/brew-checkout.log" 2>&1
test "$(/usr/bin/git -C /opt/homebrew rev-parse FETCH_HEAD)" = "$legacy"
/usr/bin/git -C /opt/homebrew checkout --detach "$legacy" >> "$leg/brew-checkout.log" 2>&1
test "$(/usr/bin/git -C /opt/homebrew rev-parse HEAD)" = "$legacy"
(
  unset HOMEBREW_FAKE_MACOS MACOSX_DEPLOYMENT_TARGET
  export HOMEBREW_CACHE="$leg/bootstrap-cache"
  "$brew" ruby -e 'require "utils/gems"; Homebrew.install_bundler_gems!(groups: ["formula_test"], setup_path: false)'
) > "$leg/bootstrap.log" 2>&1

phase=four-real-legacy-selectors
test ! -e "$alias" && test ! -L "$alias"
/usr/bin/git clone --quiet --depth=1 --branch 4.4.17 https://github.com/Homebrew/brew.git "$alternate"
test "$(/usr/bin/git -C "$alternate" rev-parse HEAD)" = "$legacy"
mkdir -p "$alternate/Cellar" "$wrongprefix/bin"
ln -s "$alternate/bin/brew" "$alias"
ln -s /opt/homebrew/bin/brew "$wrongprefix/bin/brew"
ln -s /opt/homebrew/Cellar "$wrongprefix/Cellar"
export HOMEBREW_CACHE="$leg/selector-only-cache"
probe() {
  local role="$1" client="$2" prefix="$3" cellar="$4" expected="$5"
  phase="real-legacy-selector-$role"
  test "$("$client" --prefix)" = "$prefix"
  test "$("$client" --cellar)" = "$cellar"
  HOMEBREW_DEVELOPER=1 "$client" ruby -- "$repo/tests/fixed-lout-legacy-selector.rb" \
    "$prefix" "$cellar" "$expected" "$leg/lout.rb" "$archive" "$recipe_sha" > "$leg/$role-selector.log" 2>&1
  tail -n 1 "$leg/$role-selector.log" > "$leg/$role.json"
}
probe standard "$brew" /opt/homebrew /opt/homebrew/Cellar yes
probe wrong-prefix "$wrongprefix/bin/brew" "$wrongprefix" /opt/homebrew/Cellar no
probe wrong-cellar "$alias" /opt/homebrew "$alternate/Cellar" no
probe wrong-both "$alternate/bin/brew" "$alternate" "$alternate/Cellar" no

phase=legacy-exact-working-formula-and-private-source-free-cache
test "$("$brew" --prefix)" = /opt/homebrew && test "$("$brew" --cellar)" = /opt/homebrew/Cellar
test "$(/usr/bin/git -C "$core" rev-parse HEAD)" = "$core_rev"
test -z "$(/usr/bin/git -C "$core" status --porcelain=v1)"
cp "$leg/lout.rb" "$recipe"
cmp -s "$leg/lout.rb" "$recipe"
test "$(/usr/bin/git -C "$core" diff --name-only)" = Formula/l/lout.rb
export HOMEBREW_CACHE="$leg/pour-cache"
test ! -e "$HOMEBREW_CACHE"
"$brew" info --json=v2 lout > "$leg/info.json"
test ! -e "$HOMEBREW_CACHE/downloads"
"$brew" list --formula --versions | LC_ALL=C sort > "$leg/before.txt"

phase=ordinary-named-legacy-loopback-fetch
export HTTP_PROXY=http://127.0.0.1:9 HTTPS_PROXY=http://127.0.0.1:9 ALL_PROXY=http://127.0.0.1:9
export http_proxy="$HTTP_PROXY" https_proxy="$HTTPS_PROXY" all_proxy="$ALL_PROXY"
export NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
"$python" -m http.server 8765 --bind 127.0.0.1 --directory "$leg/serve" > "$leg/http.log" 2>&1 &
server=$!
for i in {1..20}; do
  if /usr/bin/curl -q -fsSI http://127.0.0.1:8765/lout-3.43.5.arm64_monterey.bottle.tar.gz >/dev/null 2>&1; then break; fi
  sleep 1
done
/usr/bin/curl -q -fsSI http://127.0.0.1:8765/lout-3.43.5.arm64_monterey.bottle.tar.gz >/dev/null
HOMEBREW_DEVELOPER=1 "$brew" fetch lout > "$leg/fetch.log" 2>&1
args=(--work "$work" --recipe "$recipe" --cache "$HOMEBREW_CACHE")
"$python" "$checker" cached "${args[@]}"
kill "$server"
wait "$server" 2>/dev/null || true
server=""

phase=fully-denied-network-normal-named-legacy-pour
sandbox='(version 1) (allow default) (deny network*)'
/usr/bin/sandbox-exec -p "$sandbox" /usr/bin/true
/usr/bin/sandbox-exec -p "$sandbox" "$brew" install lout > "$leg/install.log" 2>&1
"$python" "$checker" receipt "${args[@]}"

phase=legacy-native-offline-canary-and-original-test
export HOMEBREW_FORMULA_TEST_NETWORK=deny
test -z "${HOMEBREW_NO_SANDBOX+x}"
native_sources=(Library/Homebrew/dev-cmd/test.rb Library/Homebrew/test.rb Library/Homebrew/formula.rb
  Library/Homebrew/sandbox.rb Library/Homebrew/env_config.rb Library/Homebrew/extend/os/mac/sandbox.rb)
/usr/bin/git --no-replace-objects -C /opt/homebrew diff --quiet "$legacy" -- "${native_sources[@]}"
HOMEBREW_DEVELOPER=1 "$brew" ruby -- "$repo/tests/fixed-lout-native-test-network.rb" "$recipe_sha" > "$leg/native.log" 2>&1
/usr/bin/grep -Eq $'^LOUT_NATIVE_LOOPBACK_PERMISSION_DENIED\r?$' "$leg/native.log"
/usr/bin/grep -Fxq "LOUT_NATIVE_NETWORK_CANARY_COMPLETE $recipe_sha" "$leg/native.log"
# The native test sandbox just proved deny, no extra outer wrapper is nested.
"$brew" test lout > "$leg/test.log" 2>&1
/usr/bin/git --no-replace-objects -C /opt/homebrew diff --quiet "$legacy" -- "${native_sources[@]}"
phase=legacy-linkage-fresh-fixed-resource-and-final-read-only-proof
/usr/bin/sandbox-exec -p "$sandbox" "$brew" linkage --test lout > "$leg/linkage.log" 2>&1
"$python" "$repo/scripts/inspect-keg.py" /opt/homebrew/Cellar/lout/3.43.5 --formula lout > "$leg/keg-audit.json"
"$brew" list --formula --versions | LC_ALL=C sort > "$leg/after.txt"
test "$(grep -Fxc 'lout 3.43.5' "$leg/after.txt")" = 1
diff -u "$leg/before.txt" <(grep -vxF 'lout 3.43.5' "$leg/after.txt")
test "$(/usr/bin/git -C /opt/homebrew rev-parse HEAD)" = "$legacy"
test "$(/usr/bin/git -C "$core" rev-parse HEAD)" = "$core_rev"
test "$(/usr/bin/git -C "$core" diff --name-only)" = Formula/l/lout.rb
test "$("$brew" --prefix)" = /opt/homebrew && test "$("$brew" --cellar)" = /opt/homebrew/Cellar
"$python" "$checker" finished "${args[@]}" > "$leg/proof.json"
pin="$(shasum -a 256 "$leg/proof.json" | cut -d ' ' -f 1)"
[[ "$pin" =~ ^[0-9a-f]{64}$ ]]
printf 'legacy_proof=%s\n' "$pin" >> "$GITHUB_OUTPUT"
cat "$leg/proof.json" >> "$GITHUB_STEP_SUMMARY"
