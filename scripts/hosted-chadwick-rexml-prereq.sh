#!/bin/bash
# This job never downloads/builds Chadwick, writes GitHub or uploads artifacts.
set -Eeuo pipefail
umask 077
phase=exact-hosted-modern-rexml-scope
trap 'printf "::error title=Chadwick stock Brew REXML prereq::%s failed at line %s\n" "$phase" "$LINENO" >&2' ERR
test "$GITHUB_ACTIONS/$RUNNER_ENVIRONMENT/$GITHUB_REPOSITORY" = true/github-hosted/sclsj/homebrew-12
test "$GITHUB_REF" = refs/heads/dot/chadwick-modern-rexml-prereq
test "$GITHUB_WORKFLOW_REF" = "sclsj/homebrew-12/.github/workflows/monterey-chadwick-modern-rexml-prereq.yml@$GITHUB_REF"
test "$GITHUB_WORKFLOW_SHA" = "$GITHUB_SHA"
test "$GITHUB_RUN_ID" -gt 49874411693
test "$(uname -m)" = arm64 && test "$(sw_vers -productVersion | cut -d . -f 1)" = 15
test "$(git rev-parse HEAD)" = "$GITHUB_SHA"
if compgen -e | grep -Eq '^(GEM_.*|BUNDLE_.*|RUBYLIB|RUBYOPT|RUBYGEMS_GEMDEPS|DYLD_.*|GH_TOKEN|GITHUB_TOKEN|HTTP_PROXY|HTTPS_PROXY|ALL_PROXY|http_proxy|https_proxy|all_proxy|HOMEBREW_NO_SANDBOX|HOMEBREW_(DEVELOPER|FORMULA_BUILD_NETWORK|FORMULA_TEST_NETWORK|TESTS|BUNDLE_USER_CACHE|FORCE_BOTTLE|ARTIFACT_DOMAIN.*|BOTTLE_DOMAIN|CURLRC)|SSL_CERT_FILE|SSL_CERT_DIR|CURL_CA_BUNDLE)$'; then
  printf '::error title=Chadwick stock Brew REXML prereq::unexpected-toolchain-or-transport-override\n' >&2
  exit 1
fi
brew=/opt/homebrew/bin/brew
rev=b8443ca5951c6e793802490f83ebfab3c45aa338
repo="$GITHUB_WORKSPACE"
recipe_sha=cf0dee6cdaa7b4e430b9eeca518489d5bb8cf792183bc77ce1a114471b8ece57
work="$RUNNER_TEMP/chadwick-rexml-prereq-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT"
tap=/opt/homebrew/Library/Taps/ci/homebrew-rexmlproof
fixture=ci/rexmlproof/chadwick-rexml-probe
test ! -e "$work" && test ! -L "$work"
test ! -e "$tap" && test ! -L "$tap"
test ! -e /opt/homebrew/Cellar/chadwick && test ! -L /opt/homebrew/Cellar/chadwick
test ! -e /opt/homebrew/Cellar/chadwick-rexml-probe && test ! -L /opt/homebrew/Cellar/chadwick-rexml-probe
mkdir -m 700 "$work" "$work/home" "$work/chadwick-rexml-probe-1.0"
trap 'rm -rf -- "$work"' EXIT
export HOME="$work/home"
export PATH=/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin
export HOMEBREW_CACHE="$work/brew-cache" HOMEBREW_LOGS="$work/brew-logs" HOMEBREW_TEMP="$work/brew-tmp"
mkdir -m 700 "$HOMEBREW_CACHE" "$HOMEBREW_LOGS" "$HOMEBREW_TEMP"
export HOMEBREW_NO_ANALYTICS=1 HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_INSTALL_CLEANUP=1 HOMEBREW_NO_INSTALL_FROM_API=1
export HOMEBREW_CURL_PATH=/usr/bin/curl HOMEBREW_GIT_PATH=/usr/bin/git GIT_TERMINAL_PROMPT=0

phase=verify-immutable-original-chadwick-recipe-only
url=https://raw.githubusercontent.com/sclsj/homebrew-core/a3533922a798949706845bbaf0a03f642ef1f7da/Formula/c/chadwick.rb
proof="$(/usr/bin/curl -q --silent --show-error --fail --connect-timeout 10 --max-time 35 --max-filesize 16384 \
  --proto '=https' --proto-redir '=https' --location --max-redirs 0 \
  --output "$work/original.rb" --write-out '%{http_code} %{url_effective} %{num_redirects} %{ssl_verify_result}' "$url")"
test "$proof" = "200 $url 0 0"
sha() { /usr/bin/shasum -a 256 "$1" | /usr/bin/cut -d ' ' -f 1; }
test "$(sha "$work/original.rb")" = "$recipe_sha"
grep -Fxq '    require "rexml/document"' "$work/original.rb"

phase=exact-stock-brew-and-default-https-gem-groups
git -C /opt/homebrew fetch --depth=1 https://github.com/Homebrew/brew.git refs/tags/7.0.19 > "$work/brew-git.log" 2>&1
test "$(git -C /opt/homebrew rev-parse FETCH_HEAD)" = "$rev"
git -C /opt/homebrew checkout --detach "$rev" >> "$work/brew-git.log" 2>&1
verify_brew() {
  test "$(git -C /opt/homebrew rev-parse HEAD)" = "$rev"
  git --no-replace-objects -C /opt/homebrew diff --quiet "$rev" --
  test "$("$brew" --prefix)" = /opt/homebrew
  test "$("$brew" --cellar)" = /opt/homebrew/Cellar
}
verify_brew
grep -Fxq '    rexml (3.4.4)' /opt/homebrew/Library/Homebrew/Gemfile.lock
grep -Fxq '  rexml (3.4.4) sha256=19e0a2c3425dfbf2d4fc1189747bdb2f849b6c5e74180401b15734bc97b5d142' \
  /opt/homebrew/Library/Homebrew/Gemfile.lock
"$brew" install-bundler-gems --add-groups=formula_test,livecheck > "$work/stock-groups.log" 2>&1
abi="$("$brew" ruby -e 'puts RbConfig::CONFIG.fetch("ruby_version")')"
[[ "$abi" =~ ^4\.[0-9]+\.[0-9]+$ ]]
groups=/opt/homebrew/Library/Homebrew/vendor/bundle/ruby/.homebrew_gem_groups
grep -Fxq formula_test "$groups"
grep -Fxq livecheck "$groups"
verify=/usr/bin/python3
document="$("$verify" "$repo/scripts/verify-chadwick-rexml-gem.py" --ruby-abi "$abi")"
[[ "$document" =~ ^[a-f0-9]{64}$ ]]

phase=prepare-only-local-synthetic-formula-and-source
printf 'synthetic-Ruby-XML-provider-fixture\n' > "$work/chadwick-rexml-probe-1.0/fixture.txt"
tar -C "$work" -czf "$work/chadwick-rexml-probe-1.0.tar.gz" chadwick-rexml-probe-1.0
# No dependency, URL, external tap, or install receipt is fabricated for Chadwick.
"$verify" - "$repo/tests/chadwick-rexml-proof-formula.rb.in" "$work/chadwick-rexml-probe-1.0.tar.gz" "$document" > "$work/formula.rb" <<'PY'
import hashlib, sys
from pathlib import Path
template, source, document = sys.argv[1:]
arch = Path(source).resolve(strict=True)
body = Path(template).read_text()
for k,v in {"ARCHIVE":str(arch), "SOURCE_SHA":hashlib.sha256(arch.read_bytes()).hexdigest(), "DOCUMENT_SHA":document}.items():
    assert body.count("@"+k+"@")==1 and not any(c in v for c in "\r\n\"\\")
    body=body.replace("@"+k+"@",v)
print(body,end="")
PY
mkdir -p "$tap/Formula"
cp "$work/formula.rb" "$tap/Formula/chadwick-rexml-probe.rb"
git -C "$tap" init -q
git -C "$tap" add Formula/chadwick-rexml-probe.rb
git -C "$tap" -c user.name="Probe Fixture" -c user.email="fixture@invalid.example" -c commit.gpgsign=false commit -qm "Private stock test provider probe"
"$brew" trust ci/rexmlproof > "$work/trust-local.log" 2>&1
test "$("$brew" --repository ci/rexmlproof)" = "$tap"
test -z "$(git -C "$tap" status --porcelain=v1)"
export HOMEBREW_FAKE_MACOS=12.0 MACOSX_DEPLOYMENT_TARGET=12.0 HOMEBREW_FORMULA_BUILD_NETWORK=deny HOMEBREW_FORMULA_TEST_NETWORK=deny
sandbox='(version 1) (allow default) (deny network*)'
/usr/bin/sandbox-exec -p "$sandbox" "$brew" fetch --build-from-source "$fixture" > "$work/fixture-fetch.log" 2>&1
# Preserve native Brew install/test sandbox; never nest it in sandbox-exec.
"$brew" install --build-from-source "$fixture" > "$work/fixture-install.log" 2>&1

phase=ordinary-named-stock-formula-test-child
if ! "$brew" test "$fixture" > "$work/native-test.log" 2>&1; then
  if grep -Fq 'cannot load such file -- rexml/document' "$work/native-test.log"; then
    printf '::error title=Chadwick stock Brew REXML prereq::ordinary-child-rexml-unavailable\n' >&2
  else
    phase_hint="$(grep -Eo 'CHADWICK_SYNTHETIC_PHASE=(require-document|require-digest|loaded-gem|locked-version|non-default-provider|provider-root|package-sha|document-sha|original-xml|local-fixture-read|proof-complete)' "$work/native-test.log" | tail -n 1 || true)"
    case "$phase_hint" in
      CHADWICK_SYNTHETIC_PHASE=require-document|CHADWICK_SYNTHETIC_PHASE=require-digest|CHADWICK_SYNTHETIC_PHASE=loaded-gem|CHADWICK_SYNTHETIC_PHASE=locked-version|CHADWICK_SYNTHETIC_PHASE=non-default-provider|CHADWICK_SYNTHETIC_PHASE=provider-root|CHADWICK_SYNTHETIC_PHASE=package-sha|CHADWICK_SYNTHETIC_PHASE=document-sha|CHADWICK_SYNTHETIC_PHASE=original-xml|CHADWICK_SYNTHETIC_PHASE=local-fixture-read|CHADWICK_SYNTHETIC_PHASE=proof-complete) phase_hint="${phase_hint#CHADWICK_SYNTHETIC_PHASE=}" ;;
      *) phase_hint=fixture-child-no-marker ;;
    esac
    printf '::error title=Chadwick stock Brew REXML prereq::ordinary-child-fixture-failed-%s\n' "$phase_hint" >&2
  fi
  exit 1
fi
test "$(grep -Fxc 'CHADWICK_REXML_MANAGED_PACKAGE_AND_XML_TEST_CHILD_OK' "$work/native-test.log")" = 1
cmp -s "$work/formula.rb" "$tap/Formula/chadwick-rexml-probe.rb"
test -z "$(git -C "$tap" status --porcelain=v1)"
test ! -e /opt/homebrew/Cellar/chadwick && test ! -L /opt/homebrew/Cellar/chadwick
test "$(sha "$work/original.rb")" = "$recipe_sha"
verify_brew
test "$("$verify" "$repo/scripts/verify-chadwick-rexml-gem.py" --ruby-abi "$abi")" = "$document"
echo 'provider=stock-vendor-locked-rexml-3.4.4-actual-formula-test-child' >> "$GITHUB_OUTPUT"
printf 'document=%s\n' "$document" >> "$GITHUB_OUTPUT"
