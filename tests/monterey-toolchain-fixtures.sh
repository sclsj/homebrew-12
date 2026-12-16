#!/usr/bin/env bash
# Link real Mach-O binaries using only our synthetic provider, no Apple SDK/cache inputs.
set -euo pipefail
repo="$(cd "$(dirname "$0")/.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
cat > provider.c <<'C'
int pilot_old = 1;
int pilot_new = 2;
C
cat > positive.c <<'C'
extern int pilot_old;
int *fixture_ptr = &pilot_old;
C
cat > negative.c <<'C'
extern int pilot_new;
int *fixture_ptr = &pilot_new;
C
cat > exports.json <<'JSON'
{"schema":1,"providers":{"/usr/lib/libMontereyFixture.dylib":{"complete":true,"exports":["_pilot_old"]}}}
JSON
for name in provider positive negative; do
  xcrun clang -target arm64-apple-macos12.0 -c "$name.c" -o "$name.o"
done
xcrun ld -dylib -arch arm64 -platform_version macos 12.0 12.0 -no_fixup_chains   -install_name /usr/lib/libMontereyFixture.dylib provider.o -o libprovider.dylib
for name in positive negative; do
  xcrun ld -dylib -arch arm64 -platform_version macos 12.0 12.0 -no_fixup_chains     "$name.o" ./libprovider.dylib -o "$name.dylib"
done
if ! python3 "$repo/scripts/check-monterey-imports.py" positive.dylib --exports exports.json > positive.json; then
  cat positive.json
  exit 1
fi
cat positive.json
jq -e '.status == "pass_import_slice" and .import_count == 1' positive.json
if python3 "$repo/scripts/check-monterey-imports.py" negative.dylib --exports exports.json > negative.json; then
  printf 'Missing required provider export was not detected\n' >&2
  exit 1
else
  test "$?" -eq 1
fi
cat negative.json
jq -e '.status == "fail" and .missing_mandatory == ["/usr/lib/libMontereyFixture.dylib: _pilot_new"]' negative.json
