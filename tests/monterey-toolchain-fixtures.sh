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
{"schema":1,"providers":{"/usr/lib/libMontereyFixture.dylib":{"complete":true,"exports":["_pilot_old"]},"/usr/lib/libSystem.B.dylib":{"complete":true,"exports":["dyld_stub_binder"]}}}
JSON
for name in provider positive negative; do
  xcrun clang -target arm64-apple-macos12.0 -c "$name.c" -o "$name.o"
done
sdk="$(xcrun --sdk macosx --show-sdk-path)"
xcrun ld -dylib -arch arm64 -platform_version macos 12.0 12.0 -no_fixup_chains   -install_name /usr/lib/libMontereyFixture.dylib provider.o -syslibroot "$sdk" -lSystem -o libprovider.dylib
python3 "$repo/scripts/check-monterey-imports.py" libprovider.dylib --emit-linked-provider > linked-provider.json
jq -e '.status == "export_record_extracted" and .provider_record.install_name == "/usr/lib/libMontereyFixture.dylib" and (.provider_record.exports | index("_pilot_old") != null and index("_pilot_new") != null)' linked-provider.json
for name in positive negative; do
  xcrun ld -dylib -arch arm64 -platform_version macos 12.0 12.0 -no_fixup_chains     "$name.o" ./libprovider.dylib -syslibroot "$sdk" -lSystem -o "$name.dylib"
done
if ! python3 "$repo/scripts/check-monterey-imports.py" positive.dylib --exports exports.json > positive.json; then
  cat positive.json
  exit 1
fi
cat positive.json
jq -e '.status == "pass_import_slice" and (.verified_imports | any(.provider == "/usr/lib/libMontereyFixture.dylib" and .symbol == "_pilot_old" and .weak == false))' positive.json
if python3 "$repo/scripts/check-monterey-imports.py" negative.dylib --exports exports.json > negative.json; then
  printf 'Missing required provider export was not detected\n' >&2
  exit 1
else
  test "$?" -eq 1
fi
cat negative.json
jq -e '.status == "fail" and .missing_mandatory == ["/usr/lib/libMontereyFixture.dylib: _pilot_new"]' negative.json

# Real static library fixtures; a clean member screen cannot prove final imports.
xcrun ar cr valid.a provider.o
if python3 "$repo/scripts/check-monterey-archive.py" valid.a > valid-archive.json; then
  printf 'Unexpected full-verification status for static archive\n' >&2
  exit 1
else
  if [ "$?" -ne 2 ]; then cat valid-archive.json; exit 1; fi
fi
jq -e '.status == "unverified" and .member_screen == "passed" and (.screened | length) == 1' valid-archive.json
xcrun clang -target x86_64-apple-macos12.0 -c provider.c -o wrong-arch.o
xcrun ar cr incompatible.a provider.o wrong-arch.o
if python3 "$repo/scripts/check-monterey-archive.py" incompatible.a > bad-archive.json; then
  printf 'Mixed-architecture archive unexpectedly passed\n' >&2
  exit 1
else
  if [ "$?" -ne 1 ]; then cat bad-archive.json; exit 1; fi
fi
jq -e '.status == "fail" and .member_screen == "incompatible" and (.failures | length) == 1' bad-archive.json
