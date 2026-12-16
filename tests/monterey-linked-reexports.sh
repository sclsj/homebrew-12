#!/usr/bin/env bash
# Emit actual Apple linker weak-import and re-export metadata; never execute or upload fixtures.
set -euo pipefail
test "$(uname -s)" = Darwin
test "$(uname -m)" = arm64
repo="$(cd "$(dirname "$0")/.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
work="$(pwd -P)"
cat > leaf.c <<'C'
int fixture_required = 41;
int fixture_optional = 17;
C
cat > umbrella.c <<'C'
int fixture_umbrella_own_export = 23;
C
cat > consumer.c <<'C'
extern int fixture_required;
extern int fixture_optional __attribute__((weak_import));
int *fixture_required_pointer = &fixture_required;
int *fixture_weak_pointer = &fixture_optional;
C
sdk="$(xcrun --sdk macosx --show-sdk-path)"
sdk_version="$(xcrun --sdk macosx --show-sdk-version)"
printf 'Apple linker re-export fixture uses host SDK %s (ARM64 macOS 12.0 target)\n' "$sdk_version"
for unit in leaf umbrella consumer; do
  xcrun clang -target arm64-apple-macos12.0 -isysroot "$sdk" -fno-lto -O0 -c "$unit.c" -o "$unit.o"
done
# Use only test-local absolute names so ld can find the indirect re-export.
leaf="$work/libFixtureLeaf.dylib"
umbrella="$work/libFixtureUmbrella.dylib"
consumer="$work/libFixtureConsumer.dylib"
xcrun ld -dylib -arch arm64 -platform_version macos 12.0 "$sdk_version" -fixup_chains \
  -install_name "$leaf" leaf.o -syslibroot "$sdk" -lSystem -o "$leaf"
xcrun ld -dylib -arch arm64 -platform_version macos 12.0 "$sdk_version" -fixup_chains \
  -install_name "$umbrella" umbrella.o -reexport_library "$leaf" \
  -syslibroot "$sdk" -lSystem -o "$umbrella"
xcrun ld -v -dylib -arch arm64 -platform_version macos 12.0 "$sdk_version" -fixup_chains \
  -install_name "$consumer" consumer.o "$umbrella" \
  -syslibroot "$sdk" -lSystem -o "$consumer"
python3 "$repo/tests/monterey-linked-reexports-check.py" "$consumer" "$umbrella" "$leaf" \
  --umbrella-install-name "$umbrella" --leaf-install-name "$leaf"
