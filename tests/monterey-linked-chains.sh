#!/usr/bin/env bash
# Ordinary Apple ld -fixup_chains; never execute or upload these temporary images.
set -euo pipefail
test "$(uname -s)" = Darwin
test "$(uname -m)" = arm64
repo="$(cd "$(dirname "$0")/.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
cat > alpha.c <<'C'
int fixture_alpha_data = 11;
C
cat > beta.c <<'C'
int fixture_beta_data = 17;
C
cat > fixture.c <<'C'
extern int fixture_alpha_data;
extern int fixture_beta_data;
static int fixture_local_data = 23;
int *fixture_pointer_alpha = &fixture_alpha_data;
int *fixture_pointer_beta = &fixture_beta_data;
int *fixture_pointer_local = &fixture_local_data;
C
sdk="$(xcrun --sdk macosx --show-sdk-path)"
sdk_version="$(xcrun --sdk macosx --show-sdk-version)"
# This is the runner's installed SDK, not a Monterey SDK or native runtime.
printf 'Apple linker fixture uses host SDK %s (target macOS 12.0)\n' "$sdk_version"
xcrun clang --version
for unit in alpha beta fixture; do
  xcrun clang -target arm64-apple-macos12.0 -isysroot "$sdk" -fno-lto -O0 \
    -c "$unit.c" -o "$unit.o"
done
install_prefix=/__homebrew_monterey_fixture__
for entry in 'alpha Alpha' 'beta Beta'; do
  read -r src cap <<< "$entry"
  xcrun ld -dylib -arch arm64 -platform_version macos 12.0 "$sdk_version" -fixup_chains \
    -install_name "$install_prefix/lib$cap.dylib" "$src.o" -syslibroot "$sdk" -lSystem \
    -o "lib$src.dylib"
done
xcrun ld -v -dylib -arch arm64 -platform_version macos 12.0 "$sdk_version" -fixup_chains \
  -install_name "$install_prefix/libChainedConsumer.dylib" fixture.o \
  ./libalpha.dylib ./libbeta.dylib -syslibroot "$sdk" -lSystem -o chained-consumer.dylib
python3 "$repo/tests/monterey-linked-chains-check.py" \
  chained-consumer.dylib libalpha.dylib libbeta.dylib
