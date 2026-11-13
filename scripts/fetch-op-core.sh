#!/bin/bash
# Verify and stage the vendored public SDK core. No network or credentials.
# The script name is retained for existing build entry points.
set -euo pipefail
cd "$(dirname "$0")/.."
VERSION=v0.4.1
SHA256=23d115f4ac7519b48172df3e8615945572dbda7033d51b44c9490fd533ae0f23
SOURCE="$PWD/third_party/onepassword/core.wasm"
OUT="$PWD/build/onepassword"
# Always authenticate the tracked source, even when a staged copy already exists.
printf '%s  %s\n' "$SHA256" "$SOURCE" | shasum -a 256 -c
mkdir -p "$OUT"
if [ ! -f "$OUT/core.wasm" ]; then
  install -m 644 "$SOURCE" "$OUT/core.wasm"
fi
# A corrupt or outdated staged module is an error, never silently replaced.
printf '%s  %s\n' "$SHA256" "$OUT/core.wasm" | shasum -a 256 -c
printf '1Password SDK %s SHA256 %s\n' "$VERSION" "$SHA256"
