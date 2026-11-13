#!/bin/bash
# The official SDK module is authenticated by Go's checksum database; the Wasm
# file is additionally pinned here. No provider credentials are read.
set -euo pipefail
cd "$(dirname "$0")/.."
VERSION=v0.4.1
SHA256=23d115f4ac7519b48172df3e8615945572dbda7033d51b44c9490fd533ae0f23
OUT="$PWD/build/onepassword"
mkdir -p "$OUT"
if [ ! -f "$OUT/core.wasm" ]; then
  MODULE_DIR="$(go mod download -json "github.com/1password/onepassword-sdk-go@$VERSION" | /usr/bin/plutil -extract Dir raw -o - -)"
  install -m 644 "$MODULE_DIR/internal/wasm/core.wasm" "$OUT/core.wasm"
fi
# A corrupt cached module is an error, never silently replaced.
printf '%s  %s\n' "$SHA256" "$OUT/core.wasm" | shasum -a 256 -c
printf '1Password SDK %s SHA256 %s\n' "$VERSION" "$SHA256"
