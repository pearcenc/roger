#!/bin/bash
# Fetch 1Password's SDK core (Rust compiled to Wasm, an Extism plugin) from the
# official Go SDK module. Go checks the module against sum.golang.org; the file
# hash below pins the exact core this spike was written against.
# Output: build/onepassword/core.wasm (git-ignored), bundled by scripts/bundle.py.
set -euo pipefail
cd "$(dirname "$0")/.."
VERSION=v0.4.1
SHA256=23d115f4ac7519b48172df3e8615945572dbda7033d51b44c9490fd533ae0f23
OUT=build/onepassword
mkdir -p "$OUT"
if [ -f "$OUT/core.wasm" ] && echo "$SHA256  $OUT/core.wasm" | shasum -a 256 -c --status; then
  echo "core.wasm $VERSION already present"
  exit 0
fi
DIR="$(cd "$OUT" && GOMODCACHE="$PWD/gomod" GOFLAGS=-modcacherw GOTOOLCHAIN=local \
  go mod download -json "github.com/1password/onepassword-sdk-go@$VERSION" |
  python3 -c 'import json, sys; print(json.load(sys.stdin)["Dir"])')"
install -m 644 "$DIR/internal/wasm/core.wasm" "$OUT/core.wasm"
echo "$SHA256  $OUT/core.wasm" | shasum -a 256 -c
