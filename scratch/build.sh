#!/bin/bash
# SwiftPM → iPhone app. No Xcode project. build.env is local and gitignored.
set -euo pipefail
cd "$(dirname "$0")"
if [ -f build.env ]; then
  set -a
  . ./build.env
  set +a
fi
MODE="${1:---build}"
case "$MODE" in --build|--install|--unsigned) ;; *) echo 'usage: ./build.sh [--build|--install|--unsigned]' >&2; exit 2 ;; esac
SDK="$(xcrun --sdk iphoneos --show-sdk-path)"
SDK_VERSION="$(xcrun --sdk iphoneos --show-sdk-version)"
export CLANG_MODULE_CACHE_PATH="${CLANG_MODULE_CACHE_PATH:-$PWD/build/clang-cache}"
FLAGS=(--disable-sandbox --scratch-path "$PWD/build/swift-ios" --product Rogers -c "${ROGERS_CONFIGURATION:-debug}"
  --triple arm64-apple-ios18.0 --sdk "$SDK"
  -Xlinker -platform_version -Xlinker ios -Xlinker 18.0 -Xlinker "$SDK_VERSION")
scripts/fetch-op-core.sh
swift build "${FLAGS[@]}"
BIN="$(swift build "${FLAGS[@]}" --show-bin-path)"
python3 scripts/bundle.py "$BIN/Rogers" "$SDK_VERSION" "$MODE"
if [ "$MODE" = --install ]; then
  : "${ROGERS_DEVICE_ID:?Set ROGERS_DEVICE_ID to the paired phone UDID}"
  xcrun devicectl device install app --device "$ROGERS_DEVICE_ID" build/Rogers.app
  if ! xcrun devicectl device process launch --device "$ROGERS_DEVICE_ID" "${ROGERS_BUNDLE_ID:-com.example.rogers.spike}"; then
    echo "App installed; automatic launch failed. Unlock the phone and open Roger manually." >&2
  fi
fi
