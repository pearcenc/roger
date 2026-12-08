#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."

export CLANG_MODULE_CACHE_PATH="${CLANG_MODULE_CACHE_PATH:-$PWD/build/swift-cache}"
mkdir -p "$CLANG_MODULE_CACHE_PATH"
sdk="$(xcrun --sdk iphoneos --show-sdk-path)"
sdk_version="$(xcrun --sdk iphoneos --show-sdk-version)"
swift build --scratch-path build/swift-ios --configuration release --product Roger \
  --triple arm64-apple-ios18.0 --sdk "$sdk" \
  -Xlinker -platform_version -Xlinker ios -Xlinker 18.0 -Xlinker "$sdk_version"
