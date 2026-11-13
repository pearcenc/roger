#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
export CLANG_MODULE_CACHE_PATH="$PWD/build/swift-cache"
mkdir -p "$CLANG_MODULE_CACHE_PATH"
scripts/fetch-op-core.sh
swift build
swift test
SDK="$(xcrun --sdk iphoneos --show-sdk-path)"
SDK_VERSION="$(xcrun --sdk iphoneos --show-sdk-version)"
# No credentials or device: compile the actual iPhone target without signing it.
swift build --scratch-path build/swift-ios --configuration release --product Rogers \
  --triple arm64-apple-ios18.0 --sdk "$SDK" \
  -Xlinker -platform_version -Xlinker ios -Xlinker 18.0 -Xlinker "$SDK_VERSION"
python3 -m unittest discover -s scripts/tests -v
./fixtures/generate.sh --check
git diff --exit-code -- fixtures Package.resolved
