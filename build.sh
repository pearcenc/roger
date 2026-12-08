#!/bin/bash
# Build a source-distributed development app with the installed iPhone SDK.
set -euo pipefail
cd "$(dirname "$0")"
INSTALL=0
NEW_IDENTITY=0
for arg in "$@"; do
  case "$arg" in
    --install) INSTALL=1 ;;
    --new-identity) NEW_IDENTITY=1 ;;
    --help|-h) echo 'usage: ./build.sh [--install] [--new-identity]'; exit 0 ;;
    *) echo "Unknown option: $arg" >&2; exit 2 ;;
  esac
done
# Preserve even explicitly empty environment overrides when sourcing local config.
KEYS=(TEAM_ID BUNDLE_ID DEV_IDENTITY PROVISIONING_PROFILE DEVICE_ID APNS_ENVIRONMENT)
SAVED_KEYS=()
SAVED_VALUES=()
for key in "${KEYS[@]}"; do
  if declare -p "$key" >/dev/null 2>&1; then
    SAVED_KEYS[${#SAVED_KEYS[@]}]="$key"
    SAVED_VALUES[${#SAVED_VALUES[@]}]="${!key}"
  fi
done
if [ -f signing/local.config ]; then
  # This optional file contains local signing inputs.
  # shellcheck source=/dev/null
  . signing/local.config
fi
for ((i=0; i<${#SAVED_KEYS[@]}; i++)); do
  printf -v "${SAVED_KEYS[$i]}" '%s' "${SAVED_VALUES[$i]}"
done
export "${KEYS[@]}"
mkdir -p build/swift-cache
export CLANG_MODULE_CACHE_PATH="$PWD/build/swift-cache"
PREFLIGHT=(preflight)
if [ "$INSTALL" = 1 ]; then PREFLIGHT+=(--install); fi
if [ "$NEW_IDENTITY" = 1 ]; then PREFLIGHT+=(--new-identity); fi
# Identity refusal precedes profile validation, compilation, and signing.
swift scripts/signing.swift "${PREFLIGHT[@]}"
SDK="$(xcrun --sdk iphoneos --show-sdk-path)"
SDK_VERSION="$(xcrun --sdk iphoneos --show-sdk-version)"
FLAGS=(--scratch-path "$PWD/build/swift-ios" --product Roger --configuration release
  --triple arm64-apple-ios18.0 --sdk "$SDK"
  -Xlinker -platform_version -Xlinker ios -Xlinker 18.0 -Xlinker "$SDK_VERSION")
swift build "${FLAGS[@]}"
BIN="$(swift build "${FLAGS[@]}" --show-bin-path)"
scripts/render-logo.sh
swift scripts/signing.swift prepare "$BIN/Roger" "$SDK_VERSION"
# DEV_IDENTITY comes from local config or an environment override.
# shellcheck disable=SC2153
codesign --force --timestamp=none --sign "$DEV_IDENTITY" --entitlements build/Roger.entitlements build/Roger.app
swift scripts/signing.swift verify "${PREFLIGHT[@]:1}"
if [ "$INSTALL" = 1 ]; then
  xcrun devicectl device install app --device "$DEVICE_ID" build/Roger.app
  swift scripts/signing.swift record
fi
printf 'Built and verified build/Roger.app\n'
