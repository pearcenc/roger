#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ "$(uname -s)" != Darwin ]]; then
  echo "Roger PAM requires macOS." >&2
  exit 1
fi
bundle="$PWD/build/pam/libexec/roger"
mkdir -p "$bundle"
CGO_ENABLED=0 go build -o "$bundle/roger-pam" ./cmd/roger-pam
scripts/build-pam-module.sh "$bundle" xcrun clang
