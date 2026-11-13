#!/bin/bash
# Compatible with the system Bash 3.2; only macOS/Xcode tools are required.
set -euo pipefail
cd "$(dirname "$0")/.."
case "${1:-}" in
  '') ;;
  --force) ;;
  *) echo 'usage: ./signing/setup.sh [--force]' >&2; exit 2 ;;
esac
if [ -e signing/local.config ] && [ "${1:-}" != --force ]; then
  echo 'signing/local.config exists; use --force to replace it.' >&2
  exit 1
fi
mkdir -p build/swift-cache
export CLANG_MODULE_CACHE_PATH="$PWD/build/swift-cache"
exec swift scripts/signing.swift setup "${1:-}"
