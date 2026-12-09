#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
host_only=false
if (( $# > 0 )); then
  if [[ $# != 1 || $1 != --host-only ]]; then
    printf 'usage: %s [--host-only]\n' "$0" >&2
    exit 2
  fi
  host_only=true
fi
export CLANG_MODULE_CACHE_PATH="$PWD/build/swift-cache"
mkdir -p "$CLANG_MODULE_CACHE_PATH"
scripts/fetch-op-core.sh
swift_test_mode=plain
if [[ "${ROGER_CI_COVERAGE:-0}" == 1 ]]; then
  swift_test_mode=coverage
  mkdir -p build/coverage
  swift test --enable-code-coverage
  products="$(swift build --show-bin-path)"
  objects=()
  for bundle in "$products"/*.xctest; do
    name="${bundle##*/}"
    objects+=(-object "$bundle/Contents/MacOS/${name%.xctest}")
  done
  xcrun llvm-cov export -summary-only -instr-profile "$products/codecov/default.profdata" \
    "${objects[@]}" > build/coverage/swift.json
  python3 scripts/check-coverage.py swift build/coverage/swift.json
else
  swift test
fi
fixture_args=(--check --reuse-swift-tests "$swift_test_mode")
if [[ "$host_only" == true ]]; then
  fixture_args+=(--producer swift)
else
  scripts/build-unsigned-iphone.sh
  python3 -m unittest discover -s scripts/tests -v
fi
./fixtures/generate.sh "${fixture_args[@]}"
git diff --exit-code -- fixtures Package.resolved
