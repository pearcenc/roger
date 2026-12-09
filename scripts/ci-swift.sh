#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
export CLANG_MODULE_CACHE_PATH="$PWD/build/swift-cache"
mkdir -p "$CLANG_MODULE_CACHE_PATH"
scripts/fetch-op-core.sh
swift build
if [[ "${ROGER_CI_COVERAGE:-0}" == 1 ]]; then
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
scripts/build-unsigned-iphone.sh
python3 -m unittest discover -s scripts/tests -v
./fixtures/generate.sh --check
git diff --exit-code -- fixtures Package.resolved
