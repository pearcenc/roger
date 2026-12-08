#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."

diagnostics="$(mktemp)"
trap 'rm -f "$diagnostics"' EXIT
if ! git ls-files -z -- '*.swift' | xargs -0 swift format lint --no-color-diagnostics 2>"$diagnostics"; then
  cat "$diagnostics" >&2
  exit 1
fi

# Enforce shared rules without rewriting the project's indentation or line breaks.
awk '/: warning: \[(OrderedImports|TrailingWhitespace)\]/ { print; found = 1 } END { exit found }' "$diagnostics"
