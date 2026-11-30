#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ "$(uname -s)" != Darwin ]]; then
  echo "Roger PAM requires macOS." >&2
  exit 1
fi
mkdir -p build/pam
CGO_ENABLED=0 go build -o build/pam/roger-pam ./cmd/roger-pam
xcrun clang -std=c17 -Wall -Wextra -Werror -bundle -lpam \
  -Wl,-exported_symbol,_pam_sm_authenticate -Wl,-exported_symbol,_pam_sm_setcred \
  -o build/pam/pam_roger.so pam/pam_roger.c
