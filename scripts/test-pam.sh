#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
scripts/build-pam.sh
mkdir -p build/pam-test
xcrun clang -std=c17 -Wall -Wextra -Werror -o build/pam-test/probe pam/probe.c
build/pam-test/probe "$PWD/build/pam/pam_roger.so"
ROGER_TEST_OPENSSH=1 go test -race -shuffle=on ./internal/pamroger
