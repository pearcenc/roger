#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
scripts/build-pam.sh
mkdir -p build/pam-test
xcrun clang -std=c17 -Wall -Wextra -Werror -o build/pam-test/probe pam/probe.c pam/bundle.c
bundle="$PWD/build/pam/libexec/roger"
bash scripts/test-pam-callback.sh "$bundle"
build/pam-test/probe "$bundle/pam_roger.so" "$bundle/roger-pam"
xcrun clang -std=c17 -Wall -Wextra -Werror -o build/pam-test/bundle-test pam/bundle_test.c pam/bundle.c
xcrun clang -std=c17 -Wall -Wextra -Werror -o build/pam-test/wait-test pam/wait_test.c pam/wait.c
fixture="$(mktemp -d "$PWD/build/pam-test/bundle.XXXXXXXX")"
trap 'chmod -R u+w "$fixture"; rm -rf "$fixture"' EXIT
build/pam-test/bundle-test "$fixture"
build/pam-test/wait-test
ROGER_TEST_OPENSSH=1 go test -race -shuffle=on ./internal/pamroger
