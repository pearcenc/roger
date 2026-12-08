#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."

flags=(-std=c17 -Wall -Wextra -Werror)
if [[ $# == 1 && "$1" == --sanitize ]]; then
  flags+=(-g -O1 -fno-omit-frame-pointer -fsanitize=address -fsanitize=undefined -fno-sanitize-recover=all)
elif [[ $# != 0 ]]; then
  printf 'Usage: %s [--sanitize]\n' "$0" >&2
  exit 2
fi

mkdir -p build/pam-test
tmp="$(mktemp -d "$PWD/build/pam-test/c.XXXXXXXX")"
trap 'chmod -R u+w "$tmp"; rm -rf "$tmp"' EXIT
mkdir "$tmp/fixture"
xcrun clang "${flags[@]}" -o "$tmp/bundle-test" pam/bundle_test.c pam/bundle.c
xcrun clang "${flags[@]}" -o "$tmp/wait-test" pam/wait_test.c pam/wait.c
"$tmp/bundle-test" "$tmp/fixture"
"$tmp/wait-test"
