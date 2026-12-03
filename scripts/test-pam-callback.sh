#!/bin/bash
set -euo pipefail

bundle="$(cd "$1" && pwd -P)"
test -x "$bundle/roger-callback-shell"
fixture="$(mktemp -d)"
trap 'rm -rf "$fixture"' EXIT
fixture="$(cd "$fixture" && pwd -P)"
mkdir "$fixture/relocated bundle"
cp "$bundle/roger-callback-shell" "$fixture/relocated bundle/roger-callback-shell"
cat >"$fixture/relocated bundle/roger-pam" <<'EOF'
#!/bin/sh
[ "$#" -eq 1 ] && [ "$1" = callback ] || exit 98
printf '%s\n' "$SSH_USER_AUTH"
exit 37
EOF
chmod 0755 "$fixture/relocated bundle/roger-pam"

check_callback() {
  local output status=0
  output="$(SSH_USER_AUTH='synthetic auth record' "$@")" || status=$?
  test "$status" -eq 37
  test "$output" = 'synthetic auth record'
}

cd "$fixture/relocated bundle"
check_callback "$PWD/roger-callback-shell" -c 'exit 99'
check_callback ./roger-callback-shell --version ''
check_callback ./roger-callback-shell
