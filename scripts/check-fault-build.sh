#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
CGO_ENABLED=0 go build -o "$work/roger-broker" ./cmd/roger-broker
go tool nm "$work/roger-broker" > "$work/symbols"
strings "$work/roger-broker" > "$work/strings"
if grep -q 'broker.\(resultFault\|fileFault\)' "$work/symbols" || grep -q 'ROGER_FAULT' "$work/strings"; then
  echo 'release binary contains fault injection code' >&2
  exit 1
fi
CGO_ENABLED=0 go build -tags faultinject -o "$work/roger-broker-fault" ./cmd/roger-broker
go tool nm "$work/roger-broker-fault" > "$work/fault-symbols"
grep -q 'broker.resultFault' "$work/fault-symbols"
