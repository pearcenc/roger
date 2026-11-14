#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
exec python3 scripts/e2e.py "$@"
