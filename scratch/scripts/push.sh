#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
if [ -f build.env ]; then set -a; . ./build.env; set +a; fi
exec python3 scripts/push_bridge.py "$@"
