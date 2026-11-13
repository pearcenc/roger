#!/bin/bash
# Public OpenSSH reference inputs are immutable unless explicitly refreshed.
set -euo pipefail
cd "$(dirname "$0")/.."
exec python3 fixtures/generate.py "$@"
