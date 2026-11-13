#!/bin/bash
# Render the supplied SVG using native macOS Quick Look and CoreGraphics.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p build/logo-preview
python3 - <<'PY'
from pathlib import Path
import re
svg = Path('Resources/Logo.svg').read_text()
svg = re.sub(r'(<svg\b[^>]*\bwidth=")[^"]*(")', r'\g<1>1024\2', svg, count=1)
svg = re.sub(r'(<svg\b[^>]*\bheight=")[^"]*(")', r'\g<1>1024\2', svg, count=1)
Path('build/logo-preview/Logo1024.svg').write_text(svg)
PY
qlmanage -t -s 1024 -o "$PWD/build/logo-preview" "$PWD/build/logo-preview/Logo1024.svg"
CLANG_MODULE_CACHE_PATH="$PWD/build/clang-cache" swift scripts/export-logo.swift build/logo-preview/Logo1024.svg.png
