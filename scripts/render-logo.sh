#!/bin/bash
# Quick Look preserves a small SVG's intrinsic size inside its large thumbnail.
# Render a temporary copy at icon resolution while retaining the original viewBox.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p build/logo-preview
python3 - <<'PY'
from pathlib import Path
import re
source = Path('Resources/Logo.svg').read_text()
for attribute in ('width', 'height'):
    source, count = re.subn(r'(<svg\b[^>]*\b' + attribute + r'=")[^"]*(")', r'\g<1>1024\2', source, count=1)
    if count != 1:
        raise SystemExit('Logo.svg must declare intrinsic width and height')
Path('build/logo-preview/Logo1024.svg').write_text(source)
PY
qlmanage -t -s 1024 -o "$PWD/build/logo-preview" "$PWD/build/logo-preview/Logo1024.svg" >/dev/null
swift scripts/icons.swift build/logo-preview/Logo1024.svg.png
