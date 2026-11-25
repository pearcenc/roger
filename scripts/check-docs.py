#!/usr/bin/env python3
"""Check local Markdown links/anchors and the file-based issue tracker."""
from pathlib import Path
import re
import sys
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]
ISSUE = re.compile(r'(\d{4})-(feature|story|bug)-(low|med|high)-(new|in-progress|paused|closed)-[a-z0-9]+(?:-[a-z0-9]+)*\.md')


def prose(text):
    return re.sub(r'^\s*(`{3,}|~{3,}).*?^\s*\1\s*$', '', text, flags=re.M | re.S)


def anchors(path):
    seen = {}
    result = set()
    for heading in re.findall(r'^#{1,6}\s+(.+?)\s*#*$', prose(path.read_text()), re.M):
        slug = re.sub(r'[^\w\- ]', '', heading.lower()).replace(' ', '-')
        index = seen.get(slug, 0)
        seen[slug] = index + 1
        result.add(slug + (f'-{index}' if index else ''))
    return result


def check(root):
    errors = []
    files = {root / 'README.md', root / 'AGENTS.md'}
    for directory in ['docs', 'issues', 'signing', 'fixtures', 'third_party']:
        files.update((root / directory).rglob('*.md'))
    for path in sorted(p for p in files if p.exists()):
        for target in re.findall(r'!?\[[^\]\n]*\]\(([^)\n]+)\)', prose(path.read_text())):
            target = target.strip().split(' "', 1)[0].strip('<>')
            parts = urlsplit(target)
            if parts.scheme or parts.netloc:
                continue
            local = (path.parent / unquote(parts.path)).resolve() if parts.path else path
            if not local.exists():
                errors.append(f'{path.relative_to(root)}: missing link {target}')
            elif parts.fragment and local.suffix == '.md' and unquote(parts.fragment) not in anchors(local):
                errors.append(f'{path.relative_to(root)}: missing anchor {target}')
    issues = root / 'issues'
    try:
        value = (issues / 'NEXT_ID').read_text().strip()
        if re.fullmatch(r'\d{4}', value) is None or int(value) < 1:
            raise ValueError('invalid NEXT_ID')
        next_id = int(value)
    except (OSError, ValueError):
        errors.append('issues/NEXT_ID must contain the next unused four-digit ID')
        return errors
    ids = {}
    edges = {}
    for path in sorted(issues.glob('*.md')):
        if path.name == 'README.md':
            continue
        match = ISSUE.fullmatch(path.name)
        if not match:
            errors.append(f'issues/{path.name}: invalid issue filename')
            continue
        number = int(match[1])
        if number < 1 or number >= next_id or number in ids:
            errors.append(f'issues/{path.name}: duplicate or unallocated ID')
        ids[number] = path
        body = path.read_text()
        if not body.startswith(f'# {number:04d} — '):
            errors.append(f'issues/{path.name}: heading must start with the issue number')
        dependencies = re.search(r'^\*\*Depends on:\*\* (.+)$', body, re.M)
        edges[number] = []
        if dependencies:
            values = dependencies[1].split(', ')
            if any(re.fullmatch(r'#\d{4}', v) is None for v in values):
                errors.append(f'issues/{path.name}: dependencies must be issue numbers')
            else:
                edges[number] = [int(v[1:]) for v in values]
                if any(v < 1 or v >= next_id for v in edges[number]):
                    errors.append(f'issues/{path.name}: dependency ID was not allocated')
    visiting, visited = set(), set()

    def visit(number):
        if number in visiting:
            errors.append(f'issue #{number:04d}: cyclic dependencies')
            return
        if number in visited:
            return
        visiting.add(number)
        for dependency in edges.get(number, []):
            visit(dependency)
        visiting.remove(number)
        visited.add(number)

    for number in edges:
        visit(number)
    return errors


if __name__ == '__main__':
    failures = check(ROOT)
    for failure in failures:
        print(failure, file=sys.stderr)
    if failures:
        sys.exit(1)
    print('Documentation links and issue tracker checked')
