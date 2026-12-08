"""Report first-party test coverage and enforce a 70% aggregate minimum."""

import argparse
from collections import defaultdict
import json
import os
from pathlib import Path
import sys


def go_coverage(path):
    blocks = {}
    with path.open() as profile:
        if profile.readline().strip() != 'mode: atomic':
            raise ValueError('expected an atomic Go coverage profile')
        for line in profile:
            location, statements, count = line.split()
            # Cross-package instrumentation can report a block in several test binaries.
            blocks[location] = (int(statements), int(count) > 0 or blocks.get(location, (0, False))[1])
    return {'All Go packages': (
        sum(size for size, hit in blocks.values() if hit),
        sum(size for size, _ in blocks.values()),
    )}


def swift_coverage(path):
    sources = Path(__file__).resolve().parents[1] / 'Sources'
    totals = defaultdict(lambda: [0, 0])
    files = set()
    for dataset in json.loads(path.read_text())['data']:
        for item in dataset['files']:
            filename = Path(item['filename'])
            if not filename.is_relative_to(sources):
                continue
            if filename in files:
                raise ValueError(f'duplicate Swift coverage mapping for {filename}')
            files.add(filename)
            target = filename.relative_to(sources).parts[0]
            lines = item['summary']['lines']
            totals[target][0] += lines['covered']
            totals[target][1] += lines['count']
    missing = {'AWSAuth', 'OnePasswordCore', 'Roger', 'RogerCore'} - totals.keys()
    if missing:
        raise ValueError(f'missing Swift coverage for {", ".join(sorted(missing))}')
    return totals


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('language', choices=('go', 'swift'))
    parser.add_argument('profile', type=Path)
    args = parser.parse_args()
    unit = 'statements' if args.language == 'go' else 'lines'
    read = go_coverage if args.language == 'go' else swift_coverage
    try:
        totals = read(args.profile)
        if not all(total > 0 for _, total in totals.values()):
            raise ValueError('empty coverage data')
    except (OSError, ValueError, KeyError) as error:
        sys.exit(f'Invalid {args.language} coverage data: {error}')

    covered = sum(hit for hit, _ in totals.values())
    total = sum(size for _, size in totals.values())
    rate = f'{covered / total:.2%}'
    passed = covered * 100 >= total * 70
    report = [f'### {args.language.title()} coverage', '']
    if len(totals) > 1:
        for name, (hit, size) in sorted(totals.items()):
            report.append(f'- {name}: {hit / size:.2%} ({hit}/{size} {unit})')
    report.append(f'- Total: {rate} ({covered}/{total} {unit}, minimum 70%)')
    text = '\n'.join(report) + '\n'
    print(text, end='')
    if summary := os.getenv('GITHUB_STEP_SUMMARY'):
        with open(summary, 'a') as output:
            output.write(text)
    if outputs := os.getenv('GITHUB_OUTPUT'):
        with open(outputs, 'a') as output:
            output.write(f"coverage_rate={rate}\ncoverage_outcome={'success' if passed else 'failure'}\n")
    return int(not passed)


if __name__ == '__main__':
    sys.exit(main())
