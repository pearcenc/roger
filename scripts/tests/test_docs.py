"""Checks for broken documentation and ambiguous issue dependencies."""
import importlib.util
from pathlib import Path
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location('check_docs', Path(__file__).resolve().parents[1] / 'check-docs.py')
CHECKER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECKER)


class DocumentationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / 'issues').mkdir()
        (self.root / 'issues/NEXT_ID').write_text('0003\n')

    def issue(self, number, dependency=''):
        path = self.root / f'issues/{number:04d}-story-med-new-example.md'
        path.write_text(f'# {number:04d} — Example\n\n' + dependency)

    def test_relative_links_and_anchors(self):
        (self.root / 'README.md').write_text('[Guide](guide.md#valid-heading)\n')
        self.assertTrue(any('missing link' in e for e in CHECKER.check(self.root)))
        (self.root / 'guide.md').write_text('# Wrong heading\n')
        self.assertTrue(any('missing anchor' in e for e in CHECKER.check(self.root)))
        (self.root / 'guide.md').write_text('# Valid heading\n')
        self.assertEqual(CHECKER.check(self.root), [])

    def test_duplicate_and_unallocated_ids_and_cycles(self):
        self.issue(1, '**Depends on:** #0002\n')
        self.issue(2, '**Depends on:** #0001\n')
        self.assertTrue(any('cyclic' in e for e in CHECKER.check(self.root)))
        self.issue(2, '**Depends on:** #0003\n')
        self.assertTrue(any('not allocated' in e for e in CHECKER.check(self.root)))
        self.issue(2)
        (self.root / 'issues/0002-bug-low-new-duplicate.md').write_text('# 0002 — Duplicate\n')
        self.assertTrue(any('duplicate' in e for e in CHECKER.check(self.root)))

    def test_pruned_dependency_id_remains_reserved(self):
        self.issue(2, '**Depends on:** #0001\n')
        self.assertEqual(CHECKER.check(self.root), [])
