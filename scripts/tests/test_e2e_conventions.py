import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


class E2EConventionTests(unittest.TestCase):
    def test_manual_phone_scenario_uses_fixed_ignored_workspace(self):
        source = (ROOT / "scripts/e2e.py").read_text()
        self.assertIn("STATE = ROOT / 'e2e' / 'current'", source)
        self.assertIn("'--rm', '--name', 'roger-sshd'", source)
        self.assertNotIn("'caFingerprint': 'SHA256:' + 'A' * 43", source)
        ignored = (ROOT / ".gitignore").read_text().splitlines()
        self.assertIn("e2e/", ignored)

    def test_automated_sshd_container_is_ephemeral(self):
        source = (ROOT / "scripts/online-interop.py").read_text()
        self.assertIn("'docker', 'run', '-d', '--rm', '--name', name", source)


if __name__ == "__main__":
    unittest.main()
