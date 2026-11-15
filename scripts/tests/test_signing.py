"""Provisioning and identity checks with synthetic certificates and stub tools.

No login keychain, Apple account, device or provider service is accessed.
"""
import base64
import copy
import datetime
import hashlib
import json
import os
from pathlib import Path
import plistlib
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
TEAM = 'ABCDE12345'
BUNDLE = 'com.example.roger'
DEVICE = '00000000-0000000000000001'


class SigningTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.shared = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.shared.cleanup)
        shared = Path(cls.shared.name)
        cls.helper = shared / 'signing-helper'
        env = {**os.environ, 'CLANG_MODULE_CACHE_PATH': str(ROOT / 'build/swift-cache')}
        subprocess.run(['swiftc', str(ROOT / 'scripts/signing.swift'), '-o', str(cls.helper)],
                       env=env, check=True, capture_output=True)
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
                        '-keyout', str(shared / 'key.pem'), '-out', str(shared / 'cert.pem'), '-days', '1',
                        '-nodes', '-subj', f'/CN=Apple Development: Synthetic Test/OU={TEAM}'],
                       check=True, capture_output=True)
        cls.cert_pem = (shared / 'cert.pem').read_bytes()
        cls.cert_der = subprocess.check_output(['openssl', 'x509', '-in', str(shared / 'cert.pem'), '-outform', 'DER'])
        cls.identity = hashlib.sha1(cls.cert_der).hexdigest().upper()

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        for name in ['scripts', 'signing', 'Resources', 'internal/version']:
            (self.root / name).mkdir(parents=True)
        (self.root / 'build/Roger.app').mkdir(parents=True)
        for name in ['scripts/signing.swift', 'signing/setup.sh', 'Resources/Roger.entitlements.in',
                     'Resources/policy.json', 'Resources/Info.plist', 'build.sh', 'internal/version/VERSION']:
            shutil.copy2(ROOT / name, self.root / name)
        self.bin = self.root / 'stubs'
        self.bin.mkdir()
        self.marker = self.root / 'security-invoked'
        self.stub('security', f'''import sys
from pathlib import Path
Path({str(self.marker)!r}).touch()
args = sys.argv[1:]
if args[:2] == ['cms', '-D']:
    sys.stdout.buffer.write(Path('profile.plist').read_bytes())
elif args[0] == 'find-identity':
    print('  1) {self.identity} "Apple Development: Synthetic Test ({TEAM})"')
elif args[0] == 'find-certificate':
    sys.stdout.buffer.write(Path('cert.pem').read_bytes())
else:
    sys.exit(70)
''')
        self.stub('xcrun', '''import json, sys
from pathlib import Path
args = sys.argv[1:]
assert args[:3] == ['devicectl', 'list', 'devices']
value = {'result': {'devices': [{'hardwareProperties': {'deviceType': 'iPhone', 'udid': '00000000-0000000000000001'}, 'deviceProperties': {'name': 'Synthetic phone'}}]}}
Path(args[args.index('--json-output') + 1]).write_text(json.dumps(value))
''')
        self.stub('asc', 'import sys\nsys.exit(1)\n')
        self.stub('codesign', '''import sys
from pathlib import Path
if '--entitlements' in sys.argv:
    sys.stdout.buffer.write(Path('signed.plist').read_bytes())
''')
        self.config = {
            'TEAM_ID': TEAM, 'BUNDLE_ID': BUNDLE, 'DEV_IDENTITY': self.identity,
            'PROVISIONING_PROFILE': str(self.root / 'profile.mobileprovision'), 'DEVICE_ID': DEVICE,
            'APNS_ENVIRONMENT': 'development', 'POLICY_FILE': str(self.root / 'Resources/policy.json'),
        }
        self.env = {k: v for k, v in os.environ.items() if k not in self.config}
        self.env.update(self.config)
        self.env['PATH'] = str(self.bin) + ':' + os.environ['PATH']
        self.env['CLANG_MODULE_CACHE_PATH'] = str(ROOT / 'build/swift-cache')
        self.profile = {
            'ApplicationIdentifierPrefix': [TEAM], 'TeamIdentifier': [TEAM],
            'ExpirationDate': datetime.datetime.now() + datetime.timedelta(days=1),
            'DeveloperCertificates': [self.cert_der], 'ProvisionedDevices': [DEVICE],
            'Entitlements': {'application-identifier': TEAM + '.' + BUNDLE,
                             'com.apple.developer.team-identifier': TEAM, 'get-task-allow': True,
                             'keychain-access-groups': [TEAM + '.*'], 'aps-environment': 'development'},
        }
        (self.root / 'cert.pem').write_bytes(self.cert_pem)
        (self.root / 'profile.mobileprovision').write_bytes(b'synthetic-cms-profile')
        (self.root / 'build/Roger.app/embedded.mobileprovision').write_bytes(b'synthetic-cms-profile')
        self.save_profile()

    def stub(self, name, text):
        path = self.bin / name
        path.write_text('#!' + shutil.which('python3') + '\n' + text)
        path.chmod(0o755)

    def save_profile(self):
        (self.root / 'profile.plist').write_bytes(plistlib.dumps(self.profile))

    def call(self, *args, env=None, input=None):
        return subprocess.run(args, cwd=self.root, env=env or self.env, input=input,
                              text=True, capture_output=True, timeout=30)

    def helper_call(self, *args):
        return self.call(str(self.helper), *args)

    def assertFails(self, result, message):
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn(message, result.stderr)

    def test_valid_development_profile(self):
        result = self.helper_call('preflight', '--install')
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_legacy_prefix_rejected(self):
        self.profile['ApplicationIdentifierPrefix'] = ['OLDPREFIX1']
        self.save_profile()
        self.assertFails(self.helper_call('preflight'), 'register a new bundle ID')

    def test_wrong_expired_or_uncovered_profile(self):
        for name, edit, message in [
            ('expiry', lambda p: p.update(ExpirationDate=datetime.datetime(2000, 1, 1)), 'expired'),
            ('device', lambda p: p.update(ProvisionedDevices=[]), 'DEVICE_ID'),
            ('certificate', lambda p: p.update(DeveloperCertificates=[]), 'DEV_IDENTITY'),
            ('app-id', lambda p: p['Entitlements'].update({'application-identifier': TEAM + '.*'}), 'application identifier'),
            ('push', lambda p: p['Entitlements'].update({'aps-environment': 'production'}), 'APNS_ENVIRONMENT'),
        ]:
            with self.subTest(name=name):
                original = copy.deepcopy(self.profile)
                edit(self.profile)
                self.save_profile()
                self.assertFails(self.helper_call('preflight', '--install'), message)
                self.profile = original

    def test_changed_identity_refused_before_profile_access(self):
        (self.root / 'signing/installed').write_text(json.dumps({DEVICE: {'TEAM_ID': TEAM, 'BUNDLE_ID': 'com.old.roger'}}))
        result = self.helper_call('preflight', '--install')
        self.assertFails(result, '--new-identity')
        self.assertFalse(self.marker.exists())
        allowed = self.helper_call('preflight', '--install', '--new-identity')
        self.assertEqual(allowed.returncode, 0, allowed.stderr)
        self.assertIn('loses access', allowed.stdout)

    def test_multiple_groups_and_placeholders_rejected(self):
        path = self.root / 'Resources/Roger.entitlements.in'
        original = path.read_text()
        path.write_text(original.replace('</array>', '<string>another.group</string></array>'))
        self.assertFails(self.helper_call('preflight'), 'exactly the app')
        path.write_text(original.replace('@TEAM_ID@', '@UNFILLED@'))
        self.assertFails(self.helper_call('preflight'), 'Unfilled entitlement placeholder')

    def test_missing_inputs_named(self):
        env = {k: v for k, v in self.env.items() if k not in self.config}
        result = self.call('/bin/bash', 'build.sh', '--install', env=env)
        self.assertFails(result, 'signing/setup.sh')
        for key in ['TEAM_ID', 'BUNDLE_ID', 'DEV_IDENTITY', 'PROVISIONING_PROFILE', 'DEVICE_ID', 'POLICY_FILE']:
            self.assertIn(key, result.stderr)

    def test_environment_overrides_config_even_when_empty(self):
        config = self.root / 'signing/local.config'
        config.write_text("BUNDLE_ID='com.file.roger'\nAPNS_ENVIRONMENT='production'\n")
        # Stop at the SDK lookup after preflight has accepted environment values.
        self.stub('xcrun', 'import sys\nsys.exit(83)\n')
        result = self.call('/bin/bash', 'build.sh')
        self.assertEqual(result.returncode, 83, result.stderr)
        self.env['APNS_ENVIRONMENT'] = ''
        self.profile['Entitlements'].pop('aps-environment')
        self.save_profile()
        result = self.call('/bin/bash', 'build.sh')
        self.assertEqual(result.returncode, 83, result.stderr)

    def test_setup_derives_team_and_bundle_and_protects_config(self):
        result = self.call('/bin/bash', 'signing/setup.sh', input='com.example\n' + str(self.root / 'profile.mobileprovision') + '\n')
        self.assertEqual(result.returncode, 0, result.stderr)
        config = self.root / 'signing/local.config'
        text = config.read_text()
        self.assertIn(f"TEAM_ID='{TEAM}'", text)
        self.assertIn(f"BUNDLE_ID='{BUNDLE}'", text)
        self.assertEqual(config.stat().st_mode & 0o777, 0o600)
        self.marker.unlink()
        self.assertFails(self.call('/bin/bash', 'signing/setup.sh'), '--force')
        self.assertFalse(self.marker.exists())

    def test_automatic_provisioning_with_modern_device_schema(self):
        self.stub('xcrun', """import json, sys
from pathlib import Path
args = sys.argv[1:]
value = {'result': {'devices': [
    {'properties': {'hardware': {'deviceType': 'iPhone', 'reality': 'simulated', 'udid': 'SIMULATOR'}, 'state': {'name': 'Simulator'}}},
    {'properties': {'hardware': {'deviceType': 'iPhone', 'reality': 'physical', 'udid': '00000000-0000000000000001'}, 'state': {'name': 'Synthetic phone'}}}
]}}
Path(args[args.index('--json-output') + 1]).write_text(json.dumps(value))
""")
        self.stub('asc', f"""import json, sys
from pathlib import Path
args = sys.argv[1:]
with open('asc-calls.jsonl', 'a') as out:
    out.write(json.dumps(args) + '\\n')
if args[:2] == ['certificates', 'list']:
    value = {{'data': [{{'id': 'cert-id', 'attributes': {{'certificateContent': {base64.b64encode(self.cert_der).decode()!r}}}}}]}}
elif args[:2] in [['bundle-ids', 'list'], ['devices', 'list']]:
    value = {{'data': []}}
elif args[:2] == ['profiles', 'download']:
    Path(args[args.index('--output') + 1]).write_bytes(b'synthetic-cms-profile')
    value = {{}}
else:
    value = {{'data': {{'id': 'synthetic-resource-id'}}}}
print(json.dumps(value))
""")
        result = self.call('/bin/bash', 'signing/setup.sh', input='com.example\n')
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = [json.loads(line) for line in (self.root / 'asc-calls.jsonl').read_text().splitlines()]
        self.assertTrue(any('PUSH_NOTIFICATIONS' in c for c in calls))
        self.assertTrue(any(c[:2] == ['devices', 'register'] and DEVICE in c for c in calls))
        self.assertTrue(any(c[:2] == ['profiles', 'download'] for c in calls))
        self.assertNotIn('SIMULATOR', (self.root / 'signing/local.config').read_text())

    def prepare_bundle_inputs(self):
        self.stub('xcrun', """import plistlib, sys
from pathlib import Path
assert sys.argv[1] == 'actool'
Path('build/icon-info.plist').write_bytes(plistlib.dumps({'CFBundleIconName': 'RogerIcon'}))
""")
        (self.root / 'build/AppLogo.png').write_bytes(b'synthetic-logo')
        (self.root / 'binary').write_bytes(b'synthetic-executable')

    def test_bundle_copies_policy_exactly_and_removes_stale_core(self):
        self.prepare_bundle_inputs()
        (self.root / 'build/Roger.app/OnePasswordCore.wasm').write_bytes(b'stale')
        result = self.helper_call('prepare', str(self.root / 'binary'), '27.2')
        self.assertEqual(result.returncode, 0, result.stderr)
        app = self.root / 'build/Roger.app'
        self.assertEqual((app / 'policy.json').read_bytes(), (self.root / 'Resources/policy.json').read_bytes())
        self.assertFalse((app / 'OnePasswordCore.wasm').exists())
        self.assertIn(hashlib.sha256((app / 'policy.json').read_bytes()).hexdigest(), result.stdout)
        info = plistlib.loads((app / 'Info.plist').read_bytes())
        self.assertEqual(info['CFBundleDisplayName'], 'Roger')
        self.assertEqual(info['CFBundleShortVersionString'], (self.root / 'internal/version/VERSION').read_text().strip())
        self.assertEqual(info['CFBundleIdentifier'], BUNDLE)
        self.assertEqual(info['RogerAPNSEnvironment'], self.env['APNS_ENVIRONMENT'])
        entitlements = plistlib.loads((self.root / 'build/Roger.entitlements').read_bytes())
        self.assertEqual(entitlements['keychain-access-groups'], [TEAM + '.' + BUNDLE])

    def test_vault_bundle_includes_verified_core_and_license(self):
        self.prepare_bundle_inputs()
        self.stage_vendored_core()
        policy = {'v': 1, 'requesters': [], 'hosts': [{'id': 'synthetic-vault', 'kind': 'vault'}]}
        (self.root / 'Resources/policy.json').write_text(json.dumps(policy))
        result = self.helper_call('prepare', str(self.root / 'binary'), '27.2')
        self.assertEqual(result.returncode, 0, result.stderr)
        app = self.root / 'build/Roger.app'
        vendored = self.root / 'third_party/onepassword'
        self.assertEqual((app / 'OnePasswordCore.wasm').read_bytes(), (vendored / 'core.wasm').read_bytes())
        self.assertEqual((app / 'OnePasswordCore.LICENSE').read_bytes(), (vendored / 'LICENSE').read_bytes())

    def test_signed_entitlements_and_install_record(self):
        ent = copy.deepcopy(self.profile['Entitlements'])
        ent['keychain-access-groups'] = [TEAM + '.' + BUNDLE]
        (self.root / 'signed.plist').write_bytes(plistlib.dumps(ent))
        result = self.helper_call('verify', '--install')
        self.assertEqual(result.returncode, 0, result.stderr)
        ent['keychain-access-groups'].append('other.group')
        (self.root / 'signed.plist').write_bytes(plistlib.dumps(ent))
        self.assertFails(self.helper_call('verify'), 'Signed entitlements')
        self.assertEqual(self.helper_call('record').returncode, 0)
        self.assertEqual(json.loads((self.root / 'signing/installed').read_text()),
                         {DEVICE: {'TEAM_ID': TEAM, 'BUNDLE_ID': BUNDLE}})

    def stage_vendored_core(self):
        shutil.copy2(ROOT / 'scripts/fetch-op-core.sh', self.root / 'scripts/fetch-op-core.sh')
        shutil.copytree(ROOT / 'third_party/onepassword', self.root / 'third_party/onepassword')
        self.stub('go', "raise SystemExit('network fetch forbidden in a vendored build')\n")

    def test_vendored_core_stages_without_go(self):
        self.stage_vendored_core()
        result = self.call('/bin/bash', 'scripts/fetch-op-core.sh')
        self.assertEqual(result.returncode, 0, result.stderr)
        source = self.root / 'third_party/onepassword/core.wasm'
        staged = self.root / 'build/onepassword/core.wasm'
        self.assertEqual(staged.read_bytes(), source.read_bytes())
        self.assertEqual(self.call('/bin/bash', 'scripts/fetch-op-core.sh').returncode, 0)

    def test_vendored_core_digest_mismatch_fails_even_with_good_cache(self):
        self.stage_vendored_core()
        self.assertEqual(self.call('/bin/bash', 'scripts/fetch-op-core.sh').returncode, 0)
        source = self.root / 'third_party/onepassword/core.wasm'
        source.write_bytes(b'corrupt')
        self.assertFails(self.call('/bin/bash', 'scripts/fetch-op-core.sh'), 'checksum')
        self.assertEqual(source.read_bytes(), b'corrupt')

    def test_cached_core_digest_mismatch_fails(self):
        self.stage_vendored_core()
        path = self.root / 'build/onepassword/core.wasm'
        path.parent.mkdir()
        path.write_bytes(b'corrupt')
        result = self.call('/bin/bash', 'scripts/fetch-op-core.sh')
        self.assertFails(result, 'checksum')
        self.assertEqual(path.read_bytes(), b'corrupt')


if __name__ == '__main__':
    unittest.main()
