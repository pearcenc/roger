#!/usr/bin/env python3
"""Assemble the spike bundle and validate development provisioning inputs."""
import datetime
import fnmatch
import hashlib
import os
from pathlib import Path
import plistlib
import shutil
import subprocess
import sys

binary, sdk_version, mode = sys.argv[1:]
app = Path('build/Rogers.app')
app.mkdir(parents=True, exist_ok=True)
shutil.copy2(binary, app / 'Rogers')
bundle_id = os.environ.get('ROGERS_BUNDLE_ID', 'com.example.rogers.spike')
info = dict(CFBundleExecutable='Rogers', CFBundleIdentifier=bundle_id,
            CFBundleName='Roger', CFBundleDisplayName=os.environ.get('ROGERS_DISPLAY_NAME', 'Roger'),
            CFBundlePackageType='APPL', CFBundleInfoDictionaryVersion='6.0',
            CFBundleShortVersionString='0.1.0', CFBundleVersion=datetime.datetime.now().strftime('%Y%m%d%H%M%S'),
            MinimumOSVersion='18.0', LSRequiresIPhoneOS=True, UIDeviceFamily=[1],
            UIRequiredDeviceCapabilities=['arm64'], UILaunchScreen={},
            UIApplicationSceneManifest={'UIApplicationSupportsMultipleScenes': False},
            UISupportedInterfaceOrientations=['UIInterfaceOrientationPortrait'],
            NSFaceIDUsageDescription='Approve a short-lived SSH certificate with the phone’s test CA.',
            CFBundleSupportedPlatforms=['iPhoneOS'], DTPlatformName='iphoneos',
            DTPlatformVersion=sdk_version, DTSDKName='iphoneos' + sdk_version,
            UIFileSharingEnabled=True, LSSupportsOpeningDocumentsInPlace=True)
info['RogerAPNsEnvironment'] = os.environ.get('ROGERS_APNS_ENVIRONMENT', 'disabled')
(app / 'Info.plist').write_bytes(plistlib.dumps(info))
# Compile the supplied logo into Apple's app icon asset format.
import json
catalog = Path('build/RogerIcons.xcassets')
iconset = catalog / 'RogerIcon.appiconset'
iconset.mkdir(parents=True, exist_ok=True)
images = []
for points in (20, 29, 40, 60):
    for scale in (2, 3):
        pixels = points * scale
        filename = f'RogerIcon{points}@{scale}x.png'
        subprocess.run(['sips', '-z', str(pixels), str(pixels), 'Resources/AppIcon.png',
                        '--out', str(iconset / filename)], check=True, stdout=subprocess.DEVNULL)
        images.append({'filename': filename, 'idiom': 'iphone', 'size': f'{points}x{points}', 'scale': f'{scale}x'})
shutil.copy2('Resources/AppIcon.png', iconset / 'RogerIcon1024.png')
images.append({'filename': 'RogerIcon1024.png', 'idiom': 'ios-marketing', 'size': '1024x1024', 'scale': '1x'})
(iconset / 'Contents.json').write_text(json.dumps({'images': images, 'info': {'author': 'xcode', 'version': 1}}))
for obsolete in app.glob('AppIcon*.png'):
    obsolete.unlink()
(catalog / 'Contents.json').write_text(json.dumps({'info': {'author': 'xcode', 'version': 1}}))
icon_info = Path('build/icon-info.plist')
subprocess.run(['xcrun', 'actool', str(catalog), '--compile', str(app), '--platform', 'iphoneos',
                '--minimum-deployment-target', '18.0', '--app-icon', 'RogerIcon', '--target-device', 'iphone',
                '--output-partial-info-plist', str(icon_info), '--output-format', 'human-readable-text'],
               check=True, stdout=subprocess.DEVNULL)
info.update(plistlib.loads(icon_info.read_bytes()))
# Include direct PNG references for consumers that do not resolve asset-catalog icons.
# Keep all standard iPhone sizes available, including the notification renditions.
icon_files = []
for points in (20, 29, 40, 60):
    basename = f'RogerBrand{points}'
    icon_files.append(basename)
    for scale in (2, 3):
        shutil.copy2(iconset / f'RogerIcon{points}@{scale}x.png', app / f'{basename}@{scale}x.png')
info['CFBundleIcons'] = {'CFBundlePrimaryIcon': {'CFBundleIconFiles': icon_files}}
info['CFBundleIconFiles'] = icon_files

(app / 'Info.plist').write_bytes(plistlib.dumps(info))
shutil.copy2('Resources/AppLogo.png', app / 'AppLogo.png')
op_core = Path('build/onepassword/core.wasm')
if not op_core.exists():
    sys.exit('Missing build/onepassword/core.wasm; run scripts/fetch-op-core.sh.')
shutil.copy2(op_core, app / 'OnePasswordCore.wasm')
(app / 'OnePasswordCore.wasm').chmod(0o644)
push_config = Path(os.environ.get('ROGERS_PUSH_CONFIG', 'build/push/connection.json'))
if push_config.exists():
    shutil.copy2(push_config, app / 'PushConnection.json')
else:
    (app / 'PushConnection.json').unlink(missing_ok=True)
if mode == '--unsigned':
    print(f'Unsigned bundle: {app}')
    sys.exit(0)

def require(name):
    value = os.environ.get(name)
    if not value:
        sys.exit(f'Set {name} in build.env or the environment (see docs/phone-spike.md).')
    return value

team = require('ROGERS_TEAM_ID')
identity = require('ROGERS_SIGNING_IDENTITY')
profile = Path(require('ROGERS_PROFILE'))
result = subprocess.run(['security', 'cms', '-D', '-i', str(profile)], capture_output=True, check=True)
data = plistlib.loads(result.stdout)
allowed = data['Entitlements']
if data['ExpirationDate'] <= datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None):
    sys.exit('Provisioning profile has expired.')
app_id = team + '.' + bundle_id
if not fnmatch.fnmatchcase(app_id, allowed['application-identifier']):
    sys.exit('Profile does not cover the configured bundle ID.')
if team not in data['TeamIdentifier'] or not allowed.get('get-task-allow'):
    sys.exit('Expected a development profile for the configured team.')
identities = subprocess.check_output(['security', 'find-identity', '-v', '-p', 'codesigning'], text=True)
valid_hashes = [hashlib.sha1(cert).hexdigest().upper() for cert in data['DeveloperCertificates']]
if not any(h in line and identity in line for h in valid_hashes for line in identities.splitlines()):
    sys.exit('Signing identity is not valid or is not included in this profile.')
device = os.environ.get('ROGERS_DEVICE_ID')
if device and device not in data.get('ProvisionedDevices', []):
    sys.exit('Configured device is not included in this profile.')
entitlements = {'application-identifier': app_id, 'com.apple.developer.team-identifier': team,
                'get-task-allow': True, 'keychain-access-groups': [app_id]}
if not any(fnmatch.fnmatchcase(app_id, pattern) for pattern in allowed.get('keychain-access-groups', [])):
    sys.exit('Profile does not permit the app keychain group.')
push_environment = os.environ.get('ROGERS_APNS_ENVIRONMENT')
if push_environment:
    if push_environment not in ('development', 'production') or allowed.get('aps-environment') != push_environment:
        sys.exit('Profile does not permit the requested APNs environment.')
    entitlements['aps-environment'] = push_environment
ent_path = Path('build/Rogers.entitlements')
ent_path.write_bytes(plistlib.dumps(entitlements))
shutil.copy2(profile, app / 'embedded.mobileprovision')
subprocess.run(['codesign', '--force', '--timestamp=none', '--sign', identity,
                '--entitlements', str(ent_path), str(app)], check=True)
subprocess.run(['codesign', '--verify', '--strict', str(app)], check=True)
signed = subprocess.run(['codesign', '-d', '--entitlements', ':-', str(app)], capture_output=True, check=True)
if plistlib.loads(signed.stdout) != entitlements:
    sys.exit('Signed entitlements do not match requested entitlements.')
print(f'Signed and verified: {app} ({bundle_id})')
