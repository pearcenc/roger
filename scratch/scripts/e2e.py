#!/usr/bin/env python3
"""Disposable Docker SSH interop and paired-iPhone file exchange for the spike."""
import argparse
import json
import os
import re
from pathlib import Path
import subprocess
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parent.parent
STATE = ROOT / 'e2e/docker'
NETWORK = 'rogers-spike-e2e'
SERVER = 'rogers-spike-e2e-sshd'
CLIENT = 'rogers-spike-e2e-client'
IMAGE = 'rogers-spike-e2e:local'
LABEL = 'com.rogers.spike.e2e'


def run(args, check=True, quiet=False, timeout=120):
    result = subprocess.run([str(x) for x in args], cwd=ROOT, text=True,
                            capture_output=True, timeout=timeout)
    if check and result.returncode:
        raise RuntimeError(f'{args[0]} {args[1]}: {result.stderr.strip() or result.stdout.strip()}')
    if not quiet and result.stdout:
        print(result.stdout.strip(), flush=True)
    return result


def docker(*args, **kwargs):
    return run(['docker', *args], **kwargs)


def owned_remove(kind, name):
    result = docker(kind, 'inspect', name, check=False, quiet=True)
    if result.returncode:
        return
    data = json.loads(result.stdout)[0]
    labels = data.get('Labels') if kind == 'network' else data.get('Config', {}).get('Labels')
    if (labels or {}).get(LABEL) != 'true':
        raise RuntimeError(f'Refusing to remove unrelated {kind}: {name}')
    args = [kind, 'rm'] + (['-f'] if kind == 'container' else []) + [name]
    docker(*args)


def down():
    for name in [CLIENT, SERVER]:
        owned_remove('container', name)
    owned_remove('network', NETWORK)


def ssh(certificate='leaf-cert.pub', key='leaf'):
    request = json.loads((STATE / 'e2e-request.json').read_text())
    account = request.get('account', 'spike')
    if not re.fullmatch(r'[A-Za-z0-9_.][A-Za-z0-9_.-]{0,31}', account):
        raise RuntimeError('Invalid requested SSH account')
    args = ['exec', CLIENT, 'ssh', '-F', '/dev/null', '-i', '/state/' + key,
            '-o', 'CertificateFile=/state/' + certificate, '-o', 'IdentitiesOnly=yes',
            '-o', 'UserKnownHostsFile=/state/known_hosts', '-o', 'StrictHostKeyChecking=yes',
            '-o', 'BatchMode=yes', '-o', 'PasswordAuthentication=no',
            '-o', 'ControlMaster=no', '-o', 'ControlPath=none', '-o', 'ConnectTimeout=5',
            account + '@ssh-target', 'id']
    return docker(*args, check=False, quiet=True, timeout=15)


def verify(result=None, mode='phone'):
    if result:
        request = json.loads((STATE / 'e2e-request.json').read_text())
        if uuid.UUID(result['id']) != uuid.UUID(request['id']):
            raise RuntimeError('Phone result belongs to an earlier run; load the prepared test and approve again.')
        (STATE / 'sshd/ca.pub').write_text(result['caPublicKey'])
        (STATE / 'leaf-cert.pub').write_text(result['certificate'])
    inspection = run(['ssh-keygen', '-Lf', STATE / 'leaf-cert.pub'], quiet=True).stdout
    (STATE / 'certificate-inspection.txt').write_text(inspection)
    ca = run(['ssh-keygen', '-lf', STATE / 'sshd/ca.pub'], quiet=True).stdout.strip()
    positive = ssh()
    account = json.loads((STATE / 'e2e-request.json').read_text()).get('account', 'spike')
    if positive.returncode or not re.search(r'uid=\d+\(' + re.escape(account) + r'\)', positive.stdout):
        logs = docker('logs', SERVER, quiet=True).stderr
        (STATE / 'sshd.log').write_text(logs)
        raise RuntimeError('Certificate login failed: ' + positive.stderr + '\n' + logs[-3000:])
    # Repeat login documents that certificates are reusable during their validity.
    repeat = ssh()
    if repeat.returncode:
        raise RuntimeError('Repeated certificate login unexpectedly failed.')
    no_cert = ssh(certificate='missing-cert.pub')
    wrong_key = ssh(key='wrong-leaf')
    fields = (STATE / 'leaf-cert.pub').read_text().split()
    import base64
    blob = bytearray(base64.b64decode(fields[1])); blob[-1] ^= 1
    (STATE / 'tampered-cert.pub').write_text(fields[0] + ' ' + base64.b64encode(blob).decode() + '\n')
    tampered = ssh(certificate='tampered-cert.pub')
    checks = {'certificate_login': True, 'repeated_login': True,
              'no_certificate_rejected': no_cert.returncode != 0,
              'wrong_private_key_rejected': wrong_key.returncode != 0,
              'tampered_signature_rejected': tampered.returncode != 0}
    if not all(checks.values()):
        raise RuntimeError('Negative authentication test unexpectedly succeeded: ' + repr(checks))
    logs = docker('logs', SERVER, quiet=True)
    (STATE / 'sshd.log').write_text(logs.stdout + logs.stderr)
    evidence = {'mode': mode, 'time': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
                'ca': ca, 'checks': checks, 'id_output': positive.stdout.strip(),
                'request_id': json.loads((STATE / 'e2e-request.json').read_text())['id']}
    (STATE / f'{mode}-evidence.json').write_text(json.dumps(evidence, indent=2) + '\n')
    print(json.dumps(evidence, indent=2), flush=True)
    return evidence


def prepare():
    os.umask(0o077)
    STATE.mkdir(parents=True, exist_ok=True)
    (STATE / 'sshd').mkdir(exist_ok=True)
    (STATE / 'sshd').chmod(0o755)
    down()
    docker('build', '-t', IMAGE, 'test/sshd', timeout=600)
    docker('network', 'create', '--internal', '--label', LABEL + '=true', NETWORK)
    docker('run', '-d', '--name', CLIENT, '--label', LABEL + '=true', '--network', NETWORK,
           '-v', str(STATE) + ':/state', IMAGE, 'sleep', 'infinity')
    for name in ['leaf', 'wrong-leaf']:
        if not (STATE / name).exists():
            docker('exec', CLIENT, 'ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', '/state/' + name)
    data = json.loads(docker('inspect', CLIENT, quiet=True).stdout)[0]
    source = data['NetworkSettings']['Networks'][NETWORK]['IPAddress'] + '/32'
    request = {'id': str(uuid.uuid4()), 'leafPublicKey': (STATE / 'leaf.pub').read_text(),
               'principal': 'spike@test', 'sourceAddress': source}
    (STATE / 'e2e-request.json').write_text(json.dumps(request, indent=2) + '\n')
    (STATE / 'sshd/principals').write_text('spike@test\n')
    (STATE / 'sshd/principals').chmod(0o644)
    # Prove the complete Docker path with a software CA before involving the phone.
    env = dict(os.environ, CLANG_MODULE_CACHE_PATH=str(ROOT / 'build/clang-cache'))
    subprocess.run(['swift', 'run', '--disable-sandbox', '--scratch-path', str(ROOT / 'build/swift-host'),
                    'certificate-spike', str(STATE / 'leaf.pub'), 'spike@test', source, str(STATE)],
                   cwd=ROOT, env=env, check=True, timeout=180)
    (STATE / 'sshd/ca.pub').write_text((STATE / 'ca.pub').read_text())
    (STATE / 'sshd/ca.pub').chmod(0o644)
    docker('run', '-d', '--name', SERVER, '--label', LABEL + '=true', '--network', NETWORK,
           '--network-alias', 'ssh-target', '-v', str(STATE / 'sshd') + ':/etc/rogers:ro', IMAGE)
    for _ in range(30):
        result = docker('exec', SERVER, 'cat', '/etc/ssh/ssh_host_ed25519_key.pub', check=False, quiet=True)
        if result.returncode == 0:
            (STATE / 'known_hosts').write_text('ssh-target ' + ' '.join(result.stdout.split()[:2]) + '\n')
            if docker('exec', CLIENT, 'ssh-keyscan', '-T', '1', 'ssh-target', check=False, quiet=True).returncode == 0:
                break
        time.sleep(1)
    else:
        raise RuntimeError('Disposable sshd did not become ready.')
    verify(mode='software')
    print('Docker scenario ready. Next: scripts/e2e.sh push', flush=True)


def device_args():
    device = os.environ.get('ROGERS_DEVICE_ID')
    bundle = os.environ.get('ROGERS_BUNDLE_ID')
    if not device or not bundle:
        raise RuntimeError('Set ROGERS_DEVICE_ID and ROGERS_BUNDLE_ID in build.env.')
    return ['--device', device, '--domain-type', 'appDataContainer', '--domain-identifier', bundle]


def push():
    run(['xcrun', 'devicectl', 'device', 'copy', 'to', *device_args(), '--source', STATE / 'e2e-request.json',
         '--destination', 'Documents/e2e-request.json'])
    print('On phone: Create test CA (if needed) → Load prepared Docker test → Approve with Face ID.', flush=True)


def collect():
    target = STATE / 'phone-result.json'
    result = run(['xcrun', 'devicectl', 'device', 'copy', 'from', *device_args(),
                  '--source', 'Documents/e2e-result.json', '--destination', target], check=False, quiet=True, timeout=20)
    if result.returncode:
        return None
    data = json.loads(target.read_text())
    if uuid.UUID(data['id']) != uuid.UUID(json.loads((STATE / 'e2e-request.json').read_text())['id']):
        return None
    return data


def watch(seconds):
    print('Waiting for this run’s signed phone result…', flush=True)
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        result = collect()
        if result:
            verify(result)
            print('PASS: physical-phone certificate authenticated to the Docker SSH target.', flush=True)
            return
        time.sleep(3)
    raise RuntimeError('No current phone result yet. Unlock the phone, load the test, approve, then rerun watch.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=['prepare', 'push', 'watch', 'collect', 'down'])
    parser.add_argument('--seconds', type=int, default=600)
    args = parser.parse_args()
    if args.command == 'prepare': prepare()
    elif args.command == 'push': push()
    elif args.command == 'down': down()
    elif args.command == 'watch': watch(args.seconds)
    else:
        result = collect()
        if result is None: raise RuntimeError('No signed result for this run yet.')
        verify(result)


if __name__ == '__main__':
    try: main()
    except (RuntimeError, subprocess.SubprocessError, OSError, ValueError, KeyError) as error:
        sys.exit(str(error))
