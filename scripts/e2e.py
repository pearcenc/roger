#!/usr/bin/env python3
"""Mac-side device scenario driver. Phone decisions remain explicit operator actions."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import sqlite3
import time

ROOT = Path(__file__).resolve().parents[1]
STATE = ROOT / 'e2e' / 'current'


def run(args, capture=False):
    return subprocess.run([str(x) for x in args], cwd=ROOT, check=True,
                          text=True, stdout=subprocess.PIPE if capture else None).stdout


def write_new(path, value):
    if path.exists():
        return
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with path.open('x') as stream:
        os.chmod(path, 0o600)
        json.dump(value, stream, indent=2)
        stream.write('\n')


def up(origin):
    STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
    if STATE.stat().st_mode & 0o077:
        raise ValueError('e2e/current/ must be private (0700)')
    run(['go', 'build', '-o', 'build/roger', './cmd/roger'])
    write_new(STATE / 'roger.json', {
        'requesterId': 'e2e-agent', 'identityFile': str(STATE / 'identity'),
        'brokerUrl': origin, 'knownHostsFile': str(STATE / 'known_hosts')})
    config = json.loads((STATE / 'roger.json').read_text())
    config.pop('offlineManifest', None)
    config['brokerUrl'] = origin
    (STATE / 'roger.json').write_text(json.dumps(config, indent=2) + '\n')
    if not (STATE / 'identity').exists():
        run(['build/roger', '--config', STATE / 'roger.json', 'identity', 'init'])
    if not (STATE / 'recovery_key').exists():
        run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', STATE / 'recovery_key'])
    sshd = STATE / 'sshd'
    (sshd / 'principals').mkdir(mode=0o700, parents=True, exist_ok=True)
    # Empty CA trust allows recovery only, until an explicitly verified CA is enrolled.
    (sshd / 'privileged-ca.pub').touch(exist_ok=True)
    (sshd / 'principals/agent-ops').write_text('e2e-sshd:agent-ops\n')
    if not (sshd / 'revoked.krl').exists():
        run(['ssh-keygen', '-k', '-f', sshd / 'revoked.krl'])
    run(['ssh-keygen', '-Q', '-l', '-f', sshd / 'revoked.krl'])
    run(['docker', 'build', '-t', 'roger-test-sshd', 'test/sshd'])
    networks = run(['docker', 'network', 'ls', '--format', '{{.Name}}'], True).splitlines()
    if 'roger-e2e' not in networks:
        run(['docker', 'network', 'create', 'roger-e2e'])
    containers = run(['docker', 'ps', '-a', '--format', '{{.Names}}'], True).splitlines()
    if 'roger-sshd' in containers:
        raise ValueError('roger-sshd already exists; use down before up (scenario files are retained)')
    run(['docker', 'run', '-d', '--rm', '--name', 'roger-sshd', '--network', 'roger-e2e',
         '-p', '127.0.0.1:2222:22', '-v', f'{sshd}:/etc/ssh/roger:ro',
         '-v', f'{STATE}/recovery_key.pub:/home/recovery/.ssh/authorized_keys:ro', 'roger-test-sshd'])
    for _ in range(50):
        check = subprocess.run(['docker', 'exec', 'roger-sshd', 'test', '-f', '/etc/ssh/ssh_host_ed25519_key.pub'], capture_output=True)
        if check.returncode == 0:
            break
        time.sleep(0.1)
    key = run(['docker', 'exec', 'roger-sshd', 'cat', '/etc/ssh/ssh_host_ed25519_key.pub'], True).split()
    (STATE / 'known_hosts').write_text(''.join(f'{alias} {key[0]} {key[1]}\n' for alias in ['e2e-sshd', 'e2e-other', 'e2e-recovery']))
    os.chmod(STATE / 'known_hosts', 0o600)
    source = run(['ssh', '-F', 'none', '-i', STATE / 'recovery_key', '-o', 'IdentitiesOnly=yes',
                  '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes', '-o', 'HostKeyAlias=e2e-recovery',
                  '-o', f'UserKnownHostsFile={STATE}/known_hosts', '-o', 'GlobalKnownHostsFile=none',
                  '-p', '2222', 'recovery@127.0.0.1', 'echo $SSH_CONNECTION'], True).split()[0]
    config = json.loads((STATE / 'roger.json').read_text())
    config['sourceAddresses'] = {h: [source + '/32'] for h in ['e2e-sshd', 'e2e-other']}
    (STATE / 'roger.json').write_text(json.dumps(config, indent=2) + '\n')
    write_new(STATE / 'policy.json', {'v': 1, 'requesters': [],
        'hosts': [{'id': h, 'name': h, 'kind': 'ssh', 'requesters': []}
                  for h in ['e2e-sshd', 'e2e-other']]})
    print(f'Recovery login passed. Observed source: {source}/32')
    prepare_broker(origin)
    print('Build with POLICY_FILE=e2e/current/policy.json and APNS_ENVIRONMENT="". Start the broker behind Tailscale Serve and register Roger in Settings; a fresh database accepts its first phone automatically. Additional phones require a pairing window. Compare the CA fingerprint and explicitly enroll it as documented in docs/testing/device.md. Then run roger register with the scenario config and approve its hosts on the phone before requesting SSH.')


def prepare_broker(origin):
    hosts = [
        {'id': h, 'name': h, 'kind': 'ssh', 'address': '127.0.0.1', 'port': 2222,
         'accounts': ['agent-ops', 'other-user']}
        for h in ['e2e-sshd', 'e2e-other']]
    write_new(STATE / 'broker.json', {'brokerId': 'roger-test', 'advertisedOrigin': origin,
        'listen': '127.0.0.1:8767', 'stateDir': str(STATE / 'broker-state'), 'hosts': hosts,
        'limits': {'pendingPerRequester': 5, 'pendingTotal': 100, 'createPerMinute': 20}, 'apns': {'enabled': False}, 'log': {'level': 'info'}})
    run(['go', 'build', '-o', 'build/roger-broker', './cmd/roger-broker'])



def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--origin', help='exact Tailscale HTTPS origin for a fresh scenario')
    parser.add_argument('command', choices=['up', 'serve', 'pair', 'request', 'collect', 'down'])
    parser.add_argument('args', nargs=argparse.REMAINDER)
    args = parser.parse_args()
    if args.command == 'up':
        origin = args.origin
        if not origin:
            status = json.loads(run(['tailscale', 'status', '--json'], True))
            origin = 'https://' + status['Self']['DNSName'].rstrip('.') + ':8445'
        up(origin)
    elif args.command in ('serve', 'pair'):
        if not (STATE / 'broker.json').exists():
            raise ValueError('run up first or supply the private scenario configuration')
        run(['go', 'build', '-o', 'build/roger-broker', './cmd/roger-broker'])
        os.execv(str(ROOT / 'build/roger-broker'), ['roger-broker', args.command, '--config', str(STATE / 'broker.json'), *args.args])
    elif args.command == 'request':
        run(['go', 'build', '-o', 'build/roger', './cmd/roger'])
        os.execv(str(ROOT / 'build/roger'), ['roger', '--config', str(STATE / 'roger.json'), 'ssh', *args.args])
    elif args.command == 'collect':
        if len(args.args) != 1 or len(args.args[0]) != 32 or any(c not in '0123456789abcdef' for c in args.args[0]):
            raise ValueError('collect requires REQUEST-ID')
        request_id = args.args[0]
        directory = STATE / 'evidence' / request_id
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        config = json.loads((STATE / 'broker.json').read_text())
        with sqlite3.connect(f"file:{config['stateDir']}/roger.db?mode=ro", uri=True) as database:
            row = database.execute('SELECT body,state,decision FROM requests WHERE id=?', (request_id,)).fetchone()
            certificate = database.execute('SELECT certificate FROM artifacts WHERE request_id=?', (request_id,)).fetchone()
        if not row:
            raise ValueError('request not found')
        (directory / 'request.json').write_bytes(row[0])
        (directory / 'state.txt').write_text(row[1] + '\n')
        if row[2]:
            (directory / 'decision.json').write_bytes(row[2])
        if certificate:
            (directory / 'certificate.pub').write_text(certificate[0] + '\n')
        (directory / 'sshd.log').write_text(subprocess.run(['docker', 'logs', 'roger-sshd'], check=True, capture_output=True, text=True).stderr)
        print(f'Collected {directory}; add phone observations and SSH command output. Collection alone is not a pass.')
    else:
        subprocess.run(['docker', 'rm', '-f', 'roger-sshd'], cwd=ROOT,
                       check=False, capture_output=True)
        subprocess.run(['docker', 'network', 'rm', 'roger-e2e'], cwd=ROOT,
                       check=False, capture_output=True)
        print('Containers removed. Stop the broker and only its own Serve port separately. Private scenario files and evidence remain under e2e/current/.')


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        print(f'e2e: {error}', file=sys.stderr)
        sys.exit(1)
