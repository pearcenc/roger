#!/usr/bin/env python3
"""Use an isolated HTTPS broker and Docker sshd with a software or physical phone."""
import argparse
import json
import os
from pathlib import Path
import select
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.request
import uuid

ROOT = Path(__file__).resolve().parents[1]


def run(args, **kwargs):
    kwargs.setdefault('timeout', 180)
    return subprocess.run([str(x) for x in args], cwd=ROOT, check=True, text=True, **kwargs)


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2) + '\n')
    path.chmod(0o600)


def stop(process):
    if process is not None and process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def wait_file(path, process, seconds=90):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if path.exists():
            return
        if process.poll() is not None:
            raise RuntimeError(f'process exited before {path.name}: {process.returncode}')
        time.sleep(0.1)
    raise TimeoutError(f'waiting for {path.name}')


def verify_sudo_callback(name, directory, host_key, device):
    mount = directory / 'public'
    if not device:
        shutil.copyfile(directory / 'ordinary.pub', mount / 'ordinary.pub')
    (mount / 'known_hosts').write_text(f'test-host {host_key[0]} {host_key[1]}\n')
    # Enter the container for the client side so sshd sees the signed loopback
    # source. A published Docker port would present the bridge gateway instead.
    command = ['docker', 'exec', name, 'ssh', '-F', '/dev/null',
               '-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes', '-o', 'IdentityAgent=none',
               '-o', 'StrictHostKeyChecking=yes', '-o', 'HostKeyAlias=test-host',
               '-o', 'UserKnownHostsFile=/test/known_hosts', '-o', 'GlobalKnownHostsFile=none',
               '-i', '/test/leaf']
    login = ['agent@127.0.0.1', 'exit 99']
    allowed = run([*command, '-o', 'CertificateFile=/test/sudo.pub', *login], capture_output=True)
    record = allowed.stdout.split()
    cert = (mount / 'sudo.pub').read_text().split()
    if record != ['publickey', *cert]:
        raise RuntimeError('forced callback did not expose the exact signed sudo certificate')
    if device:
        return
    rejected = subprocess.run([*command, '-o', 'CertificateFile=/test/ordinary.pub', *login],
                              capture_output=True, text=True, timeout=15)
    if rejected.returncode != 255 or 'Permission denied' not in rejected.stderr or rejected.stdout:
        raise RuntimeError('sshd did not reject the ordinary certificate at authentication')


def pair_device(origin, config, directory, broker):
    print(f'DEVICE_ORIGIN {origin}', flush=True)
    deadline = time.monotonic() + 300
    while time.monotonic() < deadline:
        if broker.poll() is not None:
            raise RuntimeError('broker stopped before phone pairing')
        status = run([ROOT / 'build/roger-broker', 'phone', 'list', '--config', config], capture_output=True).stderr
        fields = dict(line.split(': ', 1) for line in status.splitlines() if ': ' in line)
        if 'CA fingerprint' in fields and 'CA public key' in fields:
            break
        time.sleep(0.5)
    else:
        raise TimeoutError('waiting for device registration')
    ca = Path(fields['CA public key'])
    fingerprint = run(['ssh-keygen', '-lf', ca], capture_output=True).stdout.split()[1]
    if fingerprint != fields['CA fingerprint']:
        raise RuntimeError('broker CA file fingerprint mismatch')
    print(f'DEVICE_CA {fingerprint}', flush=True)
    print('Confirm the Certificate authority fingerprint on the phone. Type yes to continue.', flush=True)
    if not select.select([sys.stdin], [], [], 300)[0] or sys.stdin.readline().strip().lower() != 'yes':
        raise RuntimeError('phone CA comparison was not confirmed')
    shutil.copyfile(ca, directory / 'ca.pub')


def start_sshd(name, directory, sudo):
    public = directory / 'public'; public.mkdir(mode=0o700)
    shutil.copyfile(directory / 'ca.pub', public / 'ca.pub')
    run(['docker', 'run', '-d', '--rm', '--name', name, '--network', name, '-p', '127.0.0.1::22',
         '-e', f'ROGER_INTEROP_SUDO={int(sudo)}',
         '-v', f'{public}:/test:ro', 'roger-interop-sshd'], stdout=subprocess.DEVNULL)
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if subprocess.run(['docker', 'exec', name, 'test', '-f', '/run/sshd.pid'], capture_output=True).returncode == 0:
            break
        time.sleep(0.1)
    else:
        raise RuntimeError('disposable sshd did not start')
    port = int(run(['docker', 'port', name, '22/tcp'], capture_output=True).stdout.strip().rsplit(':', 1)[1])
    key = run(['docker', 'exec', name, 'cat', '/etc/ssh/ssh_host_ed25519_key.pub'], capture_output=True).stdout.split()
    (directory / 'known_hosts').write_text(f'test-host {key[0]} {key[1]}\n')
    return port, key


def main(sudo, device):
    os.umask(0o077)
    env = {**os.environ, 'GOCACHE': str(ROOT / 'build/go-cache'), 'CLANG_MODULE_CACHE_PATH': str(ROOT / 'build/swift-cache')}
    run(['go', 'build', '-o', 'build/roger', './cmd/roger'], env=env)
    run(['go', 'build', '-o', 'build/roger-broker', './cmd/roger-broker'], env=env)
    run(['docker', 'build', '-t', 'roger-interop-sshd', 'scripts/interop'], stdout=subprocess.DEVNULL)
    status = json.loads(run(['tailscale', 'status', '--json'], capture_output=True).stdout)
    serve_status = json.loads(run(['tailscale', 'serve', 'status', '--json'], capture_output=True).stdout or '{}')
    serve_port = next(p for p in range(8446, 8456) if str(p) not in serve_status.get('TCP', {}))
    origin = f"https://{status['Self']['DNSName'].rstrip('.')}:{serve_port}"
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        local_port = listener.getsockname()[1]
    name = 'roger-online-' + uuid.uuid4().hex[:12]
    run(['docker', 'network', 'create', name], stdout=subprocess.DEVNULL)
    broker = phone = None
    exposed = False
    with tempfile.TemporaryDirectory(prefix='online-interop-', dir=ROOT / 'build') as temporary:
        directory = Path(temporary)
        logs = []
        try:
            network = json.loads(run(['docker', 'network', 'inspect', name], capture_output=True).stdout)[0]
            source = network['IPAM']['Config'][0]['Gateway'] + '/32'
            roger_config = directory / 'roger.json'
            roger = [ROOT / 'build/roger', '--config', roger_config]
            if not device:
                phone_log = (ROOT / 'build/online-interop-swift.log').open('w'); logs.append(phone_log)
                phone = subprocess.Popen(['swift', 'test', '--disable-sandbox', '--filter', 'onlineSoftwarePhone'], cwd=ROOT,
                    env={**env, 'ROGER_ONLINE_BROKER': origin, 'ROGER_ONLINE_DIRECTORY': str(directory)}, stdout=phone_log, stderr=subprocess.STDOUT)
                wait_file(directory / 'ca.pub', phone)
            config = directory / 'broker.json'
            write_json(config, {'brokerId': name, 'advertisedOrigin': origin, 'listen': f'127.0.0.1:{local_port}',
                'stateDir': str(directory / 'state'),
                'limits': {'pendingPerRequester': 5, 'pendingTotal': 100, 'createPerMinute': 20}, 'apns': {'enabled': False}, 'log': {'level': 'info'}})
            broker_log = (ROOT / 'build/online-interop-broker.log').open('w'); logs.append(broker_log)
            broker = subprocess.Popen([ROOT / 'build/roger-broker', 'serve', '--config', config], cwd=ROOT, stdout=broker_log, stderr=subprocess.STDOUT)
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                if broker.poll() is not None:
                    raise RuntimeError('broker stopped before health check')
                try:
                    with urllib.request.urlopen(f'http://127.0.0.1:{local_port}/healthz', timeout=1) as response:
                        if json.load(response) == {'status': 'ok'}:
                            break
                except OSError:
                    time.sleep(0.1)
            else:
                raise RuntimeError('broker health check failed')
            run(['tailscale', 'serve', '--bg', f'--https={serve_port}', f'http://127.0.0.1:{local_port}'], stdout=subprocess.DEVNULL)
            exposed = True
            with urllib.request.urlopen(origin + '/healthz', timeout=10) as response:
                assert json.load(response) == {'status': 'ok'}
            if device:
                pair_device(origin, config, directory, broker)
            else:
                (directory / 'broker-ready').touch()
                wait_file(directory / 'registered', phone)
            fingerprint = run(['ssh-keygen', '-lf', directory / 'ca.pub'], capture_output=True).stdout.split()[1]
            port, key = start_sshd(name, directory, sudo)
            requester_id = f'sudo-{name.removeprefix("roger-online-")}' if device else 'test-agent'
            registered = run([*roger, 'register', '--broker', origin, '--id', requester_id,
                              '--name', 'Docker sudo test' if device else 'Test agent'],
                             capture_output=not device, timeout=300)
            if not device and 'Registered test-agent' not in registered.stdout:
                raise RuntimeError('dynamic requester registration failed')
            if sudo:
                run(['go', 'test', '-v', '-count=1', './internal/requester', '-run', '^TestSubmitSudoInterop$'],
                    env={**env, 'ROGER_ONLINE_SUDO_DIRECTORY': str(directory), 'ROGER_ONLINE_BROKER': origin,
                         'ROGER_ONLINE_SUDO_DEVICE': str(int(device)), 'ROGER_ONLINE_SUDO_REQUESTER': requester_id}, timeout=315)
            else:
                # Source configuration is supplied by the operator after enrollment.
                requester_config = json.loads(roger_config.read_text())
                requester_config['knownHostsFile'] = str(directory / 'known_hosts')
                requester_config['sshTargets'] = {'test-host': {'address': '127.0.0.1', 'port': port, 'sourceAddresses': [source]}}
                write_json(roger_config, requester_config)
                try:
                    result = run([*roger, 'ssh', 'test-host', '--account', 'agent', '--reason', 'Authenticated online interop', '--', 'id', '-un'], capture_output=True)
                except subprocess.CalledProcessError as error:
                    raise RuntimeError(f'roger failed ({error.returncode}): {error.stderr}') from error
                if result.stdout.strip() != 'agent':
                    raise RuntimeError('SSH returned the wrong account')
                if 'Load key ' in result.stderr or 'invalid format' in result.stderr:
                    raise RuntimeError('SSH could not load the generated identity files')
            if phone is not None and phone.wait(timeout=15) != 0:
                raise RuntimeError('Swift software phone test failed')
            with sqlite3.connect(f'file:{directory}/state/roger.db?mode=ro', uri=True) as database:
                closed, default = database.execute('SELECT bootstrap_closed,default_phone_id FROM meta').fetchone()
                ca = database.execute('SELECT ca_fingerprint FROM phones WHERE id=?', (default,)).fetchone()
                if closed != 1 or ca != (fingerprint,):
                    raise RuntimeError('automatic bootstrap/default routing did not persist')
            exported = run([ROOT / 'build/roger-broker', 'phone', 'list', '--config', config], capture_output=True)
            if fingerprint not in exported.stderr:
                raise RuntimeError('local administration did not report the default CA')
            if sudo:
                verify_sudo_callback(name, directory, key, device)
                if device:
                    print('PASS: iPhone-issued sudo-auth certificate authenticated to Docker OpenSSH and the forced callback returned the exact credential.')
                else:
                    print('PASS: sudo-auth went through the real HTTPS broker and Swift software signer. Docker OpenSSH ran the forced callback and rejected the ordinary SSH profile for the same leaf and request.')
            elif not list((directory / 'runtime').glob('*/identity-cert.pub')):
                raise RuntimeError('requester did not retain the validated certificate for reuse')
            else:
                print('PASS: automatic first-phone pairing (no setup window) -> durable single-phone pairing -> dynamic roger register -> durable phone trust -> real roger -> authenticated Tailscale HTTPS -> durable broker -> independently verified Swift intent/registry -> automatic certificate return -> pinned real SSH login -> bounded certificate reuse; lost-acknowledgment recovery reused the same certificate with one signature. No physical phone used.')
        finally:
            stop(phone); stop(broker)
            for stream in logs:
                stream.close()
            if exposed:
                run(['tailscale', 'serve', f'--https={serve_port}', 'off'], stdout=subprocess.DEVNULL)
            subprocess.run(['docker', 'rm', '-f', name], check=False, capture_output=True)
            run(['docker', 'network', 'rm', name], stdout=subprocess.DEVNULL)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--sudo', action='store_true', help='exercise the sudo approval and SSH callback profile')
    parser.add_argument('--device', action='store_true', help='use the physical iPhone and wait for operator approval')
    args = parser.parse_args()
    if args.device and (not args.sudo or not sys.stdin.isatty()):
        parser.error('--device requires --sudo and an interactive terminal')
    main(args.sudo, args.device)
