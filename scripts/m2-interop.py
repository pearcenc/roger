#!/usr/bin/env python3
"""Real roger -> authenticated HTTPS broker -> Swift software phone -> real sshd.

Uses an isolated temporary broker and Serve port; never touches the physical phone.
"""
import json
import os
from pathlib import Path
import shutil
import socket
import sqlite3
import subprocess
import tempfile
import time
import urllib.request
import uuid

ROOT = Path(__file__).resolve().parents[1]


def run(args, **kwargs):
    return subprocess.run([str(x) for x in args], cwd=ROOT, check=True, text=True, timeout=180, **kwargs)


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


def main():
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
    name = 'roger-m2-' + uuid.uuid4().hex[:12]
    run(['docker', 'network', 'create', name], stdout=subprocess.DEVNULL)
    broker = phone = pair = None
    exposed = False
    with tempfile.TemporaryDirectory(prefix='m2-online-', dir=ROOT / 'build') as temporary:
        directory = Path(temporary)
        logs = []
        try:
            network = json.loads(run(['docker', 'network', 'inspect', name], capture_output=True).stdout)[0]
            source = network['IPAM']['Config'][0]['Gateway'] + '/32'
            roger_config = directory / 'roger.json'
            roger = [ROOT / 'build/roger', '--config', roger_config]
            phone_log = (ROOT / 'build/m2-interop-swift.log').open('w'); logs.append(phone_log)
            phone = subprocess.Popen(['swift', 'test', '--disable-sandbox', '--filter', 'onlineSoftwarePhone'], cwd=ROOT,
                env={**env, 'ROGER_ONLINE_BROKER': origin, 'ROGER_ONLINE_DIRECTORY': str(directory)}, stdout=phone_log, stderr=subprocess.STDOUT)
            wait_file(directory / 'ca.pub', phone)
            fingerprint = run(['ssh-keygen', '-lf', directory / 'ca.pub'], capture_output=True).stdout.split()[1]
            public = directory / 'public'; public.mkdir(mode=0o700)
            shutil.copyfile(directory / 'ca.pub', public / 'ca.pub')
            run(['docker', 'run', '-d', '--name', name, '--network', name, '-p', '127.0.0.1::22',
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
            write_json(directory / 'hosts.json', {'version': 1, 'hosts': [{'id': 'test-host', 'name': 'Test host', 'kind': 'ssh',
                'address': '127.0.0.1', 'port': port, 'accounts': ['agent'], 'caFingerprint': fingerprint}]})
            write_json(directory / 'requesters.json', {'version': 1, 'requesters': []})
            write_json(directory / 'policy.json', {'v': 1, 'requesters': [],
                'hosts': [{'id': 'test-host', 'name': 'Test host', 'kind': 'ssh', 'requesters': []}]})
            config = directory / 'broker.json'
            write_json(config, {'brokerId': name, 'advertisedOrigin': origin, 'listen': f'127.0.0.1:{local_port}',
                'stateDir': str(directory / 'state'), 'configDir': str(directory),
                'limits': {'pendingPerRequester': 5, 'pendingTotal': 100, 'createPerMinute': 20}, 'apns': {'enabled': False}, 'log': {'level': 'info'}})
            broker_log = (ROOT / 'build/m2-interop-broker.log').open('w'); logs.append(broker_log)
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
            pair_log = (ROOT / 'build/m2-interop-pair.log').open('w'); logs.append(pair_log)
            pair = subprocess.Popen([ROOT / 'build/roger-broker', 'pair', '--config', config, '--window', '1m'], cwd=ROOT, stdout=pair_log, stderr=subprocess.STDOUT)
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                if pair.poll() is not None:
                    raise RuntimeError('pair command stopped before opening a window')
                with sqlite3.connect(f'file:{directory}/state/roger.db?mode=ro', uri=True) as database:
                    count = database.execute('SELECT count(*) FROM setup_windows WHERE consumed=0 AND expires>?', (int(time.time()),)).fetchone()[0]
                if count:
                    break
                time.sleep(0.1)
            else:
                raise RuntimeError('no setup window')
            (directory / 'broker-ready').touch()
            wait_file(directory / 'registered', phone)
            registered = run([*roger, 'register', '--broker', origin, '--id', 'test-agent', '--name', 'Test agent'], capture_output=True)
            if 'Registered test-agent' not in registered.stdout:
                raise RuntimeError('dynamic requester registration failed')
            # Source configuration is supplied by the operator after enrollment.
            requester_config = json.loads(roger_config.read_text())
            requester_config['sourceAddresses'] = {'test-host': [source]}
            write_json(roger_config, requester_config)
            try:
                result = run([*roger, 'ssh', 'test-host', '--account', 'agent', '--reason', 'M2 authenticated online interop', '--', 'id', '-un'], capture_output=True)
            except subprocess.CalledProcessError as error:
                raise RuntimeError(f'roger failed ({error.returncode}): {error.stderr}') from error
            if result.stdout.strip() != 'agent':
                raise RuntimeError('SSH returned the wrong account')
            if 'Load key ' in result.stderr or 'invalid format' in result.stderr:
                raise RuntimeError('SSH could not load the generated identity files')
            if phone.wait(timeout=15) != 0:
                raise RuntimeError('Swift software phone test failed')
            if pair.wait(timeout=5) != 0:
                raise RuntimeError('pair command failed')
            if list((directory / 'runtime').iterdir()):
                raise RuntimeError('requester retained a temporary leaf key')
            print('PASS: dynamic roger register -> durable phone trust -> real roger -> authenticated Tailscale HTTPS -> durable broker -> independently verified Swift intent/policy -> automatic certificate return -> pinned real SSH login -> leaf cleanup; lost-acknowledgment recovery reused the same certificate with one signature. No physical phone used.')
        finally:
            stop(phone); stop(pair); stop(broker)
            for stream in logs:
                stream.close()
            if exposed:
                run(['tailscale', 'serve', f'--https={serve_port}', 'off'], stdout=subprocess.DEVNULL)
            subprocess.run(['docker', 'rm', '-f', name], check=False, capture_output=True)
            run(['docker', 'network', 'rm', name], stdout=subprocess.DEVNULL)


if __name__ == '__main__':
    main()
