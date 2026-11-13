#!/usr/bin/env python3
"""Manual macOS/Go/Docker certificate proof. Never uses signing identities or credentials."""
import base64
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import uuid

ROOT = Path(__file__).resolve().parent.parent


def run(args, *, capture=False, env=None):
    return subprocess.run(list(map(str, args)), cwd=ROOT, env=env, check=True,
                          stdout=subprocess.PIPE if capture else None,
                          stderr=subprocess.STDOUT if capture else None,
                          text=True, timeout=180)


def main():
    for command in ['swift', 'go', 'docker', 'ssh', 'ssh-keygen']:
        if not shutil.which(command):
            raise SystemExit(f'{command} is required; run this manual proof on macOS')
    directory = ROOT / 'build/interop'
    directory.mkdir(parents=True, exist_ok=True)
    image = 'roger-m1-sshd:local'
    run(['docker', 'build', '-t', image, ROOT / 'scripts/interop'])
    container = 'roger-m1-' + uuid.uuid4().hex[:12]
    retained = directory / container
    retained.mkdir()
    with tempfile.TemporaryDirectory(prefix='run-', dir=directory) as temporary:
        private = Path(temporary)
        public = private / 'public'
        public.mkdir(mode=0o755)
        leaf = private / 'leaf'
        run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', leaf])
        shutil.copyfile(str(leaf) + '.pub', public / 'leaf.pub')
        environment = dict(os.environ, ROGER_INTEROP_LEAF=str(leaf) + '.pub', ROGER_INTEROP_OUTPUT=str(public))
        run(['swift', 'test', '--filter', 'securityFrameworkSignatureStress'], env=environment)
        run(['go', 'test', './internal/sshcert', '-run', '^TestSwiftCertificates$', '-count=1', '-v'], env=environment)
        # OpenSSH inspection is useful independent parsing evidence, not a login.
        for certificate in sorted(public.glob('cert-*.pub')):
            listing = run(['ssh-keygen', '-L', '-f', certificate], capture=True).stdout
            for field in ['user certificate', 'example:test-host:agent', 'source-address 0.0.0.0/0', 'permit-pty']:
                if field not in listing:
                    raise RuntimeError(f'{certificate.name}: OpenSSH listing lacks {field}')
        run(['docker', 'run', '-d', '--rm', '--name', container, '-p', '127.0.0.1::22',
             '--mount', f'type=bind,src={public},dst=/test,readonly', image], capture=True)
        try:
            for _ in range(100):
                logs = run(['docker', 'logs', container], capture=True).stdout
                if 'Server listening' in logs:
                    break
                time.sleep(0.1)
            else:
                raise RuntimeError('sshd did not start: ' + logs)
            port = json.loads(run(['docker', 'inspect', '--format', '{{json .NetworkSettings.Ports}}', container], capture=True).stdout)['22/tcp'][0]['HostPort']
            host_key = run(['docker', 'exec', container, 'cat', '/etc/ssh/ssh_host_ed25519_key.pub'], capture=True).stdout.split()
            known = private / 'known_hosts'
            known.write_text('test-host ' + ' '.join(host_key[:2]) + '\n')
            base = ['ssh', '-F', 'none', '-4', '-p', port, '-i', str(leaf)]
            for option in ['IdentitiesOnly=yes', 'IdentityAgent=none', 'PreferredAuthentications=publickey',
                           'PubkeyAcceptedAlgorithms=ssh-ed25519-cert-v01@openssh.com', 'BatchMode=yes',
                           'ControlMaster=no', 'ControlPath=none', 'HostKeyAlias=test-host',
                           'UserKnownHostsFile=' + str(known), 'GlobalKnownHostsFile=none',
                           'StrictHostKeyChecking=yes', 'CheckHostIP=no', 'ConnectTimeout=10']:
                base.extend(['-o', option])

            identities = private / 'identities'
            identities.mkdir(mode=0o700)

            def login(name, account='agent', identity=None, success=True):
                # OpenSSH 10.3 filters a bare public identity when only certificate
                # algorithms are allowed. Load the certificate as the identity's
                # public half, with the matching private file still beside it.
                key = identities / name.removesuffix('.pub')
                shutil.copyfile(identity or leaf, key)
                key.chmod(0o600)
                Path(str(key) + '.pub').write_bytes((public / name).read_bytes())
                args = base.copy()
                args[args.index('-i') + 1] = str(key)
                args.extend(['-o', 'CertificateFile=' + str(public / name), account + '@127.0.0.1',
                             'printf ROGER_M1_LOGIN_OK'])
                result = subprocess.run(args, cwd=ROOT, capture_output=True, text=True, timeout=20)
                if success and (result.returncode != 0 or result.stdout != 'ROGER_M1_LOGIN_OK'):
                    debug = subprocess.run(args[:1] + ['-vvv'] + args[1:], cwd=ROOT, capture_output=True, text=True, timeout=20)
                    raise RuntimeError(f'{name}: expected login, got {result.returncode}: {debug.stderr}')
                if not success and (result.returncode == 0 or result.stdout):
                    raise RuntimeError(f'{name}: unexpected authentication or output')

            # IOP-002/003: every Security.framework signature authenticates.
            with ThreadPoolExecutor(max_workers=8) as pool:
                list(pool.map(lambda index: login(f'cert-{index}.pub'), range(1000)))
            print('PASS: 1000 Swift/SecKey certificates authenticated to Linux sshd', flush=True)
            original = (public / 'cert-0.pub').read_text().split()
            altered = bytearray(base64.b64decode(original[1]))
            altered[-1] ^= 1
            (public / 'tampered.pub').write_text(original[0] + ' ' + base64.b64encode(altered).decode() + '\n')
            for name in ['tampered.pub', 'wrong-ca.pub', 'wrong-host.pub', 'wrong-source.pub', 'expired.pub']:
                login(name, success=False)
            login('cert-0.pub', account='other', success=False)
            other = private / 'other-leaf'
            run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', other])
            login('cert-0.pub', identity=other, success=False)
            # Make the bare leaf usable on the server as a fallback control.
            # The invalid-certificate invocation must still fail; a deliberately
            # bare-key-only control then proves that the leaf really is usable.
            run(['docker', 'exec', container, '/bin/sh', '-c',
                 "mkdir -p /etc/ssh/roger/authorized_keys && cp /test/leaf.pub /etc/ssh/roger/authorized_keys/agent && "
                 "sed -i 's|AuthorizedKeysFile none|AuthorizedKeysFile /etc/ssh/roger/authorized_keys/%u|' /etc/ssh/sshd_config && "
                 "/usr/sbin/sshd -t && kill -HUP $(cat /run/sshd.pid)"])
            login('wrong-ca.pub', success=False)
            control = [value.replace('PubkeyAcceptedAlgorithms=ssh-ed25519-cert-v01@openssh.com',
                                     'PubkeyAcceptedAlgorithms=ssh-ed25519') for value in base]
            control.extend(['-o', 'CertificateFile=none', 'agent@127.0.0.1', 'printf ROGER_M1_BARE_CONTROL'])
            result = run(control, capture=True)
            if result.stdout != 'ROGER_M1_BARE_CONTROL':
                raise RuntimeError('bare-key control did not authenticate')
            logs = run(['docker', 'logs', container], capture=True).stdout
            accepted = logs.count('Accepted publickey for agent ')
            if accepted != 1001:
                raise RuntimeError(f'host log records {accepted} logins, expected 1000 certificates + one bare-key control')
            revision = run(['git', 'rev-parse', 'HEAD'], capture=True).stdout.strip()
            state = 'dirty' if run(['git', 'status', '--porcelain'], capture=True).stdout else 'clean'
            evidence = ['M1 certificate interoperability proof (partial milestone)',
                        revision + ' (' + state + ' working tree)',
                        run(['swift', '--version'], capture=True).stdout.strip(),
                        run(['go', 'version'], capture=True).stdout.strip(),
                        run(['ssh', '-V'], capture=True).stdout.strip(),
                        run(['docker', 'exec', container, '/usr/sbin/sshd', '-V'], capture=True).stdout.strip(),
                        'IOP-001/002/003/004 certificate subset: PASS',
                        '1000 accepted certificate logins plus one bare-key control; altered signature, wrong CA, host principal, source, account, expired certificate and wrong private key: refused',
                        'Untrusted certificate refuses fallback even with its bare leaf authorized at the server',
                        'Retained public artifacts: ' + str(retained / 'public'),
                        'Source scope for positive tests: explicitly requested 0.0.0.0/0 (any IPv4 source)',
                        'Full IOP scope matrix and M1 signed-message coverage remain pending.']
            (directory / 'evidence.txt').write_text('\n'.join(evidence) + '\n')
            (retained / 'evidence.txt').write_text('\n'.join(evidence) + '\n')
            (directory / 'sshd.log').write_text(logs)
            print('\n'.join(evidence), flush=True)
        finally:
            captured = subprocess.run(['docker', 'logs', container], cwd=ROOT, capture_output=True, text=True, timeout=30)
            (directory / 'sshd.log').write_text(captured.stdout + captured.stderr)
            (retained / 'sshd.log').write_text(captured.stdout + captured.stderr)
            shutil.copytree(public, retained / 'public')
            subprocess.run(['docker', 'rm', '-f', container], cwd=ROOT, capture_output=True, timeout=30)


if __name__ == '__main__':
    main()
