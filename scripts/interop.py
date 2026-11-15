#!/usr/bin/env python3
"""Manual macOS/Go/Docker certificate proof. Never uses signing identities or credentials."""
import base64
import datetime
import struct
from concurrent.futures import ThreadPoolExecutor
import json
import os
import re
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
    image = 'roger-interop-sshd:local'
    run(['docker', 'build', '-t', image, ROOT / 'scripts/interop'])
    container = 'roger-interop-' + uuid.uuid4().hex[:12]
    retained = directory / container
    retained.mkdir()
    with tempfile.TemporaryDirectory(prefix='run-', dir=directory) as temporary:
        private = Path(temporary)
        public = private / 'public'
        public.mkdir(mode=0o755)
        leaf = private / 'leaf'
        run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', leaf])
        shutil.copyfile(str(leaf) + '.pub', public / 'leaf.pub')
        subnet = f'198.18.{int(uuid.uuid4().hex[:2], 16)}'
        environment = dict(os.environ, ROGER_INTEROP_SOURCES=json.dumps([subnet + '.10/32', subnet + '.11/32']), ROGER_INTEROP_LEAF=str(leaf) + '.pub', ROGER_INTEROP_OUTPUT=str(public))
        run(['swift', 'test', '--filter', 'securityFrameworkSignatureStress'], env=environment)
        run(['go', 'test', './internal/sshcert', '-run', '^TestSwiftCertificates$', '-count=1', '-v'], env=environment)
        # OpenSSH inspection is useful independent parsing evidence, not a login.
        for certificate in sorted(public.glob('cert-*.pub')):
            listing = run(['ssh-keygen', '-L', '-f', certificate], capture=True).stdout
            for field in ['user certificate', 'test-host:agent', 'source-address 0.0.0.0/0', 'permit-pty']:
                if field not in listing:
                    raise RuntimeError(f'{certificate.name}: OpenSSH listing lacks {field}')
        network = container + '-net'
        run(['docker', 'network', 'create', '--internal', '--subnet', subnet + '.0/24', network], capture=True)
        try:
            run(['docker', 'run', '-d', '--rm', '--name', container, '-p', '127.0.0.1::22',
                 '--mount', f'type=bind,src={public},dst=/test,readonly', image], capture=True)
            run(['docker', 'network', 'connect', '--ip', subnet + '.2', network, container])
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

            shapes = json.loads((public / 'signature-shapes.json').read_text())
            if shapes['total'] != 1000 or shapes['highBit'] < 1 or shapes['short'] < 1:
                raise RuntimeError('stress set does not exercise high-bit and short scalars')
            cases = ['IOP-003 scalar conversion coverage: ' + json.dumps(shapes, sort_keys=True)]
            successful_logins = []

            def login(name, account='agent', identity=None, success=True, options=None, command='printf ROGER_INTEROP_LOGIN_OK'):
                # OpenSSH 10.3 filters a bare public identity when only certificate
                # algorithms are allowed. Load the certificate as the identity's
                # public half, with the matching private file still beside it.
                key = identities / name.removesuffix('.pub')
                shutil.copyfile(identity or leaf, key)
                key.chmod(0o600)
                Path(str(key) + '.pub').write_bytes((public / name).read_bytes())
                args = base.copy()
                args[args.index('-i') + 1] = str(key)
                args.extend(options or [])
                args.extend(['-o', 'CertificateFile=' + str(public / name), account + '@127.0.0.1', command])
                result = subprocess.run(args, cwd=ROOT, capture_output=True, text=True, timeout=20)
                if success and (result.returncode != 0 or result.stdout.strip() != 'ROGER_INTEROP_LOGIN_OK'):
                    debug = subprocess.run(args[:1] + ['-vvv'] + args[1:], cwd=ROOT, capture_output=True, text=True, timeout=20)
                    raise RuntimeError(f'{name}: expected login, got {result.returncode}: {debug.stderr}')
                if not success and (result.returncode == 0 or result.stdout):
                    raise RuntimeError(f'{name}: unexpected authentication or output')
                if not success and (result.returncode != 255 or 'Permission denied (publickey)' not in result.stderr):
                    raise RuntimeError(f'{name}: failed for a reason other than authentication: {result.stderr}')
                if success: successful_logins.append(name)
                return result

            # IOP-002/003: every Security.framework signature authenticates.
            with ThreadPoolExecutor(max_workers=8) as pool:
                list(pool.map(lambda index: login(f'cert-{index}.pub'), range(1000)))
            print('PASS: 1000 Swift/SecKey certificates authenticated to Linux sshd', flush=True)
            original = (public / 'cert-0.pub').read_text().split()
            altered = bytearray(base64.b64decode(original[1]))
            altered[-1] ^= 1
            (public / 'tampered.pub').write_text(original[0] + ' ' + base64.b64encode(altered).decode() + '\n')
            for name in ['tampered.pub', 'wrong-ca.pub', 'wrong-host.pub', 'wrong-source.pub', 'expired.pub', 'unknown-critical.pub']:
                login(name, success=False)
            login('cert-0.pub', account='other', success=False)
            other = private / 'other-leaf'
            run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', other])
            login('cert-0.pub', identity=other, success=False)
            # Compare every policy-bearing field against an independently issued
            # ssh-keygen reference. CA key and nonce are intentionally independent.
            def fields(text):
                blob = base64.b64decode(text.split()[1])
                result, offset = [], 0
                for width in [None, None, None, 8, 4, None, None, 8, 8, None, None, None, None, None]:
                    if width is None:
                        width = struct.unpack_from('>I', blob, offset)[0]
                        offset += 4
                    result.append(blob[offset:offset + width])
                    offset += width
                return result
            swift_fields = fields((public / 'cert-0.pub').read_text())
            reference_ca = private / 'reference-ca'
            run(['ssh-keygen', '-q', '-t', 'ecdsa', '-b', '256', '-N', '', '-f', reference_ca])
            stamp = lambda raw: datetime.datetime.fromtimestamp(int.from_bytes(raw, 'big'), datetime.timezone.utc).strftime('%Y%m%d%H%M%SZ')
            run(['ssh-keygen', '-q', '-s', reference_ca, '-I', 'roger:0123456789abcdef0123456789abcdef',
                 '-n', 'test-host:agent', '-z', str(int.from_bytes(swift_fields[3], 'big')),
                 '-V', stamp(swift_fields[7]) + ':' + stamp(swift_fields[8]), '-O', 'clear', '-O', 'permit-pty',
                 '-O', 'source-address=0.0.0.0/0', str(leaf) + '.pub'])
            reference_fields = fields(Path(str(leaf) + '-cert.pub').read_text())
            for index in [0, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]:
                if swift_fields[index] != reference_fields[index]:
                    raise RuntimeError(f'ssh-keygen reference differs at field {index}')
            shutil.copyfile(str(leaf) + '-cert.pub', public / 'reference.pub')
            cases.append('IOP-001: all policy-bearing fields equal an independently issued ssh-keygen reference')

            # A separate, explicitly permissive certificate is a positive
            # control for every forwarding test; it is never produced by Roger.
            run(['ssh-keygen', '-q', '-s', reference_ca, '-I', 'forwarding-control', '-n', 'test-host:agent',
                 '-V', '-1m:+5m', '-O', 'clear', '-O', 'permit-pty', '-O', 'permit-agent-forwarding',
                 '-O', 'permit-port-forwarding', '-O', 'permit-X11-forwarding', str(leaf) + '.pub'])
            shutil.copyfile(str(leaf) + '-cert.pub', public / 'forwarding-control.pub')
            shutil.copyfile(str(reference_ca) + '.pub', public / 'reference-ca.pub')
            run(['docker', 'exec', container, '/bin/sh', '-c', 'cat /test/reference-ca.pub >> /etc/ssh/roger/ca.pub'])

            # IOP-006: PTY is usable; no principals entry is independently tested
            # with the same login account and same still-valid certificate.
            login('cert-0.pub', options=['-tt'], command='test -t 0 && printf ROGER_INTEROP_LOGIN_OK')
            run(['docker', 'exec', container, 'mv', '/etc/ssh/roger/principals/agent', '/run/principals.saved'])
            login('cert-0.pub', success=False)
            run(['docker', 'exec', container, 'mv', '/run/principals.saved', '/etc/ssh/roger/principals/agent'])
            # Change source-address bytes without re-signing, retaining valid wire shape.
            tampered = base64.b64decode(original[1]).replace(b'0.0.0.0/0', b'1.0.0.0/0')
            (public / 'altered-options.pub').write_text(original[0] + ' ' + base64.b64encode(tampered).decode() + '\n')
            login('altered-options.pub', success=False)
            # Three isolated clients connect directly over an internal Docker
            # network, so sshd observes three distinct IPv4 sources, without NAT.
            # Only clients receive the temporary private leaf; the server has public artifacts.
            client_directory = private / 'scope-client'
            client_directory.mkdir(mode=0o700)
            client_key = client_directory / 'key'
            shutil.copyfile(leaf, client_key); client_key.chmod(0o600)
            shutil.copyfile(public / 'scope.pub', client_directory / 'key.pub')
            shutil.copyfile(known, client_directory / 'known_hosts')
            for suffix, allowed in [(10, True), (11, True), (12, False)]:
                args = ['docker', 'run', '--rm', '--network', network, '--ip', subnet + f'.{suffix}',
                        '--mount', f'type=bind,src={client_directory},dst=/client,readonly',
                        '--entrypoint', '/usr/bin/ssh', image, '-F', 'none', '-4', '-i', '/client/key',
                        '-o', 'CertificateFile=/client/key.pub', '-o', 'IdentitiesOnly=yes',
                        '-o', 'IdentityAgent=none', '-o', 'BatchMode=yes', '-o', 'ControlPath=none',
                        '-o', 'PubkeyAcceptedAlgorithms=ssh-ed25519-cert-v01@openssh.com',
                        '-o', 'HostKeyAlias=test-host', '-o', 'UserKnownHostsFile=/client/known_hosts',
                        '-o', 'GlobalKnownHostsFile=none', '-o', 'StrictHostKeyChecking=yes',
                        'agent@' + subnet + '.2', 'printf ROGER_INTEROP_LOGIN_OK']
                result = subprocess.run(args, cwd=ROOT, capture_output=True, text=True, timeout=30)
                if allowed:
                    if result.returncode != 0 or result.stdout != 'ROGER_INTEROP_LOGIN_OK':
                        raise RuntimeError('allowed scope source failed: ' + result.stderr)
                elif result.returncode != 255 or 'Permission denied (publickey)' not in result.stderr:
                    raise RuntimeError('out-of-scope source did not fail authentication: ' + result.stderr)
            cases.append('IOP-006: PTY; two source CIDRs each succeed, a third source fails; missing principals entry, host/account/source mismatch, expiry, wrong key, altered options, unknown critical option refused')

            # Real agent forwarding would expose an SSH_AUTH_SOCK on the server.
            # The local agent holds only a new throwaway control key.
            agent = run(['ssh-agent', '-s'], capture=True).stdout
            agent_socket = re.search(r'SSH_AUTH_SOCK=([^;]+)', agent).group(1)
            agent_pid = re.search(r'SSH_AGENT_PID=([0-9]+)', agent).group(1)
            agent_env = dict(os.environ, SSH_AUTH_SOCK=agent_socket, SSH_AGENT_PID=agent_pid)
            try:
                run(['ssh-add', other], env=agent_env, capture=True)
                # Explicit IdentityAgent for this one case overrides the default.
                opts = ['-A', '-o', 'IdentityAgent=' + agent_socket]
                # ssh uses the first option, so replace the existing default.
                old_base = base
                base = [v.replace('IdentityAgent=none', 'IdentityAgent=' + agent_socket) for v in base]
                login('cert-1.pub', options=opts, command='test -z "$SSH_AUTH_SOCK" && printf ROGER_INTEROP_LOGIN_OK')
                login('forwarding-control.pub', options=opts, command='test -n "$SSH_AUTH_SOCK" && printf ROGER_INTEROP_LOGIN_OK')
                base = old_base
            finally:
                run(['ssh-agent', '-k'], env=agent_env, capture=True)
            # Request remote forwarding: success at authentication followed by a
            # forwarding denial, with ExitOnForwardFailure making it observable.
            key = identities / 'cert-0'
            forwarding = base + ['-o', 'CertificateFile=' + str(public / 'cert-0.pub'),
                                 '-o', 'ExitOnForwardFailure=yes', '-R', '0:127.0.0.1:22', '-N', 'agent@127.0.0.1']
            forwarding[forwarding.index('-i') + 1] = str(key)
            result = subprocess.run(forwarding, cwd=ROOT, capture_output=True, text=True, timeout=20)
            if result.returncode == 0 or 'remote port forwarding failed' not in result.stderr:
                raise RuntimeError('remote forwarding was not denied: ' + result.stderr)
            login('forwarding-control.pub', options=['-o', 'ExitOnForwardFailure=yes', '-R', '0:127.0.0.1:22'])
            # Local forwarding is refused when a channel is actually opened.
            tunnel = base + ['-v', '-o', 'CertificateFile=' + str(public / 'cert-0.pub'),
                             '-W', '127.0.0.1:22', 'agent@127.0.0.1']
            tunnel[tunnel.index('-i') + 1] = str(key)
            result = subprocess.run(tunnel, cwd=ROOT, capture_output=True, text=True, timeout=20)
            if result.returncode == 0 or 'administratively prohibited' not in result.stderr:
                raise RuntimeError('direct TCP forwarding was not denied: ' + result.stderr)
            control_tunnel = tunnel.copy()
            control_tunnel[control_tunnel.index('-i') + 1] = str(identities / 'forwarding-control')
            control_tunnel = [v.replace('CertificateFile=' + str(public / 'cert-0.pub'),
                                        'CertificateFile=' + str(public / 'forwarding-control.pub')) for v in control_tunnel]
            result = subprocess.run(control_tunnel, cwd=ROOT, input='', capture_output=True, text=True, timeout=20)
            if result.returncode != 0 or not result.stdout.startswith('SSH-2.0-'):
                raise RuntimeError('forwarding positive control failed: ' + result.stderr)
            # A synthetic X authority lets the client actually send the X11
            # request. No X server or user's display credentials are used.
            xauth = private / 'xauth'
            xauth.write_text('#!/bin/sh\nfor arg; do if [ "$arg" = list ]; then printf "test/unix:0 MIT-MAGIC-COOKIE-1 0123456789abcdef0123456789abcdef\\n"; fi; done\n')
            xauth.chmod(0o700)
            old_display = os.environ.get('DISPLAY')
            os.environ['DISPLAY'] = 'localhost:0'
            try:
                result = login('cert-2.pub', options=['-vv', '-Y', '-o', 'XAuthLocation=' + str(xauth)],
                               command='test -z "$DISPLAY" && printf ROGER_INTEROP_LOGIN_OK')
                if 'X11 forwarding request failed' not in result.stderr:
                    raise RuntimeError('X11 request was not exercised: ' + result.stderr)
                login('forwarding-control.pub', options=['-Y', '-o', 'XAuthLocation=' + str(xauth)],
                      command='test -n "$DISPLAY" && printf ROGER_INTEROP_LOGIN_OK')
            finally:
                if old_display is None: os.environ.pop('DISPLAY', None)
                else: os.environ['DISPLAY'] = old_display
            cases.append('IOP-006: port forwarding (remote and direct), agent forwarding and X11 forwarding refused')

            # IOP-008: effective configuration, malformed revocation file, and a
            # real KRL revoked by serial, followed by a successful non-revoked control.
            effective = run(['docker', 'exec', container, '/usr/sbin/sshd', '-T', '-C', 'user=agent,host=test-host,addr=' + subnet + '.10'], capture=True).stdout
            (retained / 'sshd-effective.txt').write_text(effective)
            for setting in ['trustedusercakeys /etc/ssh/roger/ca.pub', 'authorizedprincipalsfile /etc/ssh/roger/principals/%u',
                            'revokedkeys /etc/ssh/roger/revoked.krl', 'passwordauthentication no', 'kbdinteractiveauthentication no']:
                if setting not in effective: raise RuntimeError('effective sshd config missing ' + setting)
            (public / 'empty-revocations').write_bytes(b'')
            # OpenSSH accepts an empty text RevokedKeys file at config validation.
            # Record actual behavior; a populated KRL remains Roger's requirement.
            empty = subprocess.run(['docker', 'exec', container, '/usr/sbin/sshd', '-t', '-o', 'RevokedKeys=/test/empty-revocations'], cwd=ROOT, capture_output=True, text=True, timeout=20)
            invalid_krl = subprocess.run(['docker', 'exec', container, 'ssh-keygen', '-Q', '-l', '-f', '/test/empty-revocations'], cwd=ROOT, capture_output=True, text=True, timeout=20)
            if invalid_krl.returncode == 0:
                raise RuntimeError('KRL preflight accepted an empty file')
            run(['docker', 'exec', container, 'ssh-keygen', '-Q', '-l', '-f', '/etc/ssh/roger/revoked.krl'], capture=True)
            cases.append('IOP-008: sshd -t accepts empty RevokedKeys (exit ' + str(empty.returncode) + '); ssh-keygen KRL preflight rejects it; configured KRL passes')
            (public / 'revoke.spec').write_text('serial: ' + str(int.from_bytes(swift_fields[3], 'big')) + '\n')
            run(['docker', 'exec', container, 'ssh-keygen', '-q', '-k', '-f', '/run/serial.krl', '-s', '/test/ca.pub', '/test/revoke.spec'])
            run(['docker', 'exec', container, 'cp', '/run/serial.krl', '/etc/ssh/roger/revoked.krl'])
            login('cert-0.pub', success=False)
            # Every stress certificate shares the one generated prefix/serial;
            # the independently generated scope certificate has another serial.
            # Restore the initial unrelated-key KRL for subsequent controls.
            run(['docker', 'exec', container, 'ssh-keygen', '-q', '-k', '-f', '/run/reset.krl', '/etc/ssh/ssh_host_ed25519_key.pub'])
            run(['docker', 'exec', container, 'cp', '/run/reset.krl', '/etc/ssh/roger/revoked.krl'])
            login('cert-0.pub')
            cases.append('IOP-008: effective directives checked; serial-revoked certificate refused; restored control succeeds')

            # IOP-009: expiry prevents new authentication, not an existing
            # session. Two independent authentications also prove no single use.
            run(['swift', 'test', '--filter', 'writeExpiryCertificate'], env=environment)
            run(['docker', 'exec', container, '/bin/sh', '-c', 'cat /test/short-ca.pub >> /etc/ssh/roger/ca.pub'])
            login('short-lived.pub')
            login('short-lived.pub')
            login('short-lived.pub', command='sleep 12; printf ROGER_INTEROP_LOGIN_OK')
            login('short-lived.pub', success=False)
            cases.append('IOP-009: same certificate authenticates twice; an existing session survives expiry; new login after expiry fails')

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
            control.extend(['-o', 'CertificateFile=none', 'agent@127.0.0.1', 'printf ROGER_INTEROP_BARE_CONTROL'])
            result = run(control, capture=True)
            if result.stdout != 'ROGER_INTEROP_BARE_CONTROL':
                raise RuntimeError('bare-key control did not authenticate')
            logs = run(['docker', 'logs', container], capture=True).stdout
            accepted = logs.count('Accepted publickey for agent ')
            expected_accepted = len(successful_logins) + 6  # two scope clients, three forwarding requests, bare control
            if accepted != expected_accepted:
                raise RuntimeError(f'host log records {accepted} logins, expected {expected_accepted} authentications')
            revision = run(['git', 'rev-parse', 'HEAD'], capture=True).stdout.strip()
            state = 'dirty' if run(['git', 'status', '--porcelain'], capture=True).stdout else 'clean'
            evidence = ['Certificate interoperability proof',
                        revision + ' (' + state + ' working tree)',
                        run(['swift', '--version'], capture=True).stdout.strip(),
                        run(['go', 'version'], capture=True).stdout.strip(),
                        run(['ssh', '-V'], capture=True).stdout.strip(),
                        run(['docker', 'exec', container, '/usr/sbin/sshd', '-V'], capture=True).stdout.strip(),
                        'IOP-001/002/003/004 certificate subset: PASS',
                        f'{accepted - 1} accepted certificate authentications plus one bare-key control; altered signature, wrong CA, host principal, source, account, expired certificate and wrong private key: refused',
                        'Untrusted certificate refuses fallback even with its bare leaf authorized at the server',
                        'Retained public artifacts: ' + str(retained / 'public'),
                        'Stress source scope: explicitly requested 0.0.0.0/0; separate scope clients use two exact /32 CIDRs',
                        *cases]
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
            subprocess.run(['docker', 'network', 'rm', network], cwd=ROOT, capture_output=True, timeout=30)


if __name__ == '__main__':
    main()
