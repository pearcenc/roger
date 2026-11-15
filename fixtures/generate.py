#!/usr/bin/env python3
"""Generate public parser and cross-language certificate-intent fixtures."""
import argparse
import base64
import copy
import hashlib
import json
import os
import shutil
from pathlib import Path
import struct
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent
ALGORITHM = 'ssh-ed25519-cert-v01@openssh.com'
REQUEST_ID = '0123456789abcdef0123456789abcdef'


def ssh(*args):
    return subprocess.run(['ssh-keygen', *map(str, args)], check=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout


def string(data):
    if isinstance(data, str):
        data = data.encode()
    return struct.pack('>I', len(data)) + data


def parts(blob):
    """Split a known-good OpenSSH Ed25519 certificate into its 14 fields."""
    result, offset = [], 0
    for width in [None, None, None, 8, 4, None, None, 8, 8, None, None, None, None, None]:
        start = offset
        if width is None:
            width = struct.unpack_from('>I', blob, offset)[0]
            offset += 4
        offset += width
        result.append(blob[start:offset])
    if offset != len(blob):
        raise ValueError('Unexpected certificate layout')
    return result


def cert_text(blob):
    return (ALGORITHM + ' ' + base64.b64encode(blob).decode() + ' roger-public-test-fixture\n').encode()


def bootstrap(refresh):
    valid = ROOT / 'certs/valid'
    if not refresh:
        if all((valid / (name + '.pub')).exists() for name in ['one-source', 'several-sources']):
            return
        if any(valid.glob('*.pub')):
            raise SystemExit('Incomplete reference inputs; use --refresh-keys to replace them explicitly')
    keys = ROOT / '.keys'
    keys.mkdir(exist_ok=True, mode=0o700)
    os.chmod(keys, 0o700)
    # A unique private directory avoids overwriting any previous generation's keys.
    private = Path(tempfile.mkdtemp(prefix='generation-', dir=keys))
    ca, leaf = private / 'ca', private / 'leaf'
    ssh('-q', '-t', 'ecdsa', '-b', '256', '-N', '', '-C', 'throwaway-fixture-ca', '-f', ca)
    ssh('-q', '-t', 'ed25519', '-N', '', '-C', 'throwaway-fixture-leaf', '-f', leaf)
    valid.mkdir(parents=True, exist_ok=True)
    for serial, (name, addresses) in enumerate([
        ('one-source', '192.0.2.10/32'),
        ('several-sources', '192.0.2.10/32,198.51.100.0/24'),
    ], start=1):
        ssh('-q', '-s', ca, '-I', 'roger:' + REQUEST_ID,
            '-n', 'test-host:agent', '-z', str(serial),
            '-V', '20260101000000Z:20260101000500Z',
            '-O', 'clear', '-O', 'permit-pty', '-O', 'source-address=' + addresses,
            str(leaf) + '.pub')
        raw = base64.b64decode(Path(str(leaf) + '-cert.pub').read_text().split()[1])
        (valid / (name + '.pub')).write_bytes(cert_text(raw))
    (ROOT / 'ca.pub').write_bytes(Path(str(ca) + '.pub').read_bytes())
    (ROOT / 'leaf.pub').write_bytes(Path(str(leaf) + '.pub').read_bytes())


def generated(producer='all'):
    output = {}

    def emit(path, value):
        if not isinstance(value, bytes):
            value = (json.dumps(value, indent=2, ensure_ascii=False, sort_keys=True) + '\n').encode()
        output[path] = value

    for name in ['one-source', 'several-sources']:
        path = ROOT / 'certs/valid' / (name + '.pub')
        ssh('-L', '-f', path)  # Reference inputs must remain readable by OpenSSH.
    original = base64.b64decode((ROOT / 'certs/valid/one-source.pub').read_text().split()[1])
    fields = parts(original)
    mutations = {
        'truncated': original[:-1],
        'length-overrun': b'\xff\xff\xff\xff' + original[4:],
        'trailing-byte': original + b'\x00',
        'altered-signature': original[:-1] + bytes([original[-1] ^ 1]),
    }

    def mutate(name, index, value):
        edited = fields.copy()
        edited[index] = value
        mutations[name] = b''.join(edited)

    # Independently expected issuance prefixes: preserve the reference nonce,
    # leaf, serial and options, but use Roger's 60-second backdate + 300-second
    # forward validity instead of ssh-keygen's reference 300-second window.
    for name in ['one-source', 'several-sources']:
        reference = parts(base64.b64decode((ROOT / ('certs/valid/' + name + '.pub')).read_text().split()[1]))
        after = struct.unpack('>Q', reference[7])[0]
        reference[8] = struct.pack('>Q', after + 360)
        emit('certs/prefix/' + name + '.bin', b''.join(reference[:13]))

    source = fields[9][4:]
    mutate('duplicate-options', 9, string(source + source))
    mutate('unsorted-options', 9, string(source + string('force-command') + string(string('true'))))
    mutate('force-command', 9, string(string('force-command') + string(string('true')) + source))
    mutate('forwarding-extension', 10, string(string('permit-port-forwarding') + string(b'') + fields[10][4:]))
    mutate('empty-principals', 6, string(b''))
    mutate('host-type', 4, struct.pack('>I', 2))
    mutate('zero-serial', 3, struct.pack('>Q', 0))
    mutate('nonempty-reserved', 11, string(b'reserved'))
    leaf_blob = base64.b64decode((ROOT / 'leaf.pub').read_text().split()[1])
    mutate('wrong-ca-key-type', 12, string(leaf_blob))
    for name, blob in mutations.items():
        emit('certs/malformed/' + name + '.pub', cert_text(blob))
    emit('certs/malformed/expected.json', {name + '.pub': 'reject' for name in mutations})

    def integer(raw):
        return b'\x02' + bytes([len(raw)]) + raw

    der = []
    for name, r, s in [('high-bit-r', b'\x00\x80', b'\x01'), ('high-bit-s', b'\x01', b'\x00\x80'),
                       ('short', b'\x01', b'\x02')]:
        body = integer(r) + integer(s)
        der.append(dict(name=name, derHex=(b'\x30' + bytes([len(body)]) + body).hex(),
                        rMPIntHex=string(r).hex(), sMPIntHex=string(s).hex()))
    for name, raw in [('negative', '3006020180020101'), ('zero', '3006020100020101'),
                      ('non-minimal', '300702020001020101'), ('long-form-length', '308106020101020101'),
                      ('trailing', '300602010102010100'), ('truncated', '30060201010201'),
                      ('oversize', '3026022101' + '00' * 32 + '020101')]:
        der.append(dict(name=name, derHex=raw, reject=True))
    emit('der/signatures.json', der)
    emit('vectors/source-addresses.json', [
        {'addresses': ['192.0.2.10/32'], 'valid': True},
        {'addresses': ['0.0.0.0/0'], 'valid': True},
        {'addresses': ['10.0.0.0/8', '10.1.0.0/16'], 'valid': True},
        {'addresses': ['192.0.2.10/32', '198.51.100.0/24'], 'valid': True},
        *[{'addresses': value, 'valid': False} for value in [
            None, [], ['192.000.2.0/24'], ['192.0.2.1/24'], ['192.0.2.0/33'],
            ['192.0.2.0'], ['192.0.2.0/024'], ['::/0'],
            ['198.51.100.0/24', '192.0.2.10/32'], ['192.0.2.0/24'] * 2,
            [f'192.0.2.{i}/32' for i in range(33)],
        ]],
    ])
    # Both production codecs independently produce these messages and signatures.
    # No Python wire-message encoder supplies the expected result.
    inputs = []
    for name, addresses, audience, reason in [
        ('one-source', ['192.0.2.10/32'], 'https://broker.example', 'Rotate storage logs'),
        ('several-sources', ['192.0.2.10/32', '198.51.100.0/24'], 'https://broker.example:8443', 'Approve café 🔑'),
        ('overlap', ['0.0.0.0/0', '10.0.0.0/8', '10.1.0.0/16', '255.255.255.255/32'], 'https://broker.example', ''),
        ('offline', ['192.0.2.0/24', '192.0.2.0/32'], 'offline', 'Manual exchange'),
    ]:
        inputs.append({'name': name, 'fields': {
            'requestId': REQUEST_ID, 'audience': audience, 'requesterId': 'test-agent',
            'createdAt': 1794480000, 'expiresAt': 1794480300, 'reason': reason,
            'leafKey': base64.b64encode(leaf_blob[-32:]).decode(),
            'hostId': 'test-host', 'account': 'agent-ops', 'sourceAddresses': addresses,
        }})
    emit('vectors/certificate-inputs.json', inputs)
    with tempfile.TemporaryDirectory(prefix='roger-message-vectors-') as temporary:
        directory = Path(temporary)
        input_path = directory / 'inputs.json'
        input_path.write_bytes(output['vectors/certificate-inputs.json'])
        commands = {
            'go': ['go', 'test', './internal/wire', '-run', '^TestWriteCertificateVectors$', '-count=1'],
            'swift': ['swift', 'test', '--filter', 'writeCertificateVectors'],
        }
        for language, command in commands.items():
            if producer not in ('all', language):
                path = 'vectors/certificate-' + language + '.json'
                emit(path, json.loads((ROOT / path).read_bytes()))
                continue
            if not shutil.which(command[0]):
                raise SystemExit(f'{command[0]} is required for independent M1 vectors')
            destination = directory / (language + '.json')
            environment = dict(os.environ, ROGER_VECTOR_INPUT=str(input_path),
                               ROGER_VECTOR_OUTPUT=str(destination),
                               ROGER_VECTOR_REFERENCE=str(ROOT / ('vectors/certificate-' + language + '.json')))
            subprocess.run(command, cwd=ROOT.parent, env=environment, check=True)
            emit('vectors/certificate-' + language + '.json', json.loads(destination.read_bytes()))

    # Remaining M1 signed messages: both kinds of secret intent and HTTP
    # with/without body and query, signed by requester and phone key algorithms.
    message_inputs = []
    for name, item in [('release', {'itemId': 'SyntheticItem_1', 'itemName': 'Deploy café 🔑'}), ('list', {})]:
        message_inputs.append({'name': name, 'algorithm': 'ssh-ed25519', 'secret': {
            'requestId': REQUEST_ID, 'audience': 'https://broker.example', 'requesterId': 'test-agent',
            'createdAt': 1794480000, 'expiresAt': 1794480300, 'reason': 'Synthetic approval',
            'hostId': 'test-vault', 'recipientKey': base64.b64encode(bytes(range(32))).decode(), **item,
        }})
    fingerprint = 'SHA256:' + base64.b64encode(hashlib.sha256(leaf_blob).digest()).decode().rstrip('=')
    for algorithm in ['ssh-ed25519', 'ecdsa-sha2-nistp256']:
        for body in [b'', b'{"v":1,"reason":"caf\xc3\xa9"}']:
            for target in ['/v1/requests', '/v1/requests?wait=30&opaque=%2f%2F+&wait=0']:
                message_inputs.append({'name': algorithm + ('-body' if body else '-empty') + ('-query' if '?' in target else '-path'),
                                       'algorithm': algorithm, 'http': {
                    'audience': 'https://broker.example:8443', 'key': fingerprint,
                    'method': 'POST' if body else 'GET', 'target': target, 'ts': 1794480000,
                    'body': base64.b64encode(body).decode(),
                }})
    emit('vectors/messages-inputs.json', message_inputs)
    with tempfile.TemporaryDirectory(prefix='roger-signed-vectors-') as temporary:
        directory = Path(temporary)
        input_path = directory / 'inputs.json'
        input_path.write_bytes(output['vectors/messages-inputs.json'])
        for language, command in {
            'go': ['go', 'test', './internal/wire', '-run', '^TestWriteMessageVectors$', '-count=1'],
            'swift': ['swift', 'test', '--filter', 'writeMessageVectors'],
        }.items():
            path = 'vectors/messages-' + language + '.json'
            if producer not in ('all', language):
                emit(path, json.loads((ROOT / path).read_bytes()))
                continue
            destination = directory / (language + '.json')
            environment = dict(os.environ, ROGER_MESSAGE_INPUT=str(input_path),
                               ROGER_MESSAGE_OUTPUT=str(destination), ROGER_MESSAGE_REFERENCE=str(ROOT / path))
            subprocess.run(command, cwd=ROOT.parent, env=environment, check=True)
            emit(path, json.loads(destination.read_bytes()))

    # M5: independent native HPKE producers, with only public synthetic keys.
    sealing_inputs = []
    for entry in message_inputs[:2]:
        plaintext = ({'v': 1, 'items': [{'id': 'SyntheticItem_1', 'name': 'Deploy café 🔑',
                                       'category': 'ApiCredentials'}]} if entry['name'] == 'list' else
                     {'v': 1, 'item': {'id': 'SyntheticItem_1', 'name': 'Deploy café 🔑',
                                      'category': 'ApiCredentials'}, 'notes': '',
                      'fields': [{'id': 'credential', 'label': 'credential', 'type': 'Concealed',
                                  'section': '', 'value': 'ROGER-CANARY-synthetic-hpke-value'}]})
        sealing_inputs.append({'name': entry['name'], 'request': entry['secret'],
                               'privateKey': base64.b64encode(hashlib.sha256(
                                   ('roger synthetic recipient ' + entry['name']).encode()).digest()).decode(),
                               'plaintext': base64.b64encode(json.dumps(plaintext, ensure_ascii=False,
                                   separators=(',', ':')).encode()).decode()})
    emit('vectors/sealed-inputs.json', sealing_inputs)
    with tempfile.TemporaryDirectory(prefix='roger-sealing-vectors-') as temporary:
        directory = Path(temporary)
        input_path = directory / 'inputs.json'
        input_path.write_bytes(output['vectors/sealed-inputs.json'])
        for language, command in {
            'go': ['go', 'test', './internal/sealed', '-run', '^TestWriteSealingVectors$', '-count=1'],
            'swift': ['swift', 'test', '--filter', 'writeSealingVectors'],
        }.items():
            path = 'vectors/sealed-' + language + '.json'
            if producer not in ('all', language):
                emit(path, json.loads((ROOT / path).read_bytes()))
                continue
            destination = directory / (language + '.json')
            environment = dict(os.environ, ROGER_SEAL_INPUT=str(input_path),
                               ROGER_SEAL_OUTPUT=str(destination), ROGER_SEAL_REFERENCE=str(ROOT / path))
            subprocess.run(command, cwd=ROOT.parent, env=environment, check=True)
            emit(path, json.loads(destination.read_bytes()))

    requester = {'id': 'test-agent', 'label': 'Synthetic requester',
                 'publicKey': ' '.join((ROOT / 'leaf.pub').read_text().split()[:2])}
    host = {'id': 'test-host', 'name': 'Synthetic host', 'kind': 'ssh',
            'requesters': [{'id': 'test-agent'}]}
    policy = {'v': 1, 'requesters': [requester], 'hosts': [host]}
    policies = {'absent': copy.deepcopy(policy)}
    for name, value in [('null', None), ('empty', []), ('populated', ['agent', 'deploy'])]:
        variant = copy.deepcopy(policy)
        guard = variant['hosts'][0]['requesters'][0]
        guard['allowedAccounts'] = value
        guard['allowedSourceCIDRs'] = ['192.0.2.0/24', '198.51.100.0/24'] if name == 'populated' else value
        policies[name] = variant
    for count in [1, 2]:
        variant = copy.deepcopy(policy)
        for i in range(count):
            variant['hosts'].append({'id': f'test-vault-{i}', 'name': f'Synthetic vault {i}', 'kind': 'vault',
                                      'vaultId': f'test-vault-id-{i}', 'requesters': [{'id': 'test-agent'}]})
        policies[f'{count}-vaults'] = variant
    digests = {}
    for name, value in policies.items():
        path = 'policy/valid/' + name + '.json'
        emit(path, value)
        digests[name + '.json'] = 'SHA256:' + base64.b64encode(hashlib.sha256(output[path]).digest()).decode().rstrip('=')
    emit('policy/digests.json', digests)
    for name in ['legacy-prefix', 'unknown-requester', 'token-member']:
        value = copy.deepcopy(policy)
        if name == 'legacy-prefix':
            value['hosts'][0]['principalPrefix'] = 'example:test-host'
        elif name == 'unknown-requester':
            value['hosts'][0]['requesters'][0]['id'] = 'unknown'
        elif name == 'token-member':
            value['token'] = 'ROGER-CANARY-synthetic-token-not-a-credential'
        emit('policy/invalid/' + name + '.json', value)
    emit('onepassword/item.json', {
        'id': 'synthetic-item', 'title': 'Synthetic fixture', 'category': 'Login',
        'vaultId': 'synthetic-vault', 'sections': [], 'tags': [], 'websites': [], 'files': [],
        'version': 1, 'createdAt': '2026-01-01T00:00:00Z', 'updatedAt': '2026-01-01T00:00:00Z',
        'notes': 'ROGER-CANARY-synthetic-notes',
        'fields': [{'id': 'password', 'title': 'password', 'fieldType': 'Concealed',
                    'value': 'ROGER-CANARY-synthetic-password'}],
    })
    # Full synthetic provider catalog. These are decoder/projection inputs,
    # never evidence of a real SDK read or a live vault.
    base_item = json.loads(output['onepassword/item.json'])
    rich = copy.deepcopy(base_item)
    rich.update(id='rich-item', title='Synthetic duplicate name', category='ApiCredentials',
                sections=[{'id': 'deploy', 'title': 'Deployment'}],
                fields=[{'id': 'credential', 'title': 'Credential', 'fieldType': 'Concealed',
                         'sectionId': 'deploy', 'value': 'ROGER-CANARY-catalog-credential'},
                        {'id': 'username', 'title': 'Username', 'fieldType': 'Text', 'value': 'synthetic-user'},
                        {'id': 'otp', 'title': 'OTP', 'fieldType': 'Totp', 'value': 'ROGER-CANARY-catalog-otp'}],
                files=[{'id': 'file', 'name': 'ROGER-CANARY-catalog-file', 'size': 42,
                        'content': 'ROGER-CANARY-catalog-attachment'}],
                document={'content': 'ROGER-CANARY-catalog-document'},
                websites=[{'url': 'https://ROGER-CANARY-catalog.example'}],
                tags=['ROGER-CANARY-catalog-tag'], extra='ROGER-CANARY-catalog-extra')
    duplicate = copy.deepcopy(base_item)
    duplicate.update(id='duplicate-item', title=rich['title'], category='FutureCategory')
    empty = copy.deepcopy(base_item)
    empty.update(id='empty-item', title='Synthetic empty item', fields=[], notes='')
    otp = copy.deepcopy(base_item)
    otp.update(id='otp-only-item', title='Synthetic OTP only', fields=[rich['fields'][2]])
    oversize = copy.deepcopy(base_item)
    oversize.update(id='oversize-item', title='Synthetic oversize item',
                    notes='ROGER-CANARY-' + 'x' * 32768)
    for name, value in [('rich', rich), ('duplicate', duplicate), ('empty', empty),
                        ('otp-only', otp), ('oversize', oversize)]:
        emit('onepassword/' + name + '.json', value)
    # Overviews intentionally include extra properties to catch accidental
    # forwarding. Duplicate titles must survive a private list.
    emit('onepassword/overviews.json', [rich, duplicate, empty, otp])
    emit('onepassword/catalog.json', {'vaultId': 'synthetic-vault', 'items': [
        {'file': name + '.json', 'outputLimit': name == 'oversize'}
        for name in ['rich', 'duplicate', 'empty', 'otp-only', 'oversize']]})

    # M3's inventory and requester registry live in one private broker config
    # and phone-approved SQLite enrollment respectively; no legacy sibling files.
    broker = {'brokerId': 'fixture-broker', 'advertisedOrigin': 'https://broker.example',
              'listen': '127.0.0.1:8443', 'stateDir': '/var/lib/roger',
              'limits': {'pendingPerRequester': 5, 'pendingTotal': 100, 'createPerMinute': 6},
              'apns': {'enabled': False}, 'log': {'level': 'info'},
              'hosts': [{'id': 'test-host', 'name': 'Synthetic host', 'kind': 'ssh',
                         'address': 'host.example', 'port': 22}]}
    for name, accounts in [('absent', 'absent'), ('null', None), ('empty', []), ('populated', ['agent', 'deploy'])]:
        value = copy.deepcopy(broker)
        if accounts != 'absent':
            value['hosts'][0]['accounts'] = accounts
        emit('broker/valid/' + name + '.json', value)
    vault_config = copy.deepcopy(broker)
    vault_config['hosts'] = [{'id': 'test-vault', 'name': 'Synthetic vault', 'kind': 'vault'}]
    emit('broker/valid/vault.json', vault_config)
    for name, value in [('address', ''), ('port', 0), ('accounts', None), ('vaultId', 'provider-vault')]:
        invalid_vault = copy.deepcopy(vault_config)
        invalid_vault['hosts'][0][name] = value
        emit('broker/invalid/vault-' + name + '.json', invalid_vault)
    invalid = {
        'unknown-kind': ('kind', 'unknown'), 'vault-with-address': ('kind', 'vault'),
        'missing-address': ('address', None), 'invalid-port': ('port', 0),
        'invalid-id': ('id', 'Invalid'), 'invalid-account': ('accounts', ['bad account']),
        'duplicate-accounts': ('accounts', ['agent', 'agent']),
        'invalid-ca': ('caFingerprint', 'SHA256:invalid'),
        'unknown-host-field': ('extra', True),
    }
    for name, (field, replacement) in invalid.items():
        value = copy.deepcopy(broker)
        value['hosts'][0][field] = replacement
        emit('broker/invalid/' + name + '.json', value)
    for name, field, replacement in [
        ('legacy-config-dir', 'configDir', '/tmp'), ('bootstrap-requesters', 'requesters', []),
        ('legacy-audit', 'audit', {}), ('credential', 'onePasswordToken', 'ROGER-CANARY-not-a-token'),
        ('null-hosts', 'hosts', None), ('duplicate-hosts', 'hosts', broker['hosts'] * 2),
        ('non-https', 'advertisedOrigin', 'http://broker.example'),
        ('public-listen', 'listen', '0.0.0.0:8443'),
    ]:
        value = copy.deepcopy(broker)
        value[field] = replacement
        emit('broker/invalid/' + name + '.json', value)
    emit('inventory.json', {'stage': 'M5 HPKE and synthetic SDK catalog; device and pipeline gates pending', 'generated': sorted(output),
                           'pending': []})
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--producer', choices=['all', 'go', 'swift'], default='all',
                        help='regenerate selected codec vectors; preserve the other committed set')
    parser.add_argument('--check', action='store_true', help='compare generated bytes without writing')
    parser.add_argument('--refresh-keys', action='store_true', help='replace public reference keys and certificates')
    args = parser.parse_args()
    if args.check and args.refresh_keys:
        parser.error('--check and --refresh-keys cannot be combined')
    if args.check:
        if not (ROOT / 'certs/valid/one-source.pub').exists():
            raise SystemExit('Missing OpenSSH inputs; generate fixtures first')
    else:
        bootstrap(args.refresh_keys)
    outputs = generated(args.producer)
    mismatches = []
    for name, data in outputs.items():
        path = ROOT / name
        if args.check:
            if not path.exists() or path.read_bytes() != data:
                mismatches.append(name)
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
    if mismatches:
        raise SystemExit('Stale fixtures: ' + ', '.join(mismatches))
    print(f'{"Checked" if args.check else "Generated"} {len(outputs)} public fixtures')


if __name__ == '__main__':
    main()
