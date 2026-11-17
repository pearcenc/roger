#!/usr/bin/env python3
"""Independently encode public profile revision and strict-boundary vectors."""
import base64
import hashlib
import json
from pathlib import Path
import struct


def generate():
    fields = dict(v=1, profileId='acme-dns', displayName='ACME DNS',
                  ssoStartUrl='https://example.awsapps.com/start', ssoRegion='us-east-2',
                  accountId='123456789012', bootstrapRole='RogerBootstrap', region='us-east-2',
                  trustAnchorArn='arn:aws:rolesanywhere:us-east-2:123456789012:trust-anchor/00000000-0000-4000-8000-000000000001',
                  profileArn='arn:aws:rolesanywhere:us-east-2:123456789012:profile/00000000-0000-4000-8000-000000000002',
                  roleArn='arn:aws:iam::123456789012:role/services/RogerAcmeDns',
                  certificateOu='RogerAcmeDns', permissionScope='TXT changes for example.com ACME challenges', duration=900)
    strings = ['roger.aws-profile.v1'] + [value for key, value in fields.items() if key not in ('v', 'duration')]
    message = b''
    for text in strings:
        raw = text.encode()
        message += struct.pack('>I', len(raw)) + raw
    message += struct.pack('>I', fields['duration'])
    cases = [dict(name='valid', body=fields, revision=base64.b64encode(hashlib.sha256(message).digest()).decode())]
    for key in fields:
        for null in (False, True):
            body = dict(fields)
            if null:
                body[key] = None
            else:
                del body[key]
            cases.append(dict(name=f'{key}-' + ('null' if null else 'missing'), body=body))
    for key, value in [
        ('v', 2), ('duration', 3600), ('profileId', 'Bad'), ('displayName', ' '),
        ('displayName', 'é' * 129), ('displayName', '\u00a0'), ('displayName', '\u3000'), ('certificateOu', 'x' * 65), ('certificateOu', '\n'),
        ('permissionScope', ''), ('accountId', '1234'), ('bootstrapRole', 'role/path'),
        ('ssoStartUrl', 'https://example.awsapps.com.evil.test/start'),
        ('ssoStartUrl', 'https://example.awsapps.com/start?redirect=evil'),
        ('ssoStartUrl', 'https://example.awsapps.com/start/'),
        ('ssoStartUrl', 'https://user@example.awsapps.com/start'),
        ('ssoStartUrl', 'https://example.awsapps.com:443/start'),
        ('ssoStartUrl', 'https://example.awsapps.com/start\n'),
        ('ssoRegion', 'https://evil.test'), ('region', 'us-gov-west-1'),
        ('region', 'cn-north-1'), ('region', 'us-east-1'),
        ('trustAnchorArn', fields['trustAnchorArn'].replace('123456789012', '999999999999')),
        ('profileArn', fields['profileArn'].replace('profile/', 'trust-anchor/')),
        ('profileArn', fields['profileArn'] + '/extra'),
        ('profileArn', fields['profileArn'].replace('profile/', 'profile-alias/')),
        ('roleArn', fields['roleArn'].replace('123456789012', '999999999999')),
        ('roleArn', fields['roleArn'].replace('role/', 'user/')),
        ('roleArn', 'arn:aws:iam::123456789012:role/a/../b'),
        ('endpoint', 'https://evil.test'), ('privateKey', 'synthetic-disallowed'),
    ]:
        cases.append(dict(name=f'invalid-{key}-{len(cases)}', body=dict(fields, **{key: value})))
    for label in ['ACME café', 'ACME cafe\u0301']:
        changed = dict(fields, displayName=label)
        wire = b''
        for key, value in [('domain', 'roger.aws-profile.v1')] + list(changed.items()):
            if key in ('v', 'duration'):
                continue
            raw = value.encode()
            wire += struct.pack('>I', len(raw)) + raw
        wire += struct.pack('>I', changed['duration'])
        cases.append(dict(name='unicode-' + str(len(cases)), body=changed,
                          revision=base64.b64encode(hashlib.sha256(wire).digest()).decode()))
    path = Path(__file__).parent / 'vectors/aws-profile.json'
    path.write_text(json.dumps(cases, ensure_ascii=False, indent=2) + '\n')


if __name__ == '__main__':
    generate()
