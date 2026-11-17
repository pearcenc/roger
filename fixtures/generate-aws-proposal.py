#!/usr/bin/env python3
"""Build independent public proposal signing bytes from the profile vector."""
import base64
import json
from pathlib import Path
import struct


def string(value):
    return struct.pack('>I', len(value)) + value


def generate():
    root = Path(__file__).parent / 'vectors'
    profile = json.loads((root / 'aws-profile.json').read_text())[0]
    proposal = dict(v=1, operation='aws-profile-proposal', proposalId='0123456789abcdef0123456789abcdef',
                    nonce=base64.b64encode(bytes(range(32))).decode(), authorId='requester-01',
                    createdAt=1700000000, expiresAt=1700000900, profile=profile['body'],
                    requestedGrants=['requester-01'], intentSignature=base64.b64encode(bytes(64)).decode())
    audience = 'https://broker.example'
    message = b''.join(string(value) for value in [b'roger.aws-profile-proposal.v1',
                      b'aws-profile-proposal', proposal['proposalId'].encode(), bytes(range(32)),
                      audience.encode(), proposal['authorId'].encode()])
    message += struct.pack('>QQ', proposal['createdAt'], proposal['expiresAt'])
    message += string(base64.b64decode(profile['revision']))
    message += struct.pack('>I', len(proposal['requestedGrants']))
    message += b''.join(string(grant.encode()) for grant in proposal['requestedGrants'])
    (root / 'aws-proposal-input.json').write_text(json.dumps(dict(proposal=proposal, audience=audience,
        message=base64.b64encode(message).decode()), indent=2) + '\n')


if __name__ == '__main__':
    generate()
