#!/usr/bin/env python3
"""Generate public AWS intent vectors independently of the Go and Swift codecs."""
import base64
import json
from pathlib import Path
import struct


def string(value):
    return struct.pack('>I', len(value)) + value


def generate():
    fields = dict(
        requestId='0123456789abcdef0123456789abcdef',
        nonce=base64.b64encode(bytes(range(32))).decode(),
        audience='https://broker.example', requesterId='requester-01',
        createdAt=1700000000, expiresAt=1700000120, profileId='acme-dns',
        profileRevision=base64.b64encode(bytes(range(32, 64))).decode(),
        duration=900, recipientKey=base64.b64encode(bytes(range(64, 96))).decode())
    vectors = []
    for name, reason in [('unicode', 'Renew café certificate'), ('empty', ''),
                         ('decomposed', 'Renew cafe\u0301 certificate'), ('limit', 'é' * 128)]:
        current = dict(fields, reason=reason)
        message = b''.join(string(value) for value in [
            b'roger.aws-request-intent.v1', b'aws-session', current['requestId'].encode(),
            base64.b64decode(current['nonce']), current['audience'].encode(),
            current['requesterId'].encode()])
        message += struct.pack('>QQ', current['createdAt'], current['expiresAt'])
        message += string(current['profileId'].encode())
        message += string(base64.b64decode(current['profileRevision']))
        message += struct.pack('>I', current['duration']) + string(reason.encode())
        message += string(base64.b64decode(current['recipientKey']))
        vectors.append(dict(name=name, fields=current,
                            message=base64.b64encode(message).decode()))
    path = Path(__file__).parent / 'vectors/aws-intent.json'
    path.write_text(json.dumps(vectors, ensure_ascii=False, indent=2) + '\n')


if __name__ == '__main__':
    generate()
