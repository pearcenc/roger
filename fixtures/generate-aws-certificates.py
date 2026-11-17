#!/usr/bin/env python3
"""Independent deterministic public X.509 fixtures (cryptography >= 45).

Synthetic private scalars 0x01..01 and 0x02..02 are test inputs only; no private
key file is written. Never use these publicly known keys outside fixtures.
"""
import base64
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


def generate():
    ca_key = ec.derive_private_key(int.from_bytes(b'\x01' * 32), ec.SECP256R1())
    leaf_key = ec.derive_private_key(int.from_bytes(b'\x02' * 32), ec.SECP256R1())
    point = lambda key: key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    ca_point, leaf_point = point(ca_key), point(leaf_key)
    ca_id = hashlib.sha256(ca_point).digest()
    generation, ou = 'a' * 32, 'RogerTest'
    name = lambda ca: x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, ('roger-ca-' if ca else 'roger-') + generation),
                                 x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, ou)])
    vectors = []
    for start in [1800000000, 2524608000]:
        plan = dict(generation=generation, ou=ou, caPoint=ca_point, authenticationPoint=leaf_point,
                    caSerial=b'\x80\x01', leafSerial=b'\x02', notBefore=start,
                    caNotAfter=start + 150000000, leafNotAfter=start + 7776000)
        certificates = {}
        for ca in [True, False]:
            pub = ca_key.public_key() if ca else leaf_key.public_key()
            builder = (x509.CertificateBuilder().serial_number(32769 if ca else 2)
                       .issuer_name(name(True)).subject_name(name(ca)).public_key(pub)
                       .not_valid_before(datetime.fromtimestamp(start, timezone.utc))
                       .not_valid_after(datetime.fromtimestamp(plan['caNotAfter' if ca else 'leafNotAfter'], timezone.utc))
                       .add_extension(x509.BasicConstraints(ca, 0 if ca else None), critical=True)
                       .add_extension(x509.KeyUsage(not ca, False, False, False, False, ca, False, False, False), critical=True)
                       .add_extension(x509.SubjectKeyIdentifier(ca_id if ca else hashlib.sha256(leaf_point).digest()), critical=False)
                       .add_extension(x509.AuthorityKeyIdentifier(ca_id, None, None), critical=False))
            cert = builder.sign(ca_key, hashes.SHA256(), ecdsa_deterministic=True)
            certificates['caCertificate' if ca else 'leafCertificate'] = cert.public_bytes(serialization.Encoding.DER)
        encode = lambda v: base64.b64encode(v).decode() if isinstance(v, bytes) else v
        vectors.append(dict(plan={k: encode(v) for k, v in plan.items()}, **{k: encode(v) for k, v in certificates.items()}))
    return json.dumps(vectors, indent=2) + '\n'


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    path = Path(__file__).parent / 'vectors/aws-certificates.json'
    result = generate()
    if args.check:
        if path.read_text() != result:
            raise SystemExit('Stale AWS certificate fixtures')
        print('Checked deterministic AWS certificate fixtures')
    else:
        path.write_text(result)
