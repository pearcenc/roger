"""Check a probe certificate and independently corrupt each signature component."""

import base64
import pathlib
import subprocess
import sys
import tempfile


def read_string(blob, start):
    size = int.from_bytes(blob[start : start + 4], "big")
    end = start + 4 + size
    if start + 4 > len(blob) or end > len(blob):
        raise ValueError("invalid SSH string")
    return start + 4, end


def signature_components(blob):
    # Certificate type, nonce and leaf, then serial and certificate role.
    offset = 0
    for _ in range(3):
        _, offset = read_string(blob, offset)
    offset += 12
    for _ in range(2):  # Key ID and principals.
        _, offset = read_string(blob, offset)
    offset += 16  # Valid-after and valid-before.
    for _ in range(4):  # Critical options, extensions, reserved and CA key.
        _, offset = read_string(blob, offset)
    envelope, end = read_string(blob, offset)
    algorithm, offset = read_string(blob, envelope)
    if blob[algorithm:offset] != b"ssh-mldsa87-p384" or end != len(blob):
        raise ValueError("unexpected CA signature envelope")
    composite, signature_end = read_string(blob, offset)
    _, r_end = read_string(blob, composite + 4627)
    _, s_end = read_string(blob, r_end)
    if s_end != signature_end or s_end != end:
        raise ValueError("unexpected composite signature length")
    return ("ML-DSA-87", composite + 4626), ("P-384", s_end - 1)


def inspect(ssh_keygen, path):
    return subprocess.run(
        [ssh_keygen, "-L", "-f", str(path)], capture_output=True, text=True, check=False
    )


def main(ssh_keygen, certificate):
    result = inspect(ssh_keygen, certificate)
    if result.returncode or "(using ssh-mldsa87-p384)" not in result.stdout:
        raise SystemExit(f"OpenSSH did not verify the composite certificate:\n{result.stderr}")

    kind, encoded = certificate.read_bytes().strip().split()
    blob = base64.b64decode(encoded, validate=True)
    with tempfile.TemporaryDirectory(prefix="roger-probe-cert-") as directory:
        altered = pathlib.Path(directory) / "altered-cert.pub"
        for component, offset in signature_components(blob):
            damaged = bytearray(blob)
            damaged[offset] ^= 1
            altered.write_bytes(kind + b" " + base64.b64encode(damaged) + b"\n")
            failure = inspect(ssh_keygen, altered)
            if not failure.returncode or "incorrect signature" not in failure.stderr.lower():
                raise SystemExit(f"OpenSSH did not reject the altered {component} signature as expected.")
            print(f"OpenSSH rejected the altered {component} signature.")
    print(f"OpenSSH verified the original composite certificate ({len(blob)} binary bytes).")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit(f"Usage: {sys.argv[0]} <ssh-keygen> <certificate.pub>")
    main(sys.argv[1], pathlib.Path(sys.argv[2]))
