"""Exercise hybrid user authentication on a disposable IPv4 loopback socket."""

import base64
import getpass
import pathlib
import re
import socket
import subprocess
import sys

def certificate_identity(path):
    fields = path.read_bytes().split()
    if fields[0] != b"ssh-mldsa44-ed25519-cert":
        raise ValueError("expected a hybrid user certificate")
    blob = base64.b64decode(fields[1], validate=True)
    # Extract the single test principal and the embedded CA after verification.
    length = 0
    for _ in range(3):
        _, length = read_string(blob, length)
    _, offset = read_string(blob, length + 12)  # Serial, role and key ID.
    inner, end = read_string(blob, offset)
    principal, principal_end = read_string(blob, inner)
    name = blob[principal:principal_end]
    if principal_end != end or not re.fullmatch(rb"roger-probe-[0-9a-f]{16}", name):
        raise ValueError("expected a single synthetic principal")
    offset = end + 16  # Valid-after and valid-before.
    for _ in range(3):
        _, offset = read_string(blob, offset)
    start, stop = read_string(blob, offset)
    ca = blob[start:stop]
    alg_start, alg_stop = read_string(ca, 0)
    if ca[alg_start:alg_stop] != b"ssh-mldsa87-p384":
        raise ValueError("expected an ML-DSA-87/P-384 CA")
    return name, b"ssh-mldsa87-p384 " + base64.b64encode(ca) + b"\n"


def read_string(blob, offset):
    start = offset + 4
    end = start + int.from_bytes(blob[offset:start], "big")
    if start > len(blob) or end > len(blob):
        raise ValueError("invalid SSH string")
    return start, end


def attempt(binaries, run, account, identity):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(8)
        port = listener.getsockname()[1]
        command = [
            str(binaries / "ssh"), "-v", "-F", "none", "-T", "-i", str(identity),
            "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
            "-o", "PubkeyAcceptedAlgorithms=ssh-mldsa44-ed25519-cert",
            "-o", "CertificateFile=none", "-o", "StrictHostKeyChecking=yes",
            "-o", "HostKeyAlias=roger-probe", "-o", "GlobalKnownHostsFile=none",
            "-o", f"UserKnownHostsFile={run / 'known_hosts'}", "-p", str(port),
            f"{account}@127.0.0.1", "/usr/bin/false",
        ]
        with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as client:
            try:
                with listener.accept()[0] as connection, (run / f"sshd-{port}.log").open("w") as log:
                    server = subprocess.Popen(
                        [str(binaries / "sshd"), "-i", "-e", "-f", str(run / "sshd_config")],
                        stdin=connection, stdout=connection, stderr=log,
                    )
                try:
                    output, diagnostic = client.communicate(timeout=12)
                    server.wait(timeout=6)
                finally:
                    if server.poll() is None:
                        server.kill()
                        server.wait()
            finally:
                if client.poll() is None:
                    client.kill()
                    client.wait()
        (run / f"ssh-{port}.log").write_text(diagnostic)
        return client.returncode, output, "Authenticated to 127.0.0.1" in diagnostic


def main(binaries, run, certificate):
    account = getpass.getuser()
    if not re.fullmatch(r"[a-zA-Z0-9_.-]+", account):
        raise ValueError("unsupported local account name")
    principal, ca = certificate_identity(certificate)
    (run / "ca.pub").write_bytes(ca)
    (run / "principals").write_bytes(principal + b"\n")
    (run / "known_hosts").write_bytes(b"roger-probe " + (run / "host.pub").read_bytes())
    (run / "sshd_config").write_text(f"""HostKey "{run / 'host'}"
SshdAuthPath "{binaries / 'sshd-auth'}"
SshdSessionPath "{binaries / 'sshd-session'}"
TrustedUserCAKeys "{run / 'ca.pub'}"
AuthorizedPrincipalsFile "{run / 'principals'}"
AuthorizedKeysFile none
CASignatureAlgorithms ssh-mldsa87-p384
PubkeyAcceptedAlgorithms ssh-mldsa44-ed25519-cert
AuthenticationMethods publickey
PasswordAuthentication no
KbdInteractiveAuthentication no
AllowUsers {account}
DisableForwarding yes
PermitTTY no
PermitUserRC no
ForceCommand /usr/bin/false
StrictModes no
""")
    # Match Roger's cert-only handoff. OpenSSH otherwise filters the bare
    # public leaf before it associates an explicitly configured certificate.
    identity = run / "certified-leaf"
    identity.unlink(missing_ok=True)
    identity.hardlink_to(run / "leaf")
    for public_name in ("certified-leaf.pub", "certified-leaf-cert.pub"):
        (run / public_name).write_bytes(certificate.read_bytes())
    outcomes = attempt(binaries, run, account, identity)
    if outcomes != (1, "", True):
        raise SystemExit("Hybrid certificate login did not produce authenticated exit status 1. See ignored run logs.")
    print("Server authenticated the hybrid user certificate and ran the inert forced command.")
    outcomes = attempt(binaries, run, account, run / "leaf")
    if outcomes != (255, "", False):
        raise SystemExit("The server did not reject the certificate-free attempt as expected.")
    print("Server rejected the same leaf without its certificate.")


if __name__ == "__main__":
    if len(sys.argv) != 4:
        raise SystemExit(f"Usage: {sys.argv[0]} <openssh-build-dir> <disposable-run-dir> <certificate.pub>")
    main(*(pathlib.Path(value).resolve() for value in sys.argv[1:]))
