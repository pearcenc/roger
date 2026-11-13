# Certificate interoperability spike

Branch: `spike/ssh-certificate-poc`. PoC quality only.

This starts M1 with a SwiftPM library and a macOS command that signs an Ed25519
leaf public key using an ephemeral software P-256 CA. No private CA key is saved.
The library encodes SSH wire fields; the executable owns key generation and signing.
There are no third-party dependencies.

Run locally:

```sh
swift test
ssh-keygen -q -t ed25519 -N '' -f /tmp/rogers-leaf
swift run certificate-spike /tmp/rogers-leaf.pub spike@test 127.0.0.1/32 /tmp/rogers-cert
ssh-keygen -Lf /tmp/rogers-cert/leaf-cert.pub
```

In a restricted workspace, the tested build command was:

```sh
CLANG_MODULE_CACHE_PATH=/tmp/rogers-clang-cache swift test --disable-sandbox --scratch-path /tmp/rogers-spike-build
```

Verified: Swift build, two Swift Testing tests (mpint sign padding and signature
coverage/tampering), and OpenSSH certificate inspection. The emitted certificate
has one principal, source-address, permit-pty, 60-second backdating, and 300-second
validity from approval.

An installable iPhone variant is now available; see [phone test instructions](phone-spike.md).

Next experiment: install the generated public CA on a disposable Linux sshd,
configure its authorized principal as `spike@test`, and authenticate using the
matching leaf private key and generated certificate. Use a source CIDR that
matches the address that sshd actually observes. This has not been run; inspection
is not proof of certificate authentication.

Limits: shell shape only; no strict certificate decoder, policy validation,
request intent verification, DER converter, Secure Enclave, iOS UI, broker, or mint.
The CLI inputs are operator-supplied experiment inputs, not an approval boundary.
CryptoKit raw r||s is converted directly to SSH mpints. The physical-phone signing
and DER conversion experiment remains open. Do not install this CA on real hosts.
