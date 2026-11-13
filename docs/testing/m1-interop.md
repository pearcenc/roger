# M1 certificate interoperability

M1 is in progress. The certificate codec has a software-CA proof; phone approval,
HTTP/secret signed-message coverage and the complete scope matrix remain pending.

Run on macOS with Xcode, the pinned Go toolchain, Docker, and OpenSSH available:

```sh
./scripts/interop.sh
```

The script builds a disposable Debian/OpenSSH container from
`scripts/interop/`, binds its SSH port only to loopback, creates a temporary
Ed25519 leaf, and asks the Swift test entry point for 1,000 certificates signed
by a software P-256 `SecKey`. The CA private key stays in memory. Only public
artifacts are mounted into the container. Each certificate is independently
verified in Go and inspected with `ssh-keygen -L`, then used for a real SSH
login. A successful command and the host's accepted-login log establish success.

The host rejects an altered signature, an unknown CA, the wrong host principal,
source or login account, an expired certificate, and the wrong private key. The
positive stress certificates explicitly request `0.0.0.0/0`; they allow any IPv4
source. They do not prove the entire multi-source scope matrix. A final control
allows the bare leaf at the server: the untrusted certificate still fails with
certificate-only authentication, while an explicitly bare-key invocation works.

The latest summary and host log are `build/interop/evidence.txt` and
`build/interop/sshd.log`. Each run also keeps its public artifacts, summary and
log in its own `build/interop/roger-m1-*/` directory. Temporary private leaf files
and the container are removed. These are new M1 artifacts; no spike code or
spike evidence is used.

The 2026-11-13 local run passed 1,000 certificate logins plus the bare-key
control with Swift 6.4.2, Go 1.27.4, macOS OpenSSH 10.3p1, and Linux OpenSSH 9.2.
It exercises the certificate portions of IOP-001/002/003/004. Full milestone
exit still requires the remaining signed messages and scope tests. Ordinary
Swift tests cover public-key forms/fingerprints (SWT-002/003), exact independent
prefixes (SWT-004), disallowed options and nesting (SWT-005), DER and scalar
bounds (SWT-006/010), strict fixture decoding and text limits (SWT-007/008),
source preservation, zero-serial regeneration, wrong-signer rejection, and
1,000 Security.framework signature conversions. Go runs GOT-007, signed
malformed-shape cases, and certificate/text fuzz targets.

The live test found that OpenSSH 10.3 filters a bare identity from its private-key
candidate list under `PubkeyAcceptedAlgorithms=ssh-ed25519-cert-v01@openssh.com`.
The matching certificate must also be available as `<keyfile>.pub`, so SSH loads
that identity as a certificate and finds the corresponding private key. The
harness verifies this arrangement; MNT-006 and GOT-034 now require it alongside
`<keyfile>-cert.pub`. The certificate-only algorithm list remains in force.

The approved Go SSH dependency is `golang.org/x/crypto` v0.56.0 (BSD license).
Its bounded unmarshalling, option ordering/nesting, public-point validation and
signature verification were inspected before use. Roger adds fixed-shape,
scalar-minimality and input-limit checks around the library.

The local vulnerability scan found no affected imported packages or reachable
symbols. It also reports module-level advisory GO-2026-5932 for the upstream
`openpgp` package, which Roger does not import; the SSH dependency uses neither
that package nor its symbols.
