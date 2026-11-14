# M1 wire-format and certificate interoperability

M1 is complete. The exit evidence is recorded in
[m1-evidence-2026-11-13.md](m1-evidence-2026-11-13.md). Phone signing and manual
request exchange follow in M2; no phone or deployed host is needed for M1.

## Reproduce

On macOS with Xcode, the pinned Go toolchain, Docker, Python 3 and OpenSSH:

```sh
swift build
swift test
./scripts/ci-go.sh
./fixtures/generate.sh --check
./scripts/interop.sh
```

The fixture generator invokes each production implementation independently.
Swift and Go rebuild and verify both producers' certificate intents (one and
several sources, overlap, and offline), secret intents (release and list), HTTP
authentication (all combinations of body/query present or absent, with Ed25519
and P-256 keys), and sealing context bytes. HTTP vectors bind the fingerprint
of their actual signing key. Tests reject changes to every signed field and
cross-domain substitutions. Existing public signatures are reused only after
checking the freshly rebuilt message, derived public key and signature.
HPKE encryption and release processing belong to M5.

## Live SSH proof

The harness builds a pinned Debian/OpenSSH container, publishes its SSH port
only on loopback, generates a temporary Ed25519 leaf, and asks the Swift test
entry point for 1,000 certificates signed by an in-memory software P-256
`SecKey`. The CA private key is never exported. Every certificate is verified
independently in Go, inspected with `ssh-keygen -L`, and used for a real SSH
login. The set must contain high-bit and short signature scalars. The host's
accepted-login log, together with successful commands, establishes success.

A separate `ssh-keygen` reference must match every policy-bearing field:
algorithm, leaf, serial, type, key ID, principal, validity, options, extensions
and reserved data. Its CA and nonce are independently generated.

The extended matrix checks:

- An intended login gets a PTY. A certificate naming two /32 CIDRs succeeds
  from both exact sources and fails from a third. These clients connect directly
  over an isolated Docker network, so their observed sources differ without NAT.
- A mismatched host principal, account or source, a missing principals entry,
  an expired certificate, a wrong leaf private key, an unknown CA, an altered
  signature or options, and a genuinely signed unknown critical option fail.
  Negative logins must fail at authentication, not at transport setup.
- Port forwarding (remote and direct TCP), agent forwarding and X11 forwarding
  fail under the Roger certificate. A separate permissive reference certificate
  proves each capability works with the same daemon and client configuration.
- The effective daemon configuration has the intended trust, principals,
  revocation and authentication directives. A serial-revoked leaf fails; the
  same certificate succeeds after the test KRL is reset.
- An empty revocation file fails the KRL preflight. OpenSSH 9.2 accepts it at
  `sshd -t`, so that command alone cannot enforce SSH-007. The host must run
  `ssh-keygen -Q -l -f <krl>` before enabling or replacing a KRL.
- A short-lived test certificate authenticates twice. An established session
  survives expiry, while a new authentication fails afterward. This test-only
  certificate does not change production issuance's fixed validity.
- After the bare leaf is authorized at the server, an untrusted certificate
  still fails with certificate-only algorithms; an explicitly bare-key control
  succeeds.

Only public artifacts are mounted in the server. Separate scope clients receive
only their temporary leaf, certificate and known-hosts file. Temporary private
keys, the synthetic SSH agent, containers and network are removed after the run.
No signing identity, real credential, deployed host or spike code is used.

## Coverage boundaries

The SWT and IOP catalogs span all milestones. M1's wire-format and software-CA
exit covers the following cases; the later cases need their implementing
milestones rather than stub assertions.

| Cases | Evidence |
| --- | --- |
| SWT-001 | Swift bounded wire primitive and malformed-input tests |
| SWT-002/003 | Both key forms, curve/length rejection, fingerprints against `ssh-keygen` |
| SWT-004/005/007/008 | Exact independent prefixes, fixed options/nesting, strict fixtures and text limits |
| SWT-006/010 | DER/mpint conversion and raw signature length/scalar bounds |
| SWT-009/011/033 | Both producers' signed-message vectors, signature verification and domain/field mutations |
| SWT-016/018/021/037 | Source preservation, injected zero-serial regeneration, wrong signer/message rejection and canonical source vectors |
| GOT-001/007/008/009 | Go wire/certificate parsers, signed-message vectors and raw signature verification, including fuzz seeds |
| IOP-001/002/003/004 | Independent reference fields, live logins, 1,000 `SecKey` conversions and Go verification; Swift parses `ssh-keygen` fixtures |
| IOP-005 | Both intent kinds, HTTP authentication and sealing `info`; HPKE sealing itself is M5 |
| IOP-006/008/009 | Live scope, forwarding, revocation, configuration and expiry matrix |

Phone intake, policy, review, custody and UI tests follow in M2 and later slices.
IOP-010/014/015/016 need functional `roger` orchestration; IOP-011 and sealing
operations in SWT-046 need M5. These are not claimed by the M1 exit.

## Evidence files and implementation notes

The latest summary and host log are `build/interop/evidence.txt` and
`build/interop/sshd.log`. Each run retains its public artifacts, effective daemon
configuration, summary and host log under `build/interop/roger-m1-*/`.
Build outputs and live public certificates are ignored; the dated exit report
records versions, source identity, commands and results for review.

OpenSSH 10.3 filters a bare identity from its private-key candidate list under
`PubkeyAcceptedAlgorithms=ssh-ed25519-cert-v01@openssh.com`. The matching
certificate must also be available as `<keyfile>.pub`, so SSH loads that identity
as a certificate and finds the private key beside it. The harness verifies this
arrangement; MNT-006 and GOT-034 require it alongside `<keyfile>-cert.pub`.

The approved Go SSH dependency is `golang.org/x/crypto` v0.56.0 (BSD license).
Its bounded unmarshalling, option ordering/nesting, public-point validation and
signature verification were inspected before use. Roger adds fixed-shape,
scalar-minimality and input-limit checks around the library. The vulnerability
scan reports no affected imported package or reachable symbol; its module-only
advisory GO-2026-5932 concerns the unimported upstream `openpgp` package.
