# 0047 — Plan Roger’s post-quantum cryptography migration

**Found:** Review against [NSA post-quantum transition guidance](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/)\
**Affects:** Roger’s wire protocol, SSH and sudo certificate formats, local key custody, sealed results and software dependencies

## What happens

Roger fixes its SSH CA and phone transport signatures to P-256, its requester
identity and SSH leaf keys to Ed25519, and its result encryption to X25519
HPKE. The phone also wraps vault service-account tokens using P-256 ECIES.
The repository documents individual primitives. It still needs a migration
plan for the wire formats, keys and trust records Roger controls.
[Protocol](../docs/reference/protocol.md) ·
[Vault token custody](../docs/design/secret-release.md#3-token-enrollment-and-custody)

### SSH CA compatibility

- **iPhone signing.** The iOS 27.2 SDK exposes Secure Enclave ML-DSA-65 and
  ML-DSA-87 starting in iOS 26, above Roger's iOS 18 deployment target. A
  compile-only probe targeting iOS 18 passed with an iOS 26 availability guard
  around ML-DSA-87 key creation with a supplied access control and `LAContext`,
  restoration from the enclave key representation, and signing with an ML-DSA
  context label. Separate probes confirmed that this SDK has no public CryptoKit
  `SecureEnclave.MLDSA44`, `SecureEnclave.Curve25519.Signing`, or
  `SecureEnclave.P384.Signing`. Physical-device behavior remains unverified.
  [Apple Secure Enclave APIs](https://developer.apple.com/documentation/cryptokit/secureenclave) ·
  [Roger phone contract](../docs/design/phone.md#keys-and-reset)
- **P-384 through Security.framework.** Apple documents P-384 Secure Enclave
  keys for managed-device ACME attestation. Microsoft's MPSS project separately
  reports obtaining a P-384 Secure Enclave key in an iPhone app through
  Security.framework, checking `kSecAttrTokenID` on the returned key. Apple's
  general Security.framework guide documents P-256 for app keys. An iOS SDK
  probe confirmed that the public `SecKeyCreateRandomKey` API can express a
  384-bit EC request with `kSecAttrTokenIDSecureEnclave`. Compile success gives
  no runtime or custody result. The physical-iPhone probe below verifies the
  signing path separately from the SDK check and the MPSS report.
  Public evidence of app-accessible enclave Ed25519 or ML-DSA-44 remains absent.
  [Apple managed-device attestation](https://support.apple.com/en-gb/guide/security/sec8a37b4cb2/web#hardware-bound-keys) ·
  [Microsoft MPSS iPhone observations](https://github.com/microsoft/mpss#apple-which-store-answers) ·
  [Apple Security.framework guidance](https://developer.apple.com/documentation/security/protecting-keys-with-the-secure-enclave)
- **Physical-iPhone probe.** On an iPhone 16e running iOS 27.2.1, the operator
  reported that the P-384 probe verified the signature with CryptoKit and that
  private-key export was denied. The success path required that the reloaded
  384-bit key identify itself as a Secure Enclave token key and that the key's
  signing ACL authorize use through a fresh biometric context. This was a
  synthetic ECDSA/SHA-384 signature with the probe's disposable key. Unsigned
  and development-signed builds passed against the iOS 27.2 SDK, and
  `codesign --verify --strict` passed. On a separate iPhone 17
  running iOS 26.5, CoreDevice listed the probe as installed, but iOS rejected process
  launch (`RBSRequestErrorDomain` 5, underlying spawn error 163). The embedded
  development profile did not include that iPhone, and no local profile was
  found that did. The probe did not reach key creation on that phone.
  [Probe run instructions](../scripts/p384-probe/README.md)
- **Composite certificate probe.** The iPhone 16e on iOS 27.2.1 issued a
  fresh Ed25519 user certificate with an `ssh-mldsa87-p384` CA. Both CA keys were
  generated in the Secure Enclave for this run, with separate fresh biometric
  signing contexts. The certificate's random test principal, loopback source
  restriction, forced `/usr/bin/false` command, five-minute expiry, and discarded
  leaf private key kept it separate from deployment trust. A locally built
  upstream OpenSSH snapshot (`OpenSSH_10.6p2`, OpenSSL 3.5.10) verified the
  exported certificate with `ssh-keygen -L`. It rejected both a copy with an
  altered ML-DSA-87 signature and a copy with an altered P-384 signature as
  incorrect signatures. The certificate was 7,765 binary bytes and 10,390
  bytes as an OpenSSH text line. This phase exercised certificate verification
  with `ssh-keygen`. [OpenSSH snapshot](https://github.com/openssh/openssh-portable/commit/0b7ebf7749a68badb2ef4f85ee7d645780d9ef2d) ·
  [Probe verifier](../scripts/p384-probe/verify-certificate.py)
- **Hybrid user authentication.** The same iPhone signed a fresh
  `ssh-mldsa44-ed25519-cert` leaf with a new Secure Enclave ML-DSA-87/P-384 CA.
  OpenSSH generated the disposable hybrid user key on the Mac, and the phone
  received only its public half. The same OpenSSH snapshot verified the
  certificate and rejected each independently altered CA signature component.
  An isolated IPv4 loopback `sshd` authenticated the hybrid leaf and ran the
  inert forced command. It rejected the same leaf without its certificate.
  The client and server allowed only the hybrid user certificate algorithm,
  and the server allowed only the hybrid CA signature. The result was 9,070
  binary bytes and 12,122 text bytes, exceeding the current 4 KiB binary and
  8 KiB text bounds. Roger's own verifier and trust migration remain pending.
  [Loopback login harness](../scripts/p384-probe/test-hybrid-login.py)
- **SSH verifiers.** With the installed OpenSSH 10.3p1, `ssh-keygen -L`
  parsed a synthetic Ed25519 user certificate signed by a software P-384 CA.
  `ssh -G` rejected both `ssh-mldsa44-ed25519` and `ssh-mldsa87-p384` as
  `CASignatureAlgorithms`. Upstream 10.6 enables the ML-DSA-44/Ed25519 hybrid,
  and 10.6p2 adds it to the default CA signature list. ML-DSA-87/P-384 is in
  upstream source, beyond 10.6p2. Its certificate signature requires both
  components, so hardware-backed ML-DSA-87 alone cannot produce that signature.
  The snapshot used for the composite probe includes the upstream implementation.
  [OpenSSH release notes](https://www.openssh.com/releasenotes.html) ·
  [Upstream ML-DSA-87/P-384 implementation](https://github.com/openssh/openssh-portable/commit/fc6f265302adcbf88c5b4273e9cc9f4e5f81ab94) ·
  [SSH composite signature draft](https://datatracker.ietf.org/doc/html/draft-ietf-sshm-composite-sigs-01)
- **Roger verifiers.** The Swift certificate codec, Go certificate verifier,
  broker phone enrollment and sudo configuration restrict the CA to P-256.
  The pinned `golang.org/x/crypto/ssh` v0.56.0 lacks the hybrid SSH key types.
  A migration needs algorithm-specific encoding and verification, updated trust
  records, and replacement of the old CA trust on SSH hosts and sudo verifiers.
  A CA-only migration can retain the Ed25519 leaf and its certificate type
  while changing the embedded CA public key and signature fields. It still
  needs larger bounded inputs in the phone and Go certificate codecs because
  the ML-DSA-87 signature alone exceeds the current 4 KiB binary limit. Review
  the sudo proof and broker HTTP limits for the full encoded result as well.
  A leaf migration also changes CLI key generation, export and OpenSSH user
  authentication algorithms. P-256 phone transport authentication is separate.
  [Swift codec](../Sources/RogerCore/SSHCertificate.swift) ·
  [Go verifier](../internal/sshcert/certificate.go) ·
  [Enrollment](../internal/broker/phones.go) ·
  [Sudo configuration](../internal/pamroger/config_darwin.go)

## Why it matters

Recorded sealed results can expose still-valid vault material if their
classical key exchange is broken later. The long-lived SSH CA and request
identities protect future access and approvals. A transport upgrade alone
leaves both application-level dependencies in place.

## What would close this

- Inventory the algorithm, parameters, purpose, code owner and trust boundary
  for Roger’s SSH CA and leaf keys, requester and phone signing identities,
  sudo callback, sealed results, vault-token wrapping and paused AWS key custody.
  Record constraints from pinned libraries, supported OS versions and protocol
  compatibility. Document where Roger delegates cryptography to an external
  component, including its broker HTTPS transport and native OpenSSH handoff.
- Define migration requirements for the SSH CA, SSH leaf and requester signing
  identities. Specify wire and stored-state versioning, interoperability with
  supported OpenSSH versions, trust replacement, re-enrollment and recovery
  behavior. Use synthetic interoperability checks to resolve questions about
  options Roger can select or enforce.
- For an SSH CA candidate with matching phone and verifier support, demonstrate
  hardware-backed key generation, restoration, fresh biometric authorization and
  invalidation after biometric enrollment changes on an iPhone. Verify a
  synthetic certificate from that key with an isolated OpenSSH server and the
  Roger SSH and sudo verifiers. Record the exact device, OS and verifier
  versions that pass and confirm certificate rejection under the retired trust.
- Track mitigations for dependencies that cannot yet move. Roger's follow-ups
  are #0049 (result sealing), #0050 (phone transport signatures), and #0051
  (local token wrapping).
