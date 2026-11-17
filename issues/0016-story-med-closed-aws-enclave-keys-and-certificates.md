# 0016 — Build isolated AWS enclave keys and X.509 certificates

**Found:** Next AWS integration slice after the physically verified SSO compatibility check
**Affects:** AWS key custody/metadata adapters, pure certificate encoding, iOS AWS Settings and synthetic/device tests
**Depends on:** #0012, #0014

## What happens

Signed profile proposals and local trust are implemented. The operator observed
phone OIDC registration, sign-in, loopback callback/state validation, token
validation/disposal reporting and browser cancellation in #0014. There are no
AWS CA/authentication keys, X.509 certificates or enrolled AWS generation yet.

This is the next AWS implementation slice. Trusted HTTPS callback exploration
in #0015 remains explicitly deferred and is not a prerequisite. The next agent
should begin with AWS-003/009/010/020 in the
[proposed contracts](../docs/spec/proposed/aws-roles-anywhere.md), the current
[profile/trust contracts](../docs/spec/07-aws-intent.md),
[SSO boundary](../docs/spec/08-aws-sso-check.md), `Sources/Roger/KeyStore.swift`,
`Sources/RogerCore/P256Signature.swift` and the maintained
[testing guide](../docs/testing/README.md).

## Why it matters

Roles Anywhere needs phone-owned signing keys and certificates before enrollment
can replace the configured anchor. Reusing SSH, transport, vault or callback-TLS
keys would cross authority boundaries. A locally generated certificate alone
must never mark an AWS enrollment usable or authorize credential release.

## What would close this

- Define local staged-generation state scoped to exact broker/profile identity
  and accepted revision before creating keys. Keep explicit replacement, failure,
  restart and reconciliation behavior fail closed; preserve active generations
  and existing SSH/transport/vault identities during staging or cleanup.
- Generate distinct P-256 CA and authentication keys inside the Secure Enclave,
  isolated per profile/enrollment generation, with no private-key import/export.
  Sensitive signing needs fresh key-bound biometric authorization without silent
  passcode fallback or authorization reuse. Keep key custody, Keychain, browser
  and provider networking outside RogerCore.
- Construct the AWS-010 X.509v3 CA and leaf locally: ECDSA-SHA256, constrained CA
  BasicConstraints/path length and key usage, SKI/AKI binding, leaf digitalSignature
  usage, accepted profile OU and stable nonempty CN. Validate serial/validity
  bounds and nesting; define certificate lifetimes explicitly rather than treating
  proposed lifetimes as AWS mandates. Preserve correct DER/signature encodings.
- Atomically persist only protected, backup-excluded public certificates and key
  references/generation metadata. Test interrupted creation, uncertain saves,
  stale reviews/revisions, replacement, missing/invalidated keys and orphan
  cleanup without destroying active local state or claiming remote revocation.
- Add synthetic deterministic certificate/signature fixtures and independent
  parsing/verification, including substitutions of keys, issuer, OU, validity,
  extensions and generation. Run relevant Swift CI, fixture/signing and applicable
  Go verification checks; promote implemented contracts while preserving IDs.
- Coordinate physical iPhone observations for actual enclave custody, fresh
  biometric signing, cancellation, restart and protected metadata behavior. Keep
  software tests distinct from device evidence and track any remaining checks.
- Keep this slice local: obtain no bootstrap/role credentials, mutate no anchor,
  call no CreateSession and release no credentials. Settings must distinguish
  locally staged keys/certificates from remotely verified usable enrollment.

Subsequent work under #0012 must integrate enrollment SSO/bootstrap access,
anchor replacement/readback and crash reconciliation before any routine credential
acquisition/release. Positive NFC YubiKey/IdP factor verification also remains open;
a passkey offer and successful SSO exchange did not establish that result.

The AWS management agent is coordinated through the ignored `tmp/` directory in
this local workspace. It can supply runtime public settings and verify AWS
prerequisites; treat those files as temporary/private coordination, reverify
external state before use and never commit their deployment values or credentials.
Any needed AWS changes or iPhone interaction must be coordinated with the operator.

## Outcome

Implemented local-only generation staging, independent protected archive,
generation-scoped enclave adapters, explicit Settings review/replacement/cleanup
and fixed verified X.509 construction. The [current contract](../docs/spec/09-aws-local-keys.md)
records lifetime policy, interrupted/uncertain-save behavior and custody limits.
Deterministic synthetic fixtures are independently parsed/verified by Go and
checked against Swift's exact templates; regression coverage exercises local
failure/restart/retry and substitution boundaries. Physical phone observations
are explicitly deferred to #0017 with a maintained procedure. No AWS changes,
installation, signing-input change or credential issuance occurred.

Validation passed: `scripts/ci-swift.sh` (including unsigned iPhone release,
signing tests and maintained fixture verification), `scripts/ci-go.sh`,
`python3 fixtures/generate-aws-certificates.py --check`, `scripts/check-docs.py`
and diff whitespace checks. These are software checks, not device observations.
