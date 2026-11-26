# 0012 — Phone-enrolled AWS Roles Anywhere credential release

**Found:** Operator design discussion and AWS Roles Anywhere infrastructure handoff
**Affects:** RogerCore contracts, iOS, requester CLI, broker, documentation and fixtures

The [request-driven approval design](../docs/design/request-driven-approvals.md)
removes `PhonePolicy`. #0030 owns compatibility with the runtime registry and
single paired phone while AWS is paused. At review and immediately before
CreateSession, match the active requester key to the grant for the exact origin
and profile revision and require an enrolled, usable generation. Test revocation
with a request pending and re-enrollment under the same ID with a different key.
The trusted broker delivers the request-bound HPKE result. AWS enrollment and
live validation remain tracked below.

## What happens

Roger now has an implementation for SSH certificates, 1Password secrets and the
[AWS Roles Anywhere credential path](../docs/spec/07-aws-intent.md). It includes
intent/request verification, profile validation/revisions, local profile/grant
Settings with protected storage, signed CLI proposal delivery, explicit phone
enrollment, isolated broker request routing, fresh phone approval, request-bound
encrypted delivery and `roger aws exec` consumption. The separate
[SSO check](../docs/spec/08-aws-sso-check.md) was
observed on the physical iPhone through token validation and browser cancellation
(#0014). Isolated local key/certificate staging (#0016) and its main device
validation (#0017) are implemented, with remaining edge checks in #0018. The
enrollment and release adapters pass synthetic tests and were exercised against
the live test integration from the physical phone.
The [proposed specification](../docs/spec/proposed/aws-roles-anywhere.md) records
the intended behavior, with SSO confined to phone enrollment/recovery and routine
credential acquisition through Secure Enclave-backed Roles Anywhere signing.

## Why it matters

The phone must retain authority over enrollment and every release while the
broker relays ciphertext. Human SSO tokens can access other assigned roles and
must never be used as routine release credentials or transferred to the CLI.

## What would close this

Local [key/certificate staging](../docs/spec/09-aws-local-keys.md) is implemented
under #0016, with the main physical biometric/staging/protection flow observed
in #0017 and remaining fault/invalidation observations tracked in #0018. The
operator-prioritized
local-reset and fixed-workspace simplification (#0021) is documented in
[development cleanup](../docs/testing/development-cleanup.md). The
[guided setup/status path](../docs/spec/09-aws-local-keys.md#observed-device-behavior)
(#0022) was observed
on the physical iPhone through a durable synthetic-profile rejection and relaunch.
The enrollment implementation slice remains
[#0019](0019-story-med-paused-aws-enrollment-and-anchor-reconciliation.md):
the phone observed live anchor replacement and readback. The authentication
attempt exposed a local verification-state bug, which is fixed in source.
A subsequent explicit reconciliation on the iPhone verified live
authentication for the matching CA. The phone then approved a distinct live
release and the requester verified the configured role through a read-only
STS identity check.
HTTPS callback exploration (#0015) remains intentionally deferred. The remaining
completion and validation requirements are:

- Retain the implemented authenticated routing, durable replay handling, strict
  runtime trust, request-bound sealing context and protocol-version separation;
  add a maintained cross-language AWS sealing fixture beyond the current
  independent Go/Swift synthetic round trips.
- Preserve the distinction between profile acceptance, requester grants and
  runtime key enrollment. Specify requester grant publication,
  credential-request routing/discovery and revocation,
  including authoritative versus merely descriptive permission scope. Define
  state transitions for interrupted enrollment and CA replacement. The leaf
  renewal contract is implemented, with physical validation tracked in #0023.
- Integrate the runtime SSO check observed in #0014 into enrollment, preserving
  exact loopback/PKCE/state binding and its documented HTTP-warning limitation.
  Observe positive Google NFC YubiKey MFA and establish the actual IdP factor
  policy with the operator. Passkey offer/credential filling and no separate NFC
  prompt were observed; do not infer verified MFA from private mode or successful
  token exchange.
- Review and harden the implemented isolated enclave keys, X.509 construction,
  request signing, phone approval, ciphertext-only retry, broker routing and
  flags-only CLI proposal/command consumption as live observations expose gaps.
- Add synthetic cross-language intent/sealing vectors and certificate DER/AWS
  signing fixtures; test recipient/root/role/anchor substitutions, stale revisions,
  mixed request shapes, replay, cancellation, provider uncertainty, crash recovery,
  credential/log exclusion and immutable decisions.
- Beyond the manual profile import/acceptance observed in #0014, observe profile
  replacement, separate requester-grant review and revocation, signed CLI proposal
  paste and broker queue
  refresh/review/accept/deny/retry, expiry/author review,
  relaunch, device-lock protection and backup
  exclusion for the trust archive. Software disk fakes do not cover these checks.
- Observe real phone custody/enrollment, certificate renewal (#0023) and invalidation,
  correct OU/root/anchor authentication, wrong role/identity/anchor denials, a
  900-second session including attempted longer duration, and revocation/recovery.
  Physical restart-recovery drills are optional under #0019.
- Pin Caddy/libdns, define temporary credential acquisition/refresh integration,
  and demonstrate ACME staging issuance and cleanup before production use.

Live validation and remaining hardening checks remain open. This issue authorizes no AWS
changes, app installation, release/version update or production DNS operation.
