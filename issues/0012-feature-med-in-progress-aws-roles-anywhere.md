# 0012 — Phone-enrolled AWS Roles Anywhere credential release

**Found:** Operator design discussion and AWS Roles Anywhere infrastructure handoff
**Affects:** RogerCore contracts, iOS, requester CLI, broker, documentation and fixtures

## What happens

Roger releases SSH certificates and 1Password secrets only. The implemented
[AWS foundation](../docs/spec/07-aws-intent.md) includes intent/request verification,
profile validation/revisions, local profile/grant Settings with protected storage,
and signed CLI proposal export/paste plus broker delivery with durable local
decisions (#0013). The separate [SSO check](../docs/spec/08-aws-sso-check.md) was
observed on the physical iPhone through token validation and browser cancellation
(#0014). Isolated local key/certificate staging (#0016) and its main device
validation (#0017) are implemented, with remaining edge checks in #0018. None
of these remotely enrolls an AWS generation or releases AWS credentials. AWS
infrastructure prepared outside this repository does not implement or validate
that integration.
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
in #0017 and remaining fault/invalidation observations tracked in #0018. It
performs no AWS anchor mutation or credential issuance. The next implementation
slice is [#0019](0019-story-med-new-aws-enrollment-and-anchor-reconciliation.md):
enrollment state-machine and synthetic failure tests, followed by SSO/bootstrap
integration, exact anchor replacement/readback, remote authentication verification
and crash reconciliation before any generation can become usable. Routine
credential release follows that enrollment slice. HTTPS callback exploration (#0015) remains intentionally deferred. The
remaining capability requirements are:

- Integrate the [isolated intent/request verification libraries](../docs/spec/07-aws-intent.md)
  into authenticated routing and local runtime trust, with persistent replay
  enforcement and signed fixtures from both languages. Finalize remaining wire
  fields, domain tags, nonce/replay rules, limits, route dispatch, error codes,
  sealed-result context and
  compatibility behavior without changing existing protocol version by accident.
- Preserve the distinction between profile acceptance, requester grants and
  runtime key enrollment. Specify requester grant publication,
  credential-request routing/discovery and revocation,
  including authoritative versus merely descriptive permission scope. Define
  state transitions for interrupted enrollment, replacement and leaf renewal.
- Integrate the runtime SSO check observed in #0014 into enrollment, preserving
  exact loopback/PKCE/state binding and its documented HTTP-warning limitation.
  Observe positive Google NFC YubiKey MFA and establish the actual IdP factor
  policy with the operator. Passkey offer/credential filling and no separate NFC
  prompt were observed; do not infer verified MFA from private mode or successful
  token exchange.
- Implement the proposed contracts with isolated enclave keys, X.509 construction,
  request signing, phone approval, ciphertext-only retry, broker routing and
  flags-only CLI proposal/command consumption. Promote implemented contracts into
  the current specs together with code/tests, preserving requirement IDs.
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
- Observe real phone custody/enrollment, certificate renewal and invalidation,
  correct OU/root/anchor authentication, wrong role/identity/anchor denials, a
  900-second session including attempted longer duration, and revocation/recovery.
- Pin Caddy/libdns, define temporary credential acquisition/refresh integration,
  and demonstrate ACME staging issuance and cleanup before production use.

Implementation and physical checks remain open. This issue authorizes no AWS
changes, app installation, release/version update or production DNS operation.
