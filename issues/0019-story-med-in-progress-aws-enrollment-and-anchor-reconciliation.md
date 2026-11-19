# 0019 — Enroll the phone CA with AWS and reconcile anchor state

**Found:** Next implementation slice after local key staging (#0016) and main physical-device validation (#0017)
**Affects:** AWSAuth enrollment/provider adapters, protected generation metadata, iOS AWS Settings, synthetic fixtures and device procedures
**Depends on:** #0012, #0014, #0016, #0017, #0021, #0022

## What happens

The phone accepts profiles and requester grants, can perform the separately
verified SSO compatibility check, and stages isolated enclave CA/authentication
keys and public certificates. The first implementation slice now provides strict
generation-archive v1→v2 migration and a provider-independent durable enrollment
state machine with synthetic mutation-failure, readback and restart-reconciliation
coverage. It persists public attempt identity only, requires exact fingerprint
readback and remote authentication before `enrolled`, fails closed as `uncertain`,
and blocks local deletion where remote authority may exist.

The branch now connects the SSO/bootstrap and exact-anchor management provider
to that engine. Settings offers explicit enrollment, trims surrounding issuer
whitespace, replaces the anchor's single certificate bundle, reads it back and
performs a Roles Anywhere authentication check before `usable`. Bootstrap and
OIDC material remain ephemeral. The iPhone release build and synthetic state
machine/provider-independent checks pass.

Earlier physical attempts stopped before anchor mutation. Guided setup (#0022)
subsequently confirmed the durable synthetic bootstrap rejection. With the
live profile, the phone obtained bootstrap credentials and recorded readback
of its exact CA with the anchor disabled after failure cleanup. The runtime
authentication adapter had received the original staged record and refused it
locally. Enrollment and explicit reconciliation now pass the durable
authentication-verification record, with synthetic regression coverage.
A fresh phone review can explicitly reconcile an anchor that still matches
the local CA, including enabling it if disabled. On the corrected physical
build the operator completed that review and saw **Enrollment verified**.
Public metadata readback showed `enrolled`/`usable`, the anchor enabled, and
the exact local CA fingerprint matched. The phone-only verification session
passed. A separately approved routine release succeeded through a read-only
requester STS check under #0012. Live wrong-identity denials remain
unobserved.

The enrollment state
machine and provider adapters are present, but dedicated synthetic coverage of
the live provider adapter and the physical observations below remain open.
#0018 retains separate device fault/accessibility checks and is not a prerequisite
to the implementation. HTTPS callback
exploration (#0015) remains deferred; preserve the observed loopback behavior and
its documented browser-warning/MFA limitations.

Start with AWS-003/007/008/009/010/011/012/020 in the
[proposed contracts](../docs/spec/proposed/aws-roles-anywhere.md), the current
[profile/trust contracts](../docs/spec/07-aws-intent.md),
[SSO boundary and observations](../docs/spec/08-aws-sso-check.md), and
[local key/generation contracts](../docs/spec/09-aws-local-keys.md).
Relevant implementation starts at `Sources/AWSAuth/AuthorizationAttempt.swift`,
`Sources/AWSAuth/OIDCCheck.swift`, `Sources/AWSAuth/LocalGeneration.swift`,
`Sources/RogerCore/AWSGenerationArchive.swift`,
`Sources/Roger/AWSGenerationStore.swift` and `Sources/Roger/AWSLocalKeysView.swift`.
Follow the maintained [testing guide](../docs/testing/README.md).

## Why it matters

A local certificate or successful anchor update is not proof that AWS accepts
that exact identity for the configured role/profile. Enrollment spans local
protected storage and remote AWS state, so an interrupted or uncertain mutation
cannot be treated as an atomic rollback or successful enrollment. Human SSO and
bootstrap credentials must never become routine release credentials or leave
the phone.

## What would close this

- Specify and implement durable enrollment states and recovery transitions before
  provider integration. Bind every attempt to exact broker origin, current
  accepted profile/revision, generation, CA fingerprint and configured AWS
  account/region/anchor/profile/role. Persist only public identity and operation
  metadata; migrate the existing local archive explicitly. Interrupted,
  ambiguous or mismatched state refuses use until reconciled. Preserve existing
  SSH/transport/vault identities and prior generations; prevent the current
  local-discard action from deleting an enrolled/in-use generation silently.
- Integrate the observed runtime phone SSO flow into an explicit enrollment or
  replacement review, preserving exact issuer/endpoint, loopback/PKCE/state,
  cancellation and deadline binding. Obtain only the configured Identity Center
  bootstrap role's credentials, on the phone. Use verified runtime settings;
  neither portal URL guessing nor a successful SSO exchange establishes issuer
  correctness or hardware MFA. Do not persist or transfer OIDC/client material,
  bootstrap credentials or authorization codes to broker, CLI, files or logs.
- Implement narrow authenticated AWS management adapters outside RogerCore,
  limited to GetTrustAnchor, DisableTrustAnchor, UpdateTrustAnchor and
  EnableTrustAnchor on the exact existing configured anchor. Reverify current
  local authority at provider boundaries. Disable the anchor before replacement,
  replace the anchor's single current CERTIFICATE_BUNDLE with only this
  generation's locally generated CA public PEM, enable it and read back/compare
  the certificate fingerprint. Update is not additive: the old Roger CA is no
  longer present in the anchor after a successful replacement.
  Reject resource/account/region/key/certificate/profile substitutions.
- Verify remote authentication of the exact local generation and configured
  Roles Anywhere profile/target role before marking it usable. Anchor readback
  alone is insufficient. Any enrollment-verification session remains phone-only,
  uses the configured 900-second duration and is discarded without release to a
  requester. This does not implement routine credential acquisition/release.
- Reconcile local and remote identity after restart, dropped responses, timeouts,
  cancellation, stale profile reviews and failures before/after each mutation.
  Refuse release on uncertainty; attempt to leave the exact anchor disabled on
  failure and report inability to confirm disablement as uncertain remote state.
  Never claim successful rollback merely because local cleanup succeeded.
  Repeat no credential acquisition automatically after uncertainty; distinguish
  safe public-state reconciliation from a fresh sensitive authorization.
- Test with synthetic providers first: every mutation boundary, stale revisions,
  wrong identity/role/anchor, missing or invalidated keys, immutable attempts,
  uncertain local saves, process restart, cancellation, provider errors and
  credential/log exclusion. Retain deterministic AWS-signing fixtures and
  independent verification. Run relevant full Swift/Go CI and documentation
  checks; promote only implemented contracts while preserving requirement IDs.
- Coordinate live AWS prerequisites and an explicit operator-approved enrollment
  validation after the implementation is reviewable. Observe exact anchor
  replacement/readback, correct and incorrect authentication, and failure
  disablement. Record public observations and actual limitations,
  keeping tokens, provider responses and detailed local transcripts ignored.

## Optional device validation

Interrupt a live enrollment by quitting Roger or restarting the iPhone, then
verify the saved phase and the recovery action on relaunch. The operator
designated these physical drills as nice to have. Automated restart and
reconciliation coverage remains in the acceptance criteria above.

## Scope

Routine credential-request routing, phone release approval, sealing/delivery and
CLI consumption are now implemented under #0012. This issue does not authorize
live AWS mutation, app installation, changing signing/deployment identity,
biometric enrollment changes or production DNS operations. Obtain separate
operator authorization for those actions when the concrete implementation and
validation procedure are ready.

The AWS management agent is coordinated through ignored `tmp/` in this local
workspace. It may supply runtime public settings and reverify prerequisites;
those temporary/private files are not durable authority and must not be committed.
