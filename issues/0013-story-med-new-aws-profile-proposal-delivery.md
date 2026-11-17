# 0013 — Deliver signed AWS profile proposals through the broker

**Found:** AWS feature integration after signed CLI export and phone paste intake
**Affects:** Go broker/store/API/requester CLI, RogerCore trust archive, iOS broker client and AWS Settings
**Depends on:** #0012

## What happens

The CLI exports signed public profile proposals to a new file, and the phone can
verify and explicitly review pasted proposals. The current envelope, canonical
bytes, validation and command are specified in
[the AWS contracts](../docs/spec/07-aws-intent.md#signed-profile-proposal-export-and-intake).
The broker has no proposal routes, queue, delivery or immutable proposal decisions.
Its database is currently schema v6; no AWS migration has been implemented.

Start with `internal/rogercli/aws.go` (export builder),
`internal/intents/aws_proposal.go` (strict envelope/nested-profile validation),
`Sources/RogerCore/AWSProfileProposal.swift` (local author/audience/time checks),
`Sources/RogerCore/AWSTrust.swift` (sequence-checked acceptance and save failures),
and `Sources/Roger/AWSSettings.swift` (explicit review). Existing broker
`auth.go`, `enrollment.go`, `routing.go`, `store.go` and `server.go` provide the
transport-authentication, routing and immutable-decision patterns. Existing
proposal vectors and focused commands are in the AWS contract/testing guide.

## Why it matters

Remote delivery must preserve the phone's independent trust decision. Relaying a
signed proposal must not authorize settings, grant requester access, enroll AWS
keys or issue credentials. A lost acknowledgment must not reapply acceptance:
accepting a profile currently clears its grants, so replaying that mutation could
silently remove grants approved after the first acceptance.

## What would close this

- Specify and implement dedicated strict proposal create/list/status/decision
  routes. Authenticate every call; bind the submission's author ID and signing
  key to the caller's current approved requester enrollment. Only the selected
  active phone can list/decide a proposal, and only its author can read requester
  status. Define phone selection and behavior after phone/requester revocation.
  Routing supplies no phone trust.
- Reuse the existing signed envelope and derived profile revision; do not trust
  caller-supplied keys/digests or reinterpret proposals as vault/SSH requests.
  The phone repeats local author, audience, settings, proposed-grant and deadline
  checks on receipt and confirmation, using the same explicit Settings review.
  Accepting configuration still creates no requester grant or AWS enrollment.
- Persist queue records through a forward-only migration without changing wire
  version 1 or software release version. Define terminal accepted/denied/expired
  states, bounded pending/rate/retention behavior, and immutable idempotency by
  proposal ID plus full signed content/decision. Reject changed submissions or
  conflicting decisions; expiry forbids a new acceptance.
- Atomically persist local acceptance and a handled-proposal decision (with a
  local archive migration if needed). Lost acknowledgments, refreshes, restart
  and delivery retries resend the same stored decision; they never accept the
  profile again, clear its grants again or prompt again. Preserve the ledger's
  fail-closed treatment of uncertain saves. Define rejection/cancellation and
  retention of handled IDs so delayed/replayed queue entries cannot reapply work.
- Add explicit CLI online submission/status behavior while preserving `--out`
  export as a mode with no broker/AWS calls. Report broker proposal status without
  claiming observed phone enrollment, AWS issuance or credential delivery.
- Cover unauthorized author/phone/status access, forged author/settings/grants,
  wrong audience, mixed bodies, expiry during review, revoked identities/routes,
  duplicate/conflicting concurrent decisions, restart, migration of existing
  databases, save failure and lost acknowledgment using synthetic integration,
  race and applicable fault-injection tests. Assert that duplicate delivery after
  acceptance does not remove subsequently approved grants. Keep logs/audit data
  within metadata-only allowlists and exclude proposal bodies/provider data.
- Update current contracts and testing references with actual behavior. Keep
  physical-device acceptance unverified until observed; this story requires no
  AWS infrastructure changes, app installation or provider calls.
