# 0012 — Phone-enrolled AWS Roles Anywhere credential release

**Found:** Design and device review of Roger’s AWS Roles Anywhere credential release
**Affects:** RogerCore contracts, iOS, requester CLI, broker, documentation and fixtures

## What happens

Roger implements [AWS enrollment and credential release](../docs/reference/aws-requests.md).
A physical iPhone verified the enrolled CA and approved a separate release.
A read-only STS check identified the expected role and account. Roger still
needs coverage for rejected requests and failure recovery. Enrollment
reconciliation is tracked in #0019, device fault and accessibility checks in
#0018, and leaf renewal follow-ups in #0023. HTTPS callback exploration (#0015)
is optional.

## Why it matters

The phone retains authority over enrollment and each release. It uses human
SSO only for enrollment and recovery, and sends sealed release results through
the broker. The release path must enforce the phone’s grants and retain those
guarantees across cancellation, retries and restarts.

## What would close this

- Add a maintained cross-language AWS sealing fixture to complement the
  independent Go and Swift round trips. Extend the intent and AWS signing
  fixtures and regression coverage for recipient, root, role and anchor
  substitution, mixed shapes, stale revisions, replay, cancellation, provider
  uncertainty, crash recovery, credential exclusion and immutable decisions.
- Verify separate requester-grant review, publication, routing/discovery and
  revocation. Verify the active key must match the grant for the exact broker
  origin and profile revision at review and before CreateSession. Exercise
  refusal after revocation or re-enrollment with a different key while a request
  is pending.
  Document which parts of the displayed permission scope AWS enforces.
- On a physical iPhone, observe profile replacement and signed CLI proposal
  paste, plus broker queue refresh, author review, acceptance, denial, retry,
  and expiry. Check trust archive protection when locked, backup exclusion
  and relaunch. Manual import and acceptance were observed under #0014.
- Use a physical iPhone and an isolated Roles Anywhere test fixture to verify
  Roger’s key custody and release behavior. Exercise the expected OU, CA and
  anchor, rejection of wrong role, identity or anchor, and enforcement of the
  900-second session limit. Verify that revoked requester grants, invalidated
  keys and generations pending reconciliation prevent release. The optional
  live enrollment restart check stays in #0019.
