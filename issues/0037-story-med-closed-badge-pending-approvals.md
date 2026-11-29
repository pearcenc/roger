# 0037 — Show an app icon badge for unexpired approvals

**Found:** Operator feedback during physical iPhone SSH testing
**Affects:** Roger iOS approval queue and broker APNs notifications

## What happens

Roger requests badge permission, but the approval queue does not set or clear
the app icon badge. Push notifications also omitted a badge before this
change. With the updated build and disposable broker, the operator observed
both the notification banner and the app icon badge while Roger was in the
background. The badge cleared after the operator approved the request and
the broker recorded certificate issuance.

## Why it matters

The app icon should indicate that an approval is waiting without exposing a
request count or any approval details.

## What would close this

- Show one badge when a locally known SSH, vault, or AWS request is unexpired
  and awaiting a decision. Clear it when no such request remains or when the
  broker connection or local app data is removed.
- Set the same badge in pending approval pushes. Document when iOS suspension
  can leave a stale badge and how foreground reconciliation clears it.
- Verify the APNs payload in tests and observe the badge on a physical iPhone.
  Background appearance and clearing after approval were observed. Check
  clearing after expiry while active and reconciliation on foreground after
  a suspended expiry.

## Outcome

The operator accepted closure after observing background banner and badge
delivery and seeing the badge clear after approval. APNs payload checks
passed in Go tests. The expiry variants have no separate physical-device
observation.
