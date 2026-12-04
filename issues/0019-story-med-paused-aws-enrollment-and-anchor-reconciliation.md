# 0019 — Enroll the phone CA with AWS and reconcile anchor state

**Found:** Next implementation slice after local key staging (#0016) and main physical-device validation (#0017)
**Affects:** AWSAuth enrollment/provider adapters, protected generation metadata, iOS AWS Settings and synthetic fixtures
**Depends on:** #0012, #0014, #0016, #0017, #0021, #0022

## What happens

Roger implements [phone enrollment and reconciliation](../docs/design/aws-keys.md)
with a durable state machine, an explicit SSO/bootstrap flow, exact-anchor
management and a phone-only verification session. Physical iPhone checks
observed anchor replacement, exact CA readback and failure cleanup. After a fix
to the local verification state, an explicit phone reconciliation reached
`enrolled`/`usable` and verified a live authentication session. A separate
routine release was verified under #0012. Dedicated synthetic coverage of the
live provider adapter and live wrong-identity checks remain open.

## Why it matters

An interrupted change can leave AWS and the phone in different states. The
phone must refuse release on uncertainty until it reconciles the exact
generation and remote anchor. Bootstrap credentials stay on the phone and are
used only for enrollment.

## What would close this

- Extend synthetic coverage through the AWS provider adapter. Check binding
  to the exact account, region, resource, profile, role, generation and public
  certificate. Exercise failures before and after each anchor mutation,
  stale review, wrong identities, missing or invalidated keys, uncertain saves,
  cancellation, dropped responses and restart recovery. Retain independent
  signing fixtures and verify credential and provider-text exclusion.
- Verify uncertain enrollment refuses release and reports unconfirmed remote
  disablement. Check the boundary between public-state reconciliation and a
  new sensitive authorization, with no automatic retry of credential issuance
  and no verification credentials delivered to a requester.
- In a separately authorized live test, observe refusal for mismatched AWS
  identity, role or anchor and verify failure disablement or the reported
  uncertainty. Record public observations and keep private evidence ignored.
- Optionally quit Roger or restart the iPhone during live enrollment and
  verify the saved phase and available recovery action on relaunch. Automated
  restart and reconciliation checks remain required.

Device fault and accessibility follow-ups are in #0018. Browser warning
exploration is in #0015. Routine credential release is tracked in #0012.
