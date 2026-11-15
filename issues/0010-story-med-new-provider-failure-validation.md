# 0010 — Validate pinned SDK provider-failure behavior

**Found:** 0.1 cleanup of deferred work and current source review
**Affects:** OnePasswordCore provider error mapping and retry policy

## What happens

Fixed operation-scoped HTTP mapping and text-free host error categories have
software coverage. Basic real reads and missing-item behavior were observed;
the remaining pinned-core provider/network failure behavior needs verification.

## Why it matters

An ambiguous provider response must not become a final missing-item denial or
expose provider text; retry needs a new biometric approval.

## What would close this

Exercise controlled network refusal, timeout, rate/server errors, malformed
responses and wrong-vault access using the pinned core where feasible. Verify
categories and no provider text/values reach logs, UI or history. Keep item-only
not-found mapping and no automatic sign-in/read retry. Provider token revocation
and replacement phone checks remain optional under #0008.
