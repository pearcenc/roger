# 0076 — Verify the one-second delay on a replacement approval review

**Found:** Threat model code review at `222edb8`
**Affects:** iPhone approval and enrollment reviews

## What happens

The old review could be replaced by the sole remaining request with Approve
already active. When the request under review expires, is decided, or
disappears from the broker queue, a single remaining request still opens
automatically. The replacement shows its full review and one inline notice explaining the
change. Its decision controls stay disabled for one second while visible.
A subsequent replacement updates the same notice and starts a fresh delay.
The operator can use the controls directly once enabled.

Automated tests cover the three removal reasons, the decision gate, and
repeated replacements invalidating earlier timers. The operator reported
that the expiry-triggered held-Approve test passed on a physical iPhone
using the signed `codex/0076-approval-review-delay` build.

## Why it matters

A tap aimed at one request should never decide the next one. The delay gives
the operator time to see the change while preserving automatic review of a
lone request. A fresh tap after the delay is required.

## What would close this

- Run the [replacement review checks](../docs/testing/device.md#ssh-and-broker-lifecycle)
  on a known physical iPhone build. Verify held Approve through replacement
  after acknowledgment and broker removal. Verify held Deny through
  replacement after acknowledgment, expiry, and broker removal.
- Confirm that repeated replacements update one notice in place, that each
  starts its own delay, and that a lone request arriving from an empty queue
  can be acted on immediately.
