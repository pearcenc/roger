# 0009 — Run optional push and pairing variants

**Found:** 0.1 cleanup of deferred work and current source review
**Affects:** APNs setup, phone pairing and notification presentation

## What happens

The operator accepted the original push/pairing walkthrough and made remaining
phone variants nonblocking. These include the ten-request latency run, remaining
fresh-pairing/online-SSH variants and notification-banner/icon screenshots.

## Why it matters

These checks add operational confidence beyond the accepted core behavior and
automated broker/APNs tests.

## What would close this

Run only useful remaining variants in isolated local state and record actual
outcomes, including permission/Focus/offline/stale-token recovery where a variant
has no observation. Do not reopen them as required gates or claim them as passed
because the primary walkthrough succeeded.
