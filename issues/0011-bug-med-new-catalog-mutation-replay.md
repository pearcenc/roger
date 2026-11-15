# 0011 — Prevent stale catalog mutations inside the authentication window

**Found:** 0.1 source review, reproduced with captured signed PUT/DELETE requests
**Affects:** internal/broker/catalog.go and signed HTTP mutation ordering

## What happens

HTTP authentication accepts signed requests within 90 seconds and has no nonce
cache. Catalog PUT unconditionally upserts a snapshot and fresh publication time;
DELETE unconditionally removes the current snapshot. Replaying an older valid
mutation after a newer publication can therefore roll back or remove the newer
catalog. An isolated synthetic broker reproduction confirmed both cases: an
older PUT restored the old item after a newer empty publication and received
the later broker timestamp; a replayed DELETE removed an intervening publication.
The local run is `build/cleanup-catalog-replay.log`. This also invalidates the old blanket assertion
that every route is replay-idempotent. Secret release still requires approval.

## Why it matters

An old signed publication can replace newer discovery metadata while appearing
to have a fresh broker publication time. The impact is limited to published
metadata but conflicts with publication ordering.

## What would close this

Demonstrate PUT-A / PUT-B / replay-A and DELETE / PUT / replay-DELETE with the
same captured signed requests inside the timestamp window. Add mutation identity,
conditional generation or another bounded design that rejects stale mutations
without re-reading the provider. Regression tests must preserve newer snapshots
and keep current route/revocation checks and disabled-discovery behavior.
