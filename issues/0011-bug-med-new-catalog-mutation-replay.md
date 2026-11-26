# 0011 — Prevent stale catalog mutations inside the authentication window

**Found:** 0.1 source review, reproduced with captured signed PUT/DELETE requests
**Affects:** internal/broker/catalog.go and signed HTTP mutation ordering
**Depends on:** #0031

## What happens

HTTP authentication accepts signed requests within 90 seconds and has no nonce
cache. Catalog PUT unconditionally upserts a snapshot and fresh publication time;
DELETE unconditionally removes the current snapshot. Replaying an older valid
mutation after a newer publication can therefore roll back or remove the newer
catalog. An isolated synthetic broker reproduction confirmed both cases: an
older PUT restored the old item after a newer empty publication and received
the later broker timestamp; a replayed DELETE removed an intervening publication.
This also invalidates the old blanket assertion
that every route is replay-idempotent. Secret release still requires approval.

## Why it matters

An old signed publication can replace newer discovery metadata while appearing
to have a fresh broker publication time. The impact is limited to published
metadata but conflicts with publication ordering.

## What would close this

The accepted #0031 design removes approval-free catalogs and their mutation and
storage APIs. Close this bug with that removal and regression coverage proving
that authenticated clients can no longer publish, replace, delete or discover a
catalog. If catalog publication is retained instead, demonstrate PUT-A / PUT-B /
replay-A and DELETE / PUT / replay-DELETE with captured signed requests inside
the timestamp window, then add bounded mutation ordering that rejects the stale
operations without re-reading the provider.
