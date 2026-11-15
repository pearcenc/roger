# 0004 — Reconcile the threat model with Roger 0.1

**Found:** 0.1 cleanup of deferred work and current source review
**Affects:** docs/threat-model-2026-11-13.md and its diagram

## What happens

The retained threat model predates cached SDK clients, the complete secret
release/requester pipeline and broker-retained metadata discovery. The operator
explicitly deferred its update during the 0.1 cleanup.

## Why it matters

Readers need a threat assessment that matches the current trust boundaries,
including session-key lifetime and metadata retention.

## What would close this

Review the current implementation and revise the model and diagram together.
Cover cached-session compromise, fresh key authorization, provider/host limits,
unauthenticated sealed-result/denial provenance, metadata authorization and
mutation replay, local secret copies, and suspension cleanup. Preserve explicit
accepted limitations and distinguish evidence from assumptions.
