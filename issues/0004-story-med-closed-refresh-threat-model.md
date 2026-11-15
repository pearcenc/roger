# 0004 — Reconcile the threat model with Roger 0.1

**Found:** 0.1 cleanup of deferred work and current source review
**Affects:** docs/threat-model-2026-11-15.md and its diagram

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

## Outcome

The 2026-11-15 report and current `tm` diagram replace the preliminary
specification-only report. They cover the complete 22-threat architectural
assessment, bounded static Swift/Go hunting and verified findings, current
assumptions, accepted limitations and remaining validation without presenting
static analysis as deployment or physical-device evidence. README now points to
the current report.
