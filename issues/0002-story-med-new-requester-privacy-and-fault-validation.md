# 0002 — Validate requester privacy and remaining delivery faults

**Found:** 0.1 cleanup of deferred work and current source review
**Affects:** internal/rogercli/, broker storage, phone history

## What happens

Automated binding/redaction/signal/cleanup and broker fault coverage exist. Live
env/file equality and cleanup, lost-acknowledgment replay and app-restart recovery
were exercised. The complete live synthetic-canary/privacy and negative/fault
matrix has not been mapped to observations.

## Why it matters

Successful delivery alone does not establish absence of plaintext from logs,
state, history, output or abandoned files.

## What would close this

- Use synthetic canaries to exercise stdout/stderr redaction across chunks,
  env/file delivery, command failure/signals and cleanup on real requester paths.
- Verify canary/token absence from broker state and logs, phone history/logs,
  proxy diagnostics and ordinary CLI output, without printing private values.
- Exercise cancellation of the waiting requester before phone approval, result
  expiry/byte removal, and upload failure before broker acceptance.
- Confirm no second provider read or Face ID occurs when retrying stored
  ciphertext; record the observed outcome separately from software assertions.
- Observe phone network destinations during a real read. Keep all local evidence
  private and out of Git; summarize results in the closing commit.
