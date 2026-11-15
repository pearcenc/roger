# 0005 — Assess stronger requester secret-memory cleanup

**Found:** 0.1 cleanup of deferred work and current source review
**Affects:** internal/rogercli/secrets.go, secret_process.go, internal/sealed/

## What happens

The CLI clears owned plaintext and binding byte slices and drops references to
keys and immutable strings. Go's crypto/ecdh internals, environment strings and
other hidden copies are garbage collected; guaranteed erasure is not provided.
The 0.1 spec describes this limitation instead of promising strict zeroization.

## Why it matters

A process-memory inspection can outlive the apparent end of a request even
when application-owned buffers and private value files were cleaned up.

## What would close this

Inventory sensitive copies and implement practical lifetime/cleanup reductions
without claiming that reference dropping proves erasure. Validate reachable
cleanup paths and document any unavoidable runtime/standard-library limit.
Any stronger guarantee needs evidence for hidden copies as well as owned buffers.
