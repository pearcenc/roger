# 0007 — Measure Wasm runtime headroom

**Found:** 0.1 cleanup of deferred work and current source review
**Affects:** Sources/OnePasswordCore/SDKInstance.swift and host memory

## What happens

Sign-in has a 50-billion fuel allowance after the former 5-billion allowance
exhausted on a real phone. Reads have 5 billion fuel and cleanup 1 million.
Successful operations were observed, but consumed fuel, peak memory and current
elapsed-time headroom were not measured. The operator made this work optional.

## Why it matters

Numeric measurements could improve sizing without inferring headroom merely
from success.

## What would close this

Collect numeric-only fuel consumed, elapsed time, Wasm memory and host-memory
high-water marks for cold sign-in, warm list/item reads and cleanup. Keep all
provider data and tokens out of diagnostics. Report the device/runtime/build and
observed range; keep resource enforcement intact. This remains nonblocking.
