# 0006 — Assess ciphertext expiry while iOS is suspended

**Found:** 0.1 cleanup of deferred work and current source review
**Affects:** Sources/RogerCore/SecretLedger.swift and app lifecycle

## What happens

Encrypted pending results are purged on acknowledgment or the next active/
startup expiry pass. iOS suspension prevents an application deletion timer from
running at an absolute deadline. The broker enforces its own expiry separately.

## Why it matters

An encrypted result may remain on the phone beyond its deadline until the app
can run, although it is not released after expiry.

## What would close this

Evaluate available platform mechanisms for improving encrypted-result retention
without background vault reads or weakened file protection. Keep active/relaunch
purging covered and state the actual suspension guarantee; do not substitute a
scheduled timer for evidence of execution while suspended.
