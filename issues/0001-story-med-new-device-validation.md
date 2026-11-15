# 0001 — Validate phone custody and metadata discovery

**Found:** 0.1 cleanup of deferred work and current source review
**Affects:** Sources/Roger/, TokenStore, CatalogSettings

## What happens

Software checks do not establish the complete physical-phone behavior. Basic
SSH, list/item release, fresh warm-session biometrics, cancellation, wrong-name/
missing-item denial, expiry and encrypted retry/restart recovery were exercised
before 0.1. The remaining device matrix was not accepted. Metadata discovery has
software coverage and an iPhone build, but no physical publication walkthrough.

## Why it matters

Enclave custody, policy changes and publication disclosure need observation on a
real phone; emulator and fake-reader results cannot establish them.

## What would close this

- Exercise absent/invalid enrollment, paste/QR handling and clipboard clearing,
  camera permission failure, phone restart and update/reinstall persistence.
- Verify two vault entries cannot share tokens/clients or release each other's
  data, including invalidation of just one entry.
- Verify successful Forget and changed/removed vault policy invalidate custody
  without changing SSH CA/transport identities; keep destructive biometric
  changes for the recovery drill.
- Exercise Publish/Refresh with fresh Face ID, cancellation with no read/upload,
  offline-phone requester discovery, current grants, stale snapshots until
  republication, publication status after relaunch, and disabled discovery.
- Check whole-vault/synthetic boundaries and privacy without logging secrets.
  Record build, scenario and observation in the closing commit.
- Do not turn the optional token-lifecycle checks in #0008 into release gates.
