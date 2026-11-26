# 0003 — Exercise rotation, revocation and independent recovery

**Found:** 0.1 cleanup of deferred work and current source review
**Affects:** Phone keys, broker administration and SSH host trust
**Depends on:** #0029, #0030

## What happens

The independent recovery path and complete lifecycle drills were deferred from
the original hardening milestone. Source support and earlier SSH success are
not observations of the operator's actual recovery setup.

## Why it matters

A phone or CA loss must not remove the operator's independent administrative
access, and revocation must take effect at the correct boundary.

## What would close this

- With the phone unavailable, authenticate using the protected independent
  recovery identity or console and verify agents cannot use that credential.
- Exercise explicit single-phone replacement. Verify recovery access, compare
  and install the replacement CA, confirm a fresh login, then retire old host
  trust. Check a host that missed the update and enroll the requester afresh.
- Revoke a certificate through a host KRL and revoke a phone at the broker.
  Confirm issued-certificate lifetime and token custody stay distinct.
- Verify exported CA fingerprint comparisons and separation of host/user CAs.
- Perform the destructive biometric/key invalidation drill last, after the
  phone custody checks in #0001 and other device work. Verify new enrollment
  requirements and preserve a working recovery path. Independent SSH recovery,
  rotation and revocation checks can proceed before this drill.
- Record actual host/device outcomes; do not claim unrun variants.
