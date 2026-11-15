# 0008 — Run optional token-lifecycle phone checks

**Found:** 0.1 cleanup of deferred work and current source review
**Affects:** TokenStore and vault Settings

## What happens

The operator designated these phone follow-ups nice to have and nonblocking:
relaunch and verify the enrolled token still works; cancel Replace/Forget and
verify nothing changes; revoke the provider token and test replacement recovery.
These are not recorded as passed merely because they are optional.

## Why it matters

Additional device observations would complement existing automated custody
coverage without holding up normal work.

## What would close this

If pursued, record each actual outcome for relaunch, cancellation and provider
revocation/replacement, including fresh approval on a retry and no automatic
re-sign-in. Keep these checks optional; required restart/update/policy checks
remain in #0001 and implementation security behavior remains required.
