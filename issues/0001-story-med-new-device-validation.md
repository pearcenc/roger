# 0001 — Validate phone custody and run-time vault approval

**Found:** 0.1 cleanup of deferred work and current source review
**Affects:** Sources/Roger/, TokenStore and run-time vault settings
**Depends on:** #0031

## What happens

Software checks do not establish the complete physical-phone behavior. Basic
SSH, list/item release, fresh warm-session biometrics, cancellation, wrong-name/
missing-item denial, expiry and encrypted retry/restart recovery were exercised
before 0.1. The remaining device matrix was not accepted. The request-driven
vault enrollment and approval flow introduced by #0031 also needs physical-device
validation after it replaces policy-backed entries and catalog discovery.

A broker accepted a vault-directory request, but it expired while the phone
was open. The same requester completed an SSH approval through that broker
and phone during the discovery attempt. The operator found no matching vault
discovery entry in the phone's History. The installed phone revision and the
point where directory processing stopped are unverified.

## Why it matters

Enclave custody, run-time credential changes and per-request approval need
observation on a real phone; emulator and fake-reader results cannot establish
them.

## What would close this

- Exercise absent/invalid enrollment, paste/QR handling and clipboard clearing,
  camera permission failure, phone restart and update/reinstall persistence.
- Verify two vault entries cannot share tokens/clients or release each other's
  data, including invalidation of just one entry.
- Verify successful Forget and changed/removed run-time vault credentials
  invalidate custody without changing SSH CA/transport identities; keep
  destructive biometric changes for the recovery drill.
- Exercise a registered requester listing and reading from each run-time vault
  entry with fresh Face ID, cancellation with no read/upload, denial for an
  unknown or revoked requester and absence of approval-free item-catalog routes.
  Check that an enrolled requester can list only Roger entry IDs without a prompt,
  and that a single-vault item request still needs biometrics. Enroll a second
  vault and confirm that omitting the entry ID then fails.
  With push configured, verify that tapping the generic alert for vault
  discovery opens Roger and returns the same entry IDs without a prompt.
- Compare the lead and supporting decision-fact styles across SSH, sudo, and
  1Password reviews on the phone at default and large Dynamic Type sizes.
- Check that the release review leads with the vault name, claimed item name
  and requester label. Confirm that long summary values can be expanded at a
  larger Dynamic Type size, Technical details distinguishes duplicate names by
  item ID and vault, and the review identifies the full item projection being released.
- Check whole-vault/synthetic boundaries and privacy without logging secrets.
  Record build, scenario and observation in the closing commit.
- Do not turn the optional token-lifecycle checks in #0008 into release gates.
