# 0023 — Validate AWS leaf renewal on the physical iPhone

**Found:** Operator requested renewal before the enrolled leaf expires
**Affects:** iPhone AWS Setup, Secure Enclave signing, Roles Anywhere verification
**Depends on:** #0012

## What happens

The operator observed both Face ID prompts on the physical iPhone. Public
metadata readback confirmed a new leaf certificate and serial, later expiry,
and unchanged CA and authentication public key. A distinct approved requester
release succeeded with a read-only STS identity check. The renewal sheet now
shows a success confirmation and the new expiry after saving.

## Why it matters

Routine release needs a valid leaf. Verify that renewal extends leaf validity
without changing the CA or authentication identity, and that the renewed leaf
still works for an approved requester release.

## What would close this

Follow the [device procedure](../docs/testing/device.md#aws-leaf-certificate-renewal).
Confirm the updated expiry after relaunch and verify that cancelling a
separate renewal review at the biometric prompt retains the current leaf.
The two prompts, saved certificate change, and requester release are already
observed.
