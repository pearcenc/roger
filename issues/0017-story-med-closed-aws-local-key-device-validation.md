# 0017 — Observe local AWS enclave staging on the physical iPhone

**Found:** Local key/certificate implementation in #0016; automated tests cannot observe hardware custody or protected device storage
**Affects:** iPhone AWS local key Settings, Secure Enclave/biometric adapter and generation archive
**Depends on:** #0012, #0016

## What happens

Local key/certificate staging is implemented with isolated generation key tags,
three fresh key-bound biometric signature operations, fixed X.509 templates and
protected metadata. Synthetic software keys, independent certificate parsers and
unsigned iPhone compilation do not observe those boundaries on a real phone.
The maintained signed build/install workflow and the core on-device flow are
now observed. The [current device observations](../docs/spec/09-aws-local-keys.md#observed-device-behavior)
record verified public outputs and limits. Remaining fault, independent key
attribute/reference and accessibility checks are isolated in #0018.

## Why it matters

The security guarantee depends on iPhone key custody, actual fresh biometrics,
cancellation and device protection. Public certificates do not attest enclave
origin, and staged metadata never establishes remote AWS enrollment.

## What would close this

- Coordinate an explicitly authorized test build/install preserving the existing
  app signing identity and unrelated local state; follow the maintained
  [device procedure](../docs/testing/device.md#aws-local-key-staging).
- Observe distinct enclave CA/authentication identities per generation, fresh
  biometric signing on each of the three operations, cancellation at each prompt,
  interrupted creation across restart and explicit scoped cleanup.
- Observe replacement retaining prior generations, missing-key failures,
  profile removal with retained cleanup access, and unchanged SSH/transport/vault
  identities. Confirm no UI state reports remote enrollment or usable credentials.
- Verify the field-expansion correction found during this device run: short
  fully visible values have no expansion link; genuinely truncated values can
  expand and collapse, including with Dynamic Type.
- Observe complete file protection, backup exclusion and relaunch/lock behavior
  for metadata. Retain only sanitized public observations, never private keys,
  provider values, raw logs or device archives in Git.
- Biometric enrollment-change/invalidation is optional and needs explicit
  operator approval to change device state. Keep it optional or record the
  explicit decision and remaining limit if it is not performed.

No AWS calls or anchor changes are needed. Remote enrollment, service acceptance,
NFC YubiKey/IdP factor verification and credential release remain under #0012.

## Outcome

The operator observed three separate authorizations, locally staged/unusable
status, cancellation at each prompt, interrupted-state relaunch without automatic
signing, successful replacement retaining its predecessor, profile removal with
retained cleanup access and explicit generation cleanup. Final device archive
reads confirmed that all synthetic generations were removed, including after
relaunch; the pre-existing SSH CA was unchanged and the old profile remained.

Public phone certificates passed independent parsing/signature/property checks.
The operator confirmed the app's successful read-only complete-protection/backup
attribute check. Locked-device reading failed and unlocked reading succeeded,
with the developer-service limitation recorded in the current spec. A field
expansion defect found during validation was fixed and observed on the phone:
short values have no link, while an elided long name expands and collapses.
Swift CI passed for the installed diagnostic/UI changes.

Decision: close the main staging validation and move incomplete missing-key,
independent key attribute/reference and Dynamic Type/orientation/VoiceOver checks
to #0018. Biometric enrollment-change testing remains optional and requires
separate explicit operator approval. No AWS operation, anchor mutation or
biometric enrollment change occurred. Runtime coordination artifacts remain
ignored under `build/`; no detailed device transcript is retained in Git.
