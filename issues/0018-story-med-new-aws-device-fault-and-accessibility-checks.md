# 0018 — Complete remaining AWS device fault and accessibility checks

**Found:** Main local-key validation completed in #0017 with narrower unobserved checks separated explicitly
**Affects:** iPhone AWS key references, invalidation/recovery and expandable field accessibility
**Depends on:** #0012, #0016, #0017

## What happens

The main device flow, public certificate verification, startup metadata-protection
attributes and scoped synthetic cleanup were observed. These results do not cover
missing or invalidated hardware keys, independent inspection of all key attributes,
transport/vault identity comparison, or text expansion after accessibility/layout
changes. Synthetic software tests cover missing-key logic, not actual iPhone key
failure. The [current observations](../docs/spec/09-aws-local-keys.md#observed-device-behavior)
state the exact boundary; no AWS enrollment or release was tested.

## Why it matters

Hardware invalidation must refuse signing without silently replacing identity,
and validation must not claim that unrelated key identities were independently
compared when they were not. Expansion controls must adapt to actual layout and
remain usable with assistive technology.

## What would close this

- With an isolated disposable generation and an explicitly scoped procedure,
  observe missing-key refusal, no silent key recreation and idempotent cleanup
  without touching unrelated identities. Do not restore arbitrary app archives
  or introduce an imported-certificate/key authority path to simulate the test.
- Inspect available public Keychain attributes for distinct generation-scoped
  enclave CA/authentication keys and ThisDeviceOnly protection. State which
  biometric-current-set guarantees rely on creation code rather than independently
  observable attributes. No private-key export or credential read is required.
- Compare public transport/vault identity references before and after a separate
  isolated staging/cleanup check, without reading vault credentials. SSH CA
  comparison already passed under #0017.
- Check short and truncated values, expansion/collapse and value replacement at
  varied Dynamic Type sizes and orientations; verify VoiceOver exposes only the
  visible text/control and no hidden measurement copies. Normal-size behavior
  was observed under #0017.
- Biometric enrollment-change/invalidation is optional: run it only with separate
  explicit operator authorization to change device state, or record the decision
  to retain this documented limit. Existing validation authorization does not
  authorize changing biometrics or accessing a remotely active generation.

No AWS operation, anchor mutation, deployment identity change or existing-state
cleanup is authorized by this issue. Keep private test artifacts ignored.
