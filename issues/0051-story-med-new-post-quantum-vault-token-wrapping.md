# 0051 — Upgrade local vault-token wrapping

**Found:** iOS post-quantum options review (#0047)\
**Affects:** iPhone TokenStore, Secure Enclave, Keychain, 1Password vault enrollment and recovery

## What happens

A per-vault Secure Enclave P-256 key unwraps the service-account token on cold
reads and signs a local authorization operation on warm reads. CryptoKit
exposes Secure Enclave ML-KEM-1024 for key encapsulation, so a replacement
must also account for the current warm-read authorization operation.
[Current token custody](../docs/design/secret-release.md#3-token-enrollment-and-custody) ·
[Apple Secure Enclave ML-KEM-1024](https://developer.apple.com/documentation/cryptokit/secureenclave/mlkem1024)

## Why it matters

The token can remain valid beyond a single request. Its replacement must
preserve the biometric check even when an authenticated provider client is
already cached.

## What would close this

- Validate a post-quantum wrapping design on the target iPhone using synthetic
  data. Preserve device-only custody and separation by vault entry and token
  generation.
- Demonstrate fresh biometric authorization with no passcode fallback for
  cold and warm reads. Verify that cancellation and key invalidation prevent
  provider access, and that a warm read does not unwrap the token again.
- Document and exercise operator-initiated migration or reenrollment with
  synthetic tokens. Verify that replacement and retirement evict the previous
  client and that the previous token record is unusable after cutover.
