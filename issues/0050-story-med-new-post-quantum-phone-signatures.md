# 0050 — Upgrade Roger phone transport signatures

**Found:** iOS post-quantum options review (#0047)\
**Affects:** iPhone transport key, broker HTTP authentication, pairing, wire protocol

## What happens

The phone uses a Secure Enclave P-256 key for broker HTTP authentication.
The broker and wire format expect a fixed-size classical signature. CryptoKit
exposes Secure Enclave ML-DSA-87 starting in iOS 26, and the pinned Go toolchain
verified a synthetic CryptoKit software signature in a macOS probe.
[Current request authentication](../docs/reference/protocol.md#62-request-authentication) ·
[Apple Secure Enclave ML-DSA-87](https://developer.apple.com/documentation/cryptokit/secureenclave/mldsa87)

## Why it matters

The phone transport identity authenticates approvals and enrollment decisions.
Its current signature format and trust record have no post-quantum migration
path.

## What would close this

- Validate ML-DSA-87 key generation, restoration and signing in the Secure
  Enclave on the target iPhone. Preserve device-bound custody and the
  transport key's purpose and access policy.
- Verify that the broker can enforce the paired signature profile throughout
  phone authentication. Cover the larger key, signature and headers, and
  reject wrong-key, wrong-profile and legacy-fallback attempts after migration.
- Exercise operator-initiated pairing or reset and recovery with the new
  transport identity. Verify that the separate SSH CA continues to issue
  certificates accepted by existing hosts through the transition.
