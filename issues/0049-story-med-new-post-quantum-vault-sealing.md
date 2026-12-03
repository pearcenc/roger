# 0049 — Upgrade vault result sealing

**Found:** iOS post-quantum options review (#0047)\
**Affects:** RogerCore, Go requester, broker result validation, wire protocol, iOS deployment target

## What happens

The phone seals vault directory, list and read results with X25519-based HPKE.
Apple's iOS 26 X-Wing HPKE suite uses ML-KEM-768, X25519, HKDF-SHA256 and
AES-256-GCM. CryptoKit and the pinned Go HPKE implementation exchanged a
synthetic result in a macOS probe. The CNSA 2.0 algorithm target calls for
ML-KEM-1024 and a different hash profile.
[Current sealing format](../docs/reference/protocol.md#92-sealing) ·
[Apple HPKE suites](https://developer.apple.com/documentation/cryptokit/hpke/ciphersuite) ·
[NSA algorithm table](https://www.nsa.gov/Portals/75/documents/CNSA%20Suite%20documents%2009-2026/CSI_CNSA_2.0_FAQ_.pdf#page=3)

## Why it matters

Someone who retains a sealed result could later read still-valid vault material
if the underlying X25519 key exchange is broken.

## What would close this

- Choose the personal-use or CNSA-aligned algorithm target before changing the
  format. Document the iOS floor for the new mode. If iOS 18 remains supported
  for other workflows, make the new mode visibly unavailable on that platform.
- Version the selected profile, bind the suite and recipient public key into
  signed intent, and update the wire and size limits. Verify Swift-to-Go
  opening and rejection of profile, request-context and recipient mismatches,
  including attempts to fall back to the old suite.
- Exercise directory, list and read flows on a physical iPhone with the built
  requester. Verify that the broker relays only ciphertext and that retry
  reuses the stored result without another provider read.
