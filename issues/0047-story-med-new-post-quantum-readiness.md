# 0047 — Inventory and plan the post-quantum transition

**Found:** Review against [NSA post-quantum transition guidance](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/)\
**Affects:** Phone, requester, broker deployment, SSH and sudo host trust, secret release, release signing, provider integrations

## What happens

Roger fixes its SSH CA and phone transport signatures to P-256, its requester
identity and SSH leaf keys to Ed25519, and its result encryption to X25519
HPKE. The phone also wraps vault service-account tokens using P-256 ECIES.
The repository documents individual primitives, but effective TLS and SSH
negotiation, vendor readiness, and release-signing and device trust depend on
the deployed products. [Protocol](../docs/reference/protocol.md) ·
[Vault token custody](../docs/design/secret-release.md#3-token-enrollment-and-custody)

## Why it matters

Recorded sealed results can expose still-valid vault material if their
classical key exchange is broken later. The long-lived SSH CA and request
identities protect future access and approvals. A transport upgrade alone
leaves both application-level dependencies in place.

## What would close this

- Record the purpose, algorithm and parameters, owning component or vendor,
  installed version and patch level, cryptographic termination point, and
  replacement constraints for in-scope cryptography. Include broker HTTPS,
  native SSH, local sudo, vault token custody, result sealing, APNs,
  1Password, paused AWS, app signing, and the device trust chain.
- In an authorized test deployment, record the negotiated SSH key exchange,
  host key and user certificate signing algorithms for native SSH and the sudo
  callback. Record what would enable a migration of the SSH CA and requester
  signing identity, including host trust replacement and independent recovery.
  Document vendor-controlled paths that cannot be verified directly.
- Track mitigations for dependencies that cannot yet move. The iOS and broker
  follow-ups are #0048 (TLS), #0049 (result sealing), #0050 (phone transport
  signatures), and #0051 (local token wrapping).
