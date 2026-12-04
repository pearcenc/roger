# 0047 — Plan Roger’s post-quantum cryptography migration

**Found:** Review against [NSA post-quantum transition guidance](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/)\
**Affects:** Roger’s wire protocol, SSH and sudo certificate formats, local key custody, sealed results and software dependencies

## What happens

Roger fixes its SSH CA and phone transport signatures to P-256, its requester
identity and SSH leaf keys to Ed25519, and its result encryption to X25519
HPKE. The phone also wraps vault service-account tokens using P-256 ECIES.
The repository documents individual primitives. It still needs a migration
plan for the wire formats, keys and trust records Roger controls.
[Protocol](../docs/reference/protocol.md) ·
[Vault token custody](../docs/design/secret-release.md#3-token-enrollment-and-custody)

## Why it matters

Recorded sealed results can expose still-valid vault material if their
classical key exchange is broken later. The long-lived SSH CA and request
identities protect future access and approvals. A transport upgrade alone
leaves both application-level dependencies in place.

## What would close this

- Inventory the algorithm, parameters, purpose, code owner and trust boundary
  for Roger’s SSH CA and leaf keys, requester and phone signing identities,
  sudo callback, sealed results, vault-token wrapping and paused AWS key custody.
  Record constraints from pinned libraries, supported OS versions and protocol
  compatibility. Document where Roger delegates cryptography to an external
  component, including its broker HTTPS transport and native OpenSSH handoff.
- Define migration requirements for the SSH CA, SSH leaf and requester signing
  identities. Specify wire and stored-state versioning, interoperability with
  supported OpenSSH versions, trust replacement, re-enrollment and recovery
  behavior. Use synthetic interoperability checks to resolve questions about
  options Roger can select or enforce.
- Track mitigations for dependencies that cannot yet move. Roger's follow-ups
  are #0049 (result sealing), #0050 (phone transport signatures), and #0051
  (local token wrapping).
