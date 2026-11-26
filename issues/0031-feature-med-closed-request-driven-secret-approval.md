# 0031 — Make 1Password approval request-driven

**Found:** Operator design discussion of removing editable phone policy from secret release
**Affects:** 1Password protocol, requester CLI, iOS vault enrollment and approval, broker routing/storage, catalog discovery and documentation
**Depends on:** #0030
**Design:** [Request-driven approvals](../docs/architecture.md)

## What happens

Secret release currently requires the same vault entry in the broker manifest and
the bundled phone policy, an explicit requester grant for that entry, and a token
enrolled against the policy's fixed `vaultId`. Changing vault inventory requires
configuration in several places even though every private list or item read still
needs an explicit phone approval and fresh biometrics.

The intended design is request-driven. Any requester identity registered on the
phone may ask to list or read from any vault credential enrolled at run time on
that phone. The operator decides each request after reviewing the requester,
vault, item claim and reason. Phone policy contains no 1Password vault inventory
or requester-to-vault grants, and the broker does not make vault authorization
decisions.

## Why it matters

Runtime token enrollment already establishes the phone's real ability to read a
vault, while the phone operator remains the authorization boundary for each use.
Keeping a second editable inventory and grant matrix in the app bundle and broker
adds coordination and failure modes without replacing approval. The broker should
remain a bounded encrypted-result relay rather than a secrets policy engine.

## What would close this

- Remove `kind: "vault"` entries, `vaultId` values and requester-to-vault grants
  from bundled phone policy. Keep requester identity trust global on the phone,
  scoped to the broker connection. Any such registered requester may submit a
  private list or item-read request for any run-time enrolled vault entry.
- Replace policy-backed vault entries with Settings-managed credential records.
  Each record has a stable request identifier, display name, exact 1Password
  vault ID, wrapped service-account token, token generation and enrollment state.
  Preserve one isolated token/client generation per entry, connection testing,
  replacement, forgetting, biometric invalidation and device-only protection.
- Have the signed secret intent name the stable run-time vault entry plus the
  existing item ID/name pair or private-list operation, reason and recipient key.
  The phone verifies the requester against global local trust, resolves the entry
  from local credential state and reviews the exact operation without consulting
  bundled policy or a broker grant.
- Show the signed item ID and claimed name alongside the locally resolved vault
  identity, and explain that a read releases the whole supported projection.
  Test two items with identical names and different IDs. Recheck the displayed
  requester key, vault ID and credential generation before reading. A revoked
  key or changed entry must prevent the old review from reading any value.
- Preserve fresh biometric authorization for every read, one provider read per
  approval, post-read exact item-name comparison, allowlisted projection,
  request-bound sealing, immutable decisions and ciphertext-only delivery retry.
  A missing, forgotten or invalidated credential can be denied but not approved.
- Remove vault inventory and requester-to-vault authorization from the broker's
  private list/read path. Use an explicit signed request kind and authenticated
  delivery to the sole paired phone. Use bounded request/result caching, expiry,
  idempotency, rate limits and the state needed to keep sealed results private to
  their requester. The broker still never receives a provider credential or
  plaintext result.
- The CLI trusts the broker for the phone's response and opens only the HPKE
  result bound to its original request. Test wrong-request results and polling
  by another enrollment. This design requires no phone response signature.
- Drop the response to an authorized result GET. The active owning enrollment
  can retrieve the identical sealed bytes again until the request deadline,
  with no new approval or provider read. Verify expiry and requester revocation
  block retrieval, including a waiting poll.
- Move vault-entry selection to explicit CLI input or requester-side
  configuration. Any informational directory retained for convenience is not an
  authorization source and is equally visible to every registered requester.
  Continue requiring item ID and exact claimed name for a read and explicit
  field bindings for `secrets exec`.
- Remove approval-free published catalogs, their broker mutation/storage APIs,
  Settings publication controls and `roger secrets discover`. Every item-name
  list remains a fresh approved private read. Update both shipped agent guides
  for the new CLI workflows and close #0011 with the catalog removal tests.
- Bundle the pinned 1Password core independently of build-time vault policy so a
  fresh installation can enroll a vault at run time. Keep the existing pinned
  digest, host boundary and read-only SDK invocation restrictions.
- Update protocol, architecture, threat boundaries, reset guidance, Go/Swift
  fixtures and focused regression coverage together. Treat incompatible broker,
  phone and requester state as pre-1.0 development data and document an explicit
  operator-initiated fresh setup.
- After the #0030 shared cutover, delete `PhonePolicy`, bundled `policy.json`, `POLICY_FILE`,
  policy reconstruction and policy-digest history. The final documentation-tree
  migration is tracked once in #0032.
## Outcome

Settings enrolls vault credentials at runtime. A registered requester can ask
for a private list or item read, with a verified review and fresh biometrics.
Delivery reuses the stored sealed bytes. Catalog routes and storage are removed,
closing #0011. Device custody and provider observations remain under #0001 and
#0010.
