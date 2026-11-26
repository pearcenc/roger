# Request-driven approvals

**Status:** Proposed target design for [#0030](../../issues/0030-feature-med-new-request-driven-ssh-approval.md) and [#0031](../../issues/0031-feature-med-new-request-driven-secret-approval.md)

This document describes the target architecture for the next breaking Roger
development change. It is not a description of the current implementation.
Until the cutover lands, the documents under `docs/spec/` remain authoritative
for checked-in behavior.

The change removes bundled phone policy and makes the operator's review of each
request the primary authorization decision. The CLI originates the complete
requested scope, the phone verifies and displays it, and the broker acts as a
bounded authenticated mailbox for a single paired phone.

## Goals

- Delete `PhonePolicy`, bundled `policy.json`, `POLICY_FILE`, policy overlays and
  policy digests.
- Keep requester identity trust on the phone, enrolled at run time and scoped to
  the exact broker origin, without requester-to-resource grants for SSH or
  1Password.
- Let a registered requester ask for any SSH target or any run-time enrolled
  1Password vault. Every request still needs an explicit phone decision.
- Keep the broker responsible for authentication, routing, bounded durable
  storage, expiry, idempotency and result ownership, but not resource inventory
  or authorization.
- Preserve the existing security boundaries that do real work: requester intent
  signatures, strict parsing, fixed artifact construction, fresh biometrics,
  target-side SSH enforcement, phone-only provider credentials and sealed secret
  delivery.
- Use the pre-1.0 reset policy instead of maintaining compatibility with the
  current protocol and persisted development state.

## Non-goals

- Automatic approval, bulk approval or unattended 1Password reads.
- Letting requesters supply opaque certificate bytes, provider credentials or
  provider protocol messages for the phone to sign or execute.
- Removing target-side SSH CA/principal configuration.
- Giving the broker a 1Password token, AWS private key or plaintext provider
  result. The intended requester decrypts the approved result locally.
- Resuming the paused AWS Roles Anywhere feature or claiming new physical-device
  observations.

## Target trust model

### Phone

The phone remains the approval and private-key boundary. It stores:

- its SSH CA and broker transport keys;
- a run-time requester registry for the configured broker origin;
- run-time 1Password vault credential records;
- accepted AWS profiles, grants and enrolled AWS key generations while that
  feature remains present;
- request and decision history.

The phone stores no general resource policy. A request is approvable when its
shape and time are valid, its intent verifies under a currently registered
requester key, all locally required runtime credentials exist, and the operator
approves the exact displayed scope. A friendly label is never substituted for a
fingerprint, stable resource identifier or other enforceable value.

### Requester

The requester owns resource selection and connection metadata. It signs every
authorizing field and retains the private key needed to consume the result. It
does not gain authority merely by choosing a value: the phone operator must
approve it, and the target system or provider applies its own enforcement.

### Broker

The CLI trusts the broker to authenticate the paired phone, deliver its exact
decision and return each result only to the requester that created the request.
A compromised broker is outside this design's threat model. For secrets and AWS,
HPKE protects the released values in transit through the broker. Response
authenticity comes from the trusted broker over authenticated HTTPS. Pairing
requires no dedicated phone decision-signing key or CLI response-key pin.

The broker retains only the state needed to:

- authenticate the single active phone using its transport public key;
- verify signed HTTP requests using enrolled requester public keys, indexed by
  fingerprint, and enforce enrollment status;
- authenticate request creation and result retrieval;
- deliver pending work to the paired phone;
- enforce request/queue limits, deadlines and immutable state transitions;
- serve stored decisions to the active owning enrollment and retain sealed
  result bytes for repeat retrieval until the request deadline;
- send optional APNs wakeups and emit bounded lifecycle audit events.

The broker origin identifies the mailbox. Registration, requests and CLI target
records carry no phone selector. All enrolled requesters address the same phone,
so the broker needs neither a requester-to-phone map nor a resource grant table.

One broker installation pairs with one phone for its lifetime. On empty broker
state, the first valid phone registration wins automatically. Anyone able to
reach the fresh broker could register their own phone first. This is an
accepted bootstrap limitation. The broker atomically saves the winner and
closes pairing. An identical retry succeeds, including after a lost response
or restart. Every other phone is refused. There is no phone revocation,
replacement or pairing-window command. Loss of the phone or a wrong first
registration requires retiring that installation and starting fresh.

### External enforcement

`sshd` remains the final verifier of the phone CA, certificate principal, login
account and `source-address`. 1Password remains the authority on what a service
account token can read. AWS remains the authority on the trust anchor, Roles
Anywhere profile, role trust and IAM permissions.

## Runtime requester registration

Requester registration is global for one broker connection rather than a grant
to selected resources.

1. The requester creates or reuses its Ed25519 identity and proposes its public
   key and self-claimed label to the configured broker origin.
2. The operator compares the fingerprint printed by the CLI with the one on
   the phone. Approval atomically stores the origin-scoped requester record
   under complete file protection, excluded from backup, before acknowledgment.
3. The broker activates the public key for signed HTTP access on receipt of the
   phone's decision. A lost acknowledgment retries the identical decision.
   Enrollment rejects conflicting ID/key pairs. The phone and broker retain
   revoked requester fingerprints for the lifetime of the installation.
   Enrollment with a revoked key fails, including under a different ID. A
   returning requester generates a new key and obtains fresh approval.
4. The requester uses the same identity for HTTP authentication and end-to-end
   intent signatures.
5. Revocation takes effect on the phone before broker acknowledgment. The broker
   disables the requester, expires its queued work and blocks result retrieval,
   rechecking the owning enrollment when an outstanding long poll returns.
   The phone rechecks the exact active requester key before signing or reading,
   including when a review was already open. Already issued certificates and
   provider sessions follow their own lifetimes.

Unregistered keys may submit a bounded, expiring enrollment proposal and poll
their own enrollment. Enrollment and access queues have separate admission
limits so unanswered proposals cannot crowd out registered requesters.

## Common request and mailbox model

The next wire protocol uses an explicit request operation. The broker never
infers SSH versus secret behavior from a host inventory. Each operation has a
strict, domain-separated signed intent, while a small common envelope supplies
the request ID, creation time and deadline needed for durable delivery. Both
endpoints bind the operation, broker origin, requester, timing and full scope
to the same canonical signed bytes.

The broker binds a stored request to the active requester enrollment that created
it. Only that enrollment may poll the result. Only the paired phone may fetch the
request or commit its decision. Byte-identical retries are idempotent; changed
bodies under the same request ID conflict. Request and result deadlines remain
independent from certificate, secret and AWS credential lifetimes.

The broker may decode the common envelope and enforce operation-specific size
bounds. It does not need to verify resource authorization or returned artifact
semantics. Endpoints verify results against their original request:

- `roger` checks the returned SSH certificate against the paired CA identified
  by the trusted broker and the original leaf key, request ID, principal,
  source scope, validity window and supported options. Acquisition, status,
  export and reuse share these checks. Reporting ready requires a currently
  valid certificate and matching enrollment, CA and target scope. Each
  `roger access` ready report and each `roger ssh` cache reuse requires
  successful broker contact on that invocation. An outage reports broker
  unavailability and prevents Roger from launching a cached login. Direct
  OpenSSH use of an already-exported certificate and its leaf key still works
  until expiry, subject to the host's trust and certificate restrictions;
- secret and AWS requesters open the request-bound HPKE result and strictly check
  its plaintext metadata;
- the phone persists the immutable artifact before upload and retries only those
  stored bytes.

## SSH requests

### Requester-owned target record

SSH target information moves to requester-side configuration or explicitly
trusted SSH inputs. One target record contains:

- stable host identity used in the certificate principal;
- connection address and port;
- expected SSH host key;
- optional default account and source CIDRs.

The stable host identity is not a friendly DNS label. It is the exact value
deployed in root-controlled `AuthorizedPrincipalsFile` entries. Each target host
continues to admit only its own host-qualified principal for each Unix account.

### CLI defaults

Account selection follows this precedence:

1. explicit `--account`;
2. a user in an explicit `user@target` argument;
3. target configuration;
4. the requester's local username.

Source selection follows this precedence:

1. explicit `--source` values;
2. target or network configuration;
3. a narrow `/32` selected from the direct IPv4 route on a network the operator
   configured as preserving the source address to that target.

A local route alone cannot reveal upstream NAT. Without a known direct path,
the CLI asks for the target-observed CIDR and fails before submission. The
phone shows every effective CIDR and warns about broad combined coverage,
including an entire address space represented by multiple ranges. Any source
selection method shown in review is a signed requester claim.

### Phone review and certificate

The signed request supplies the stable host identity, account, canonical source
CIDRs, duration, reason and fresh leaf key. The phone performs no host lookup and
applies no account/source allowlist. It derives the single principal from the
requested host identity and account, shows every effective field, and constructs
the existing fixed certificate shape after approval and fresh biometrics.

The certificate's host restriction still depends on target configuration:
OpenSSH principals are opaque strings, and `sshd` must be configured to admit
the matching host-qualified value for the requested account. Shared CA trust
alone does not restrict a certificate to one host.

## 1Password requests

### Runtime vault credentials

Vault configuration becomes protected runtime credential state rather than
bundled policy. Each Settings-managed record contains:

- a stable requester-visible entry identifier and display name;
- the exact 1Password vault ID;
- one wrapped service-account token and token generation;
- enrollment, invalidation and connection-test state.

The existing token key, device-only Keychain protection, per-entry SDK client
isolation, replacement, forgetting and biometric invalidation rules remain.
The pinned 1Password core is bundled independently of build-time inventory so a
fresh app can enroll its first vault at runtime.

### Requests and review

Any registered requester may submit a private list or item-read request for any
runtime-enrolled entry. The intent binds the entry ID, item ID and exact claimed
name for a read (or the explicit private-list operation), reason and ephemeral
recipient key. The phone resolves only its local credential record; there is no
requester-to-vault grant.

Review shows the locally resolved vault name and IDs, the signed item ID
beside its claimed name, and that approval releases the whole supported item
projection. CLI field bindings only select what the child process receives.
List review states that every item's metadata will be sent. Bind the displayed
review to the requester key, vault ID, entry and credential generation. Check
that snapshot again immediately before provider access. A changed credential
requires fresh review, and a revoked key cannot authorize the read.

Every list and item read needs explicit approval and fresh biometrics. The phone
still performs at most one provider read per approval, verifies the actual item
name after reading, constructs the allowlisted projection, seals it to the
request key, persists ciphertext before delivery and never retries a provider
read automatically.

Vault selection moves to explicit CLI input or requester-side configuration.
An informational vault descriptor may be shared with all registered clients,
but neither the descriptor nor the broker grants access.

### Published catalogs

Approval-free metadata catalogs and `roger secrets discover` are removed. They
depend on broker-side requester-to-vault authorization and create a second
standing-approval model that conflicts with the simplified rule: every item-name
list is a fresh phone-approved read. Removing catalogs also removes their broker
storage, mutation API, replay behavior and related Settings controls.

## AWS compatibility while paused

AWS Roles Anywhere remains paused. This change does not relax its runtime
profile, per-profile requester grant, key-generation or provider restrictions.
It makes only the compatibility changes necessary to delete `PhonePolicy`:

- proposal authors and grant candidates resolve through the global runtime
  requester registry;
- at review and immediately before session creation, require an active requester
  whose exact key matches the grant for this origin and accepted profile
  revision. A replacement key with the same requester ID needs a fresh grant;
- accepted profiles, profile revisions and per-profile grants remain in the
  protected AWS trust archive;
- enrolled/usable key-generation checks remain mandatory;
- existing AWS operations use the sole active phone and the current requester
  enrollment, including when they use AWS-specific endpoints;
- all outstanding live enrollment, recovery and production-integration work
  remains under the paused AWS issues.

Any later decision to let every registered requester use every AWS profile is a
separate authorization change and is not implied by #0030 or #0031.

## Removal of bundled policy

The coordinated cutover deletes:

- `PhonePolicy` and its tests and fixtures;
- bundled `policy.json` and `POLICY_FILE` signing/build inputs;
- effective-policy reconstruction after requester enrollment;
- SSH and vault host entries and guardrails;
- policy-based request-kind dispatch;
- broker SSH/vault host inventory and `roger hosts` authorization discovery;
- policy digests in request history.

History records retain the exact reviewed fields and a digest of the canonical
signed intent. AWS records retain their accepted profile revision. Vault history
retains the runtime entry identifier and token generation or credential revision
needed to explain which local configuration was used, without recording a token
or secret value.

## Contract transition

Current requirement IDs are not reused. During implementation, a changed
contract is updated in place when code and tests change; an eliminated contract
is marked retired until the final documentation migration preserves that history
in the appropriate design or reference document.

| Current area | Target treatment |
| --- | --- |
| D9, PRO-040 bundled phone policy | Retire bundled inventory and guardrails |
| IOS-032 requester enrollment | Preserve protected origin-scoped trust, backup exclusion, atomic decisions and identical retry. Retire host selection |
| PRO-038/039, BRK-009/010/014 broker inventory and grants | Retire for SSH and private secret requests; replace with mailbox routing |
| IOS-010 requester intent verification | Preserve using the global runtime requester registry |
| SSH-001/002/003/017 certificate construction and enforcement | Preserve; source host identity from the signed request |
| SSH-016 phone guardrails | Retire |
| SEC-001/003/008 vault policy and grants | Replace with runtime vault credential resolution and per-request approval |
| SEC-020/021 token custody and fresh authorization | Preserve |
| SEC-025 through SEC-028 catalogs | Retire with catalog publication and discovery |
| PRO-050 and SEC-014/016/017 sealed release behavior | Preserve |
| AWS profile revisions, grants and enrolled generations | Preserve; change only the requester identity source |
| Policy digest history fields | Replace with intent/configuration revisions |

## Cutover and reset

This is a breaking pre-1.0 change. The implementation does not maintain dual
authorization paths or migrate development authority automatically.

The cutover requires an operator-initiated fresh setup:

1. verify independent administrative access to each SSH host, then erase all
   local Roger data on the phone, including its old CA key;
2. delete each selected requester profile's local Roger data;
3. start with an empty broker state directory;
4. rebuild/install the app without a policy input;
5. pair the phone, register requesters globally, enroll vault credentials and
   reconfigure requester-owned SSH targets;
6. compare the new CA fingerprint on the phone with the public key being
   installed on each target. Validate each host's per-account principals,
   install the new CA, verify a fresh login and explicitly retire the old CA.

No reset step silently changes a running broker, phone, SSH host, 1Password
service account or AWS trust anchor.

For phone loss, take the old broker offline and use independent administrative
access to retire the lost phone's CA on each host. Revoke its 1Password tokens
and disable any AWS trust anchor for that phone at the provider. Start with
empty broker state, a fresh phone setup and new requester keys. Recovery
requires no access to the lost phone. Register and enroll credentials afresh.

## Implementation order

1. Under #0030, version the shared protocol and persisted schemas. Test mixed
   old/new phone, broker and CLI combinations and incompatible state: reject
   before approval or release and leave reset to the operator. Add canonical
   Go/Swift fixtures for the signed envelope and its rejection cases.
2. Introduce the global requester registry and single-phone broker queue while
   preserving current request behavior temporarily inside the implementation
   branch.
3. Implement request-driven SSH end to end and move target discovery/configuration
   to the CLI.
4. As part of #0030, adapt the paused AWS code to the global requester registry
   and check the active key at release.
5. Under #0031, implement runtime vault records and request-driven secret
   release. Remove catalogs and policy-dependent SDK bundling.
6. Under #0031, remove the last policy code and old inventory/grant paths.
   Run component CI and validate explicit fresh setup.
7. Replace the current specification tree with current-state design and reference
   documentation as described below.

## Documentation end state

The current `docs/spec/` tree remains only while it is the accurate description
of the checked-in implementation. At completion of #0030 and #0031, enduring
content moves into a smaller current-state documentation set:

- `docs/design/` for trust boundaries, approval flows, SSH, secret release and
  the paused AWS design;
- `docs/reference/` for exact wire formats, CLI/configuration shapes, limits and
  audit schemas;
- `docs/testing/` for maintained validation procedures and observed device
  results;
- `docs/architecture.md` either updated in place or folded into `docs/design/`.

Requirement IDs that remain useful move with their contracts and are never
reassigned. Obsolete requirements are recorded as retired in the transition,
not kept as a parallel historical specification. Once every incoming link is
repaired and `scripts/check-docs.py` passes, `docs/spec/`, including its
`proposed/` subdirectory, is deleted. This proposal is then folded into the
current design documents and removed so the repository has one description of
the implemented system.
