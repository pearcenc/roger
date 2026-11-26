# 0030 — Make SSH approval request-driven

**Found:** Operator design discussion of requester flexibility and broker authority
**Affects:** SSH protocol, requester CLI, iOS approval and policy, broker routing/storage, host setup and documentation
**Design:** [Request-driven approvals](../docs/architecture.md)

## What happens

SSH authorization is currently split across the broker host manifest, durable
requester enrollment and the phone's bundled host/requester policy. The CLI can
choose an account, source scope and duration only inside those preconfigured
grants. This duplicates inventory and authorization state, makes a phone rebuild
part of host changes, and makes the broker decide more than request delivery.

The intended design is request-driven. The CLI supplies the stable host identity,
account, source CIDRs and duration in its signed request. The phone independently
verifies the requester, shows those exact values and lets the operator approve or
deny them without a phone-side SSH host lookup, requester-to-host grant,
`allowedAccounts`, or `allowedSourceCIDRs`. Target `sshd` configuration remains
the enforcement point for the shared CA, host-qualified principal, login account
and `source-address` restriction.

## Why it matters

The requester should be able to ask for an SSH certificate using current local
target information while the operator makes the authorization decision at
approval time. The broker should be a bounded authenticated mailbox and result
cache, not an SSH inventory or policy engine. The change must preserve end-to-end
request identity and exact certificate scope even though policy enforcement moves
out of the broker and static phone configuration.

## What would close this

- Remove SSH hosts, SSH requester-to-host grants and SSH account/source
  guardrails from phone policy. Move requester identity trust from `PhonePolicy`
  to a global runtime phone registry scoped to the broker connection, and verify
  every signed request against that local trust before approval. Vault inventory
  removal is owned by #0031; paused AWS code uses the same global registry without
  resuming AWS feature work.
- Put a requester-supplied stable host identity, account, canonical source CIDRs
  and duration in the signed SSH intent. The phone validates their form, reviews
  the exact certificate values and derives the one host-qualified principal
  without consulting a host inventory. Preserve the fixed certificate shape,
  fresh biometric approval, immutable decisions and stored-artifact retry.
- Move SSH destination address, port, expected host key and
  stable host identity to requester-side configuration or trusted SSH inputs.
  Keep strict host-key verification. `sshd` continues to admit only the matching
  host-qualified principal for the requested Unix account.
- Default the requested account to the requester's local username, with explicit
  target configuration and `--account` able to override it. Select a narrow
  source `/32` from the destination route on a configured source-preserving
  network. Otherwise require a configured or explicit CIDR. Test a direct
  path and an unknown/NAT path. Warn on effective broad coverage, including
  multiple ranges covering all IPv4.
- Remove SSH host discovery, account authorization and requester-to-host grants
  from the broker. Trust it for delivery integrity. Authenticate the single
  phone and requesters using their public keys. Only the creating enrollment
  can poll its result. Use one logical mailbox per broker origin, with no phone selector
  or requester-to-phone routing table.
- On empty broker state, accept the first valid phone registration automatically.
  Document that a reachable client can win the initial race. Test concurrent
  registration, identical retry after lost acknowledgment, and refusal of a
  second phone after restart. Remove phone revocation and pairing-window paths.
  Exercise recovery from phone loss using a separate, empty installation.
- Compare the CLI and phone fingerprints during enrollment. Bound and expire
  unsolicited proposals separately from access requests. Verify that revoking a
  requester with an open SSH review blocks signing even while the broker is
  offline. Keep lifecycle audit events and distinguish labels from verified IDs.
- Permanently reject a revoked requester key on this installation. Test
  re-enrollment under the same and different IDs after restart, a long poll
  already waiting at revocation, and fresh enrollment with a new key. The new
  enrollment cannot retrieve the old enrollment's results or inherit AWS grants.
- Apply the same certificate and scope checks to acquisition, status, export
  and cache reuse. Test wrong leaf, request ID, principal, CIDRs, duration,
  options, CA and validity time. Report ready only for the current enrollment
  and paired CA. The trusted broker supplies the CA identity to the CLI. With
  a valid certificate cached, take the synthetic broker offline: `roger access`
  must report it unreachable, and `roger ssh` must fail before invoking SSH.
  Separately verify direct OpenSSH use of the exported certificate and leaf key
  against a synthetic host while the broker is offline.
- Own the shared wire/schema cutover and AWS identity compatibility tests.
  Mixed versions or incompatible state must reject safely before approval or
  release. Exercise old/new CLI, broker and phone combinations and canonical
  Go/Swift fixtures. Document operator-initiated reset, independent SSH recovery,
  verified replacement CA installation, fresh login and retirement of old trust.
- #0031 owns final policy deletion after the vault transition. #0032 owns
  the subsequent documentation migration.
## Outcome

The CLI originates the signed scope and pins the destination host key. The
single-phone mailbox and runtime requester registry govern SSH delivery. The
broker API and database schema require the documented fresh cutover. Synthetic
checks cover pairing, revocation, expiry, outage behavior and a direct OpenSSH
login with a Roger export while the broker is offline. Host recovery and
physical-device observations remain under #0003.
