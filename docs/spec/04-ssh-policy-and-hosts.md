# 04 SSH policy and hosts

This document defines what a Rogers certificate contains, what each field really enforces, and how an operator enrolls the phone CA on SSH hosts. The server enforces access; the certificate only carries claims that stock `sshd` knows how to check. Formats are in [01 Protocol](01-protocol.md).

## 1. Certificate contents

| Field or option | Use in v1 | What it does not do |
| --- | --- | --- |
| Principal | One host-qualified name, such as `example:storage-01:agent-ops` | Restricts the destination only because each host admits only its own principal |
| Validity | 300 seconds from approval by default | Bounds the authentication window, not session length |
| Key ID | `rogers:<requestId>` | Correlates audit records; grants nothing |
| Serial | Random nonzero `uint64`, tracked per CA | Identifies a certificate for revocation; does not make it single-use |
| `source-address` | The exact CIDRs the target sees for the chosen route | Restricts source, not destination; NAT and jump hosts change the observed source |
| `force-command` | A fixed dispatcher entry point; for an item release, the vault gate command with one item's ID and name | The dispatcher and account permissions decide the real scope |
| `permit-pty` | Interactive profiles only | An interactive shell greatly widens practical authority |
| `permit-port-forwarding` | Off unless a profile enables it | Destination limits need server-side policy |
| `permit-agent-forwarding` | Off; use `ProxyJump` | |
| `permit-X11-forwarding` | Off | |
| `permit-user-rc` | Off | |

| ID | Requirement |
| --- | --- |
| SSH-001 | A v1 certificate has exactly one non-empty host-qualified principal, a validity no longer than its profile allows, the key ID `rogers:<requestId>`, and no critical option or extension that its profile does not enable. The encoder starts from no permissions, as `ssh-keygen -O clear` does, and adds only what the profile lists. |
| SSH-005 | Rogers MUST NOT emit custom critical options or extensions such as `target-host`, `reason`, or `max-uses`. Stock `sshd` rejects unknown critical options and ignores unknown extensions, so neither can enforce such semantics. Rogers MUST NOT issue or rely on intermediate CA certificates; the OpenSSH format has no chain mechanism. Authorized-keys options (`restrict`, `permitopen`, `permitlisten`, `expiry-time`) and FIDO flags (`verify-required`, `no-touch-required`) are not certificate permissions and are not used. |

## 2. Profiles

A profile is a named permission set in phone policy. The phone, not the request and not the broker, decides what a profile grants.

| Profile | The operator approves | Server-side boundary |
| --- | --- | --- |
| `restart-known-service` | One exact named operation | `force-command` runs a dispatcher that selects a predefined action and rejects arbitrary shell strings |
| `maintenance-shell` | Host, account, source, duration, and root equivalence | Interactive shell; the profile acknowledges any broad `sudo` and claims no command restriction |
| `operator-session` | A longer human workflow | A separate profile with a visible duration; agents never inherit it |
| `item-release` | One named 1Password item | `force-command` runs the vault gate's release command for that item and nothing else; see [05](05-secret-release.md) |
| `diagnostics` | Nothing; issued automatically by a separate read-only CA | Deferred; see section 8 |

| ID | Requirement |
| --- | --- |
| SSH-002 | Phone policy defines each profile's forced command, extensions, default and maximum validity, whether a source address is required, whether it is root-equivalent, and whether it is an item-release profile. A profile that permits a PTY without a forced command MUST be marked `rootEquivalent` when its account has unrestricted `sudo`. Agent requesters MUST NOT be listed for `operator-session` access entries. |
| SSH-003 | Source restrictions come from the route the requester names. Phone policy maps each (host, route) pair to the CIDRs that host's `sshd` observes for that route. Direct overlay, LAN, IPv6, and `ProxyJump` paths are separate routes. If a profile requires a source address and the route is missing or unknown, the phone rejects the request. It never widens to all sources. |
| SSH-004 | A forced command names a dispatcher entry point and a fixed action ID. It MUST NOT interpolate the reason, the request, or any requester-supplied text, with one exception: an item-release profile appends the requested item ID and the encoded item name in the form of PRO-044. Both appended words are restricted to letters, digits, `_`, and `-`, and the phone validates them before use. The dispatcher receives original arguments as data, validates structured arguments before acting, and never passes them to a shell. |

## 3. Limits to state plainly

These limits follow from how OpenSSH works. They are properties of the design, not defects to hide.

| ID | Requirement |
| --- | --- |
| SSH-006 | Operator documentation and the phone's review screen help text MUST state each of the following. Certificate expiry does not end existing sessions or running jobs; a hard deadline needs a server-side supervisor, and SSH inactivity timeouts do not limit total duration. A valid certificate can authenticate repeatedly until it expires; deleting the key in `mint` is hygiene, not a guarantee. Approval covers a certificate, not a command or a single login. The reason shown is the requester's claim, not verified intent. Truly single-use access needs online atomic redemption on the server and is not provided. |
| SSH-015 | Approval-scoped invocations disable connection multiplexing (MNT-006) so that an earlier master connection cannot carry a new session without new authentication. Documentation states that this does not stop a malicious client from keeping its own connection open. |

An `AuthorizedPrincipalsCommand` lookup alone does not give single use: one authentication may run several checks, and racing connections can consume or reuse state. Binding a larger operation manifest by digest in the dispatcher is possible later, but needs its own retrieval and replay protocol.

These limits are consequences of the access model. They are not penetration-test findings; the scope tests in the [test specification](../testing/test-spec.md) are what confirm them.

## 4. Host configuration

A Linux test host trusts the phone CA with three `sshd_config` directives:

```text
TrustedUserCAKeys /etc/ssh/rogers/privileged-ca.pub
AuthorizedPrincipalsFile /etc/ssh/rogers/principals/%u
RevokedKeys /etc/ssh/rogers/revoked.krl
```

For the account `agent-ops` on `storage-01`, the file `/etc/ssh/rogers/principals/agent-ops` contains exactly:

```text
example:storage-01:agent-ops
```

`sshd` accepts a certificate when one of its principals appears in the account's principals file. It does not interpret the principal's syntax. `AuthorizedPrincipalsFile` applies to keys trusted through `TrustedUserCAKeys`, not to `cert-authority` lines in `authorized_keys`. See [`sshd_config`](https://man.openbsd.org/sshd_config).

| ID | Requirement |
| --- | --- |
| SSH-007 | Every file that `sshd_config` references MUST exist before the directive is enabled. Trust and policy files are owned by root and not writable by any login user. `RevokedKeys` points to a valid KRL generated by `ssh-keygen -k`, never to an empty file. |
| SSH-008 | Each host admits only principals qualified with its own host ID. A generic principal such as `agent-ops` MUST NOT be accepted on more than one host, because approval promises one destination. The manifest principal, the phone policy principal, and the host's principals file MUST agree for each access entry. |

## 5. Enrollment

Pairing a phone with a broker and enrolling its CA on hosts are separate trust changes. A public key is safe to transport, but substituting a different key transfers trust to whoever holds its private half.

| Transport | Use | Verification |
| --- | --- | --- |
| Share sheet or AirDrop of the enrollment bundle | First deployment | Compare the fingerprint on the phone with the imported key |
| QR code shown by the phone, scanned at a workstation | No shared storage | The same comparison, then an explicit import |
| Upload to the broker, then read from the saved path | Repeatable export | The broker is transport only; compare with the phone |
| Configuration change generated from the bundle | Auditable fleet rollout | Review the fingerprint and the exact hosts and accounts affected |

The phone does not edit servers over SSH in v1. That would put deployment credentials and platform logic on the phone.

| ID | Requirement |
| --- | --- |
| SSH-009 | No component automatically installs an uploaded key as a trusted CA. The operator compares the fingerprint shown on the phone with the fingerprint of the key being installed, by eye, before any host trusts it. Bootstrap uses existing trusted access or console access. Enrolling a new phone on the same broker still requires an explicit host trust change. |
| SSH-010 | Rollout on each host follows this order: stage the files; validate with `sshd -t`; inspect the effective configuration with `sshd -T -C` for representative users and addresses; reload through the platform service manager; test a new login while a working recovery session stays open; then test that the wrong host, wrong account, and wrong source fail. Existing access is removed only after these pass. |

On NixOS, express the same settings through the system configuration. On macOS, verify the include paths. On Windows, verify the administrators override. Linux paths do not apply everywhere, and v1 validates Linux only.

Adding a host to the broker manifest installs no trust, and removing an entry neither revokes certificates nor removes trust from that host. Enrollment bundles and public certificates may be kept under version control, but avoid publishing reasons or inventory that need not be public.

A signed certificate goes to `mint`, not into host files. Issuing a leaf needs no reload. Hosts change only for CA rotation, principal policy, or revocation distribution.

## 6. Rotation, revocation, and recovery

| ID | Requirement |
| --- | --- |
| SSH-011 | CA rotation enrolls the new CA alongside the old, demonstrates issuance from the new phone and access through the backup path, then removes the old trust and distributes revocation. Deployment status is tracked per host. Deleting a CA key on the phone does not remove trust from any host, and an offline host keeps its old policy until it is updated. |
| SSH-012 | Revocation is distributed as an OpenSSH KRL. A leaf is revoked by CA public key and serial; a CA is revoked by removing it from `TrustedUserCAKeys` and adding its key to the KRL. The phone's history and the broker's audit record supply the CA fingerprint and serial needed to revoke a certificate that escaped after a rejected upload. |
| SSH-013 | Before any host depends on the phone CA, the operator enrolls an independent recovery CA held on separate hardware and proves that it can log in. Loss of the phone, biometric re-enrollment, or app removal MUST NOT strand administration. The release account of a vault gate is the exception: it SHOULD trust only the phone CA (SEC-013). |
| SSH-014 | Host certificates are a separate direction of trust with a separate host CA. The phone's user CA MUST NOT be installed as a host CA, and nothing in Rogers treats it as verifying host identity. |

Rogers does not verify host identity itself. `mint` runs the requester machine's `ssh`, which checks the target's host key against `known_hosts` in the usual way (MNT-006). The address `mint` connects to comes from the broker's manifest, so this check is also what stops a compromised broker from redirecting a login to another machine.

For stronger isolation an operator MAY use a distinct phone CA per trust domain, at the cost of more enrollment and recovery work.

## 7. Example commands

Create an empty KRL, then revoke one certificate by serial:

```sh
ssh-keygen -k -f /etc/ssh/rogers/revoked.krl
printf 'serial: 8839127364519023847\n' > spec.txt
ssh-keygen -k -u -f /etc/ssh/rogers/revoked.krl -s /etc/ssh/rogers/privileged-ca.pub spec.txt
ssh-keygen -Q -f /etc/ssh/rogers/revoked.krl id_ed25519-cert.pub
```

Check the effective configuration for one user and source:

```sh
sshd -t
sshd -T -C user=agent-ops,host=storage-01,addr=100.64.0.10 | grep -Ei 'trustedusercakeys|authorizedprincipalsfile|revokedkeys'
```

## 8. Deferred: automatic diagnostics issuer

| ID | Requirement |
| --- | --- |
| SSH-016 | The `diagnostics` profile is not part of v1. If built later, it uses a separate read-only CA key held by the broker, trusted only by a dedicated read-only account with a fixed dispatcher and no `sudo` beyond narrowly reviewed reads. That CA MUST NOT be trusted by any account the phone CA serves, and its certificates MUST NOT pass through the phone approval queue or be presented as phone-approved. Until then, the broker contains no CA signing code (BRK-018). |
