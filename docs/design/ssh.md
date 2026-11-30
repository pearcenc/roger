# SSH issuance and host setup

This document defines what a Roger certificate contains, what each field really enforces, and how an operator enrolls the phone CA on SSH hosts. The server enforces access; the certificate only carries claims that stock `sshd` knows how to check. Formats are in [01 Protocol](../reference/protocol.md).

## 1. Certificate contents

| Field or option | Use in v1 | What it does not do |
| --- | --- | --- |
| Principal | One host-qualified name, derived as the host's unique `id`, a colon, and the requested account, such as `storage-01:agent-ops` | It is not a login user name. It restricts the destination and the account only because each host admits only its own principal for each account |
| Validity | The signed login window, 300 to 21,600 seconds from approval | Bounds the authentication window, not session length |
| Key ID | `roger:<requestId>` | Correlates audit records; grants nothing |
| Serial | Random nonzero `uint64` | Identifies a certificate for revocation; does not make it single-use |
| `source-address` | Always present: the CIDRs the requester asked for and the operator reviewed | Restricts source, not destination; NAT and jump hosts change the observed source; `0.0.0.0/0` restricts nothing |
| `permit-pty` | Always present | An interactive shell is as powerful as its account |

Roger never emits `force-command`, `permit-port-forwarding`, `permit-agent-forwarding`, `permit-X11-forwarding`, or `permit-user-rc`, and its codec cannot encode them (PRO-009). For a login that needs to pass through another host, an operator can use `roger cert` and invoke `ssh` with `ProxyJump` and independently supplied jump-host access. `roger ssh` does not inherit SSH proxy configuration (MNT-006). The separate [sudo authentication profile](sudo.md) uses the same wire and CA with its own principal, key ID, fixed source and expiry.

| ID | Requirement |
| --- | --- |
| SSH-001 | A v1 certificate has exactly one non-empty host-qualified principal, the approved validity under PRO-021 and IOS-012, the key ID `roger:<requestId>`, a `source-address` option, the `permit-pty` extension, and no other critical option or extension. The encoder starts from no permissions, as `ssh-keygen -O clear` does. |
| SSH-005 | Roger MUST NOT emit custom critical options or extensions such as `target-host`, `reason`, or `max-uses`. Stock `sshd` rejects unknown critical options and ignores unknown extensions, so neither can enforce such semantics. Roger MUST NOT issue or rely on intermediate CA certificates; the OpenSSH format has no chain mechanism. Authorized-keys options (`restrict`, `permitopen`, `permitlisten`, `expiry-time`) and FIDO flags (`verify-required`, `no-touch-required`) are not certificate permissions and are not used. |

## 2. Certificate shape

For SSH login requests, Roger issues the fixed shell profile. The signed request supplies the login window the operator reviews.

| Shape | Host `kind` | Options | Validity | Server-side boundary |
| --- | --- | --- | --- | --- |
| Shell | `ssh` | `source-address`, `permit-pty` | 300 to 21,600 seconds from approval | The account's own permissions. Roger claims no command restriction |

A certificate limited to one named command on an ordinary host is out of scope for v1. Secret release issues no certificate at all ([05](secret-release.md)): vault operations use a different signed domain and no CA operation.

| ID | Requirement |
| --- | --- |
| SSH-002 | The phone builds the fixed certificate shape from a verified SSH request. The request supplies the host ID, account, CIDRs, duration and leaf key. Review is the phone's resource authorization. |
| SSH-003 | Every certificate carries `source-address`, holding exactly the CIDRs that the request named, the intent covered, and the review displayed. The requester names the CIDRs that the host's `sshd` observes for it, across every network path it uses. A request without source addresses is rejected (PRO-047), so the phone never issues a certificate that omits the option. A requester may ask for a broad range, up to `0.0.0.0/0`. The phone encodes such a range only as requested and reviewed, never as a default, and the review labels it as any source address (IOS-019). The phone never adds, drops, widens, or narrows a CIDR. |
| SSH-016 | Retired with bundled SSH account and source guardrails. |
| SSH-017 | Derive the principal as the signed host ID, a colon, and the signed account. The target controls which account accepts that unique host-qualified principal. |

## 3. Known limitations

These limits follow from how OpenSSH works. They are properties of the design, not defects to hide.

| ID | Requirement |
| --- | --- |
| SSH-006 | Operator documentation and the phone's review screen help text MUST state each of the following. Certificate expiry does not end existing sessions or running jobs; a hard deadline needs a server-side supervisor, and SSH inactivity timeouts do not limit total duration. A valid certificate can authenticate repeatedly until it expires; deleting the key in `roger` is hygiene, not a guarantee. Any requester reuse must retain the original signed expiry. Approval covers a certificate, not a command or a single login. The reason shown is the requester's claim, not verified intent. Truly single-use access needs online atomic redemption on the server and is not provided. |
| SSH-015 | Approval-scoped invocations disable connection multiplexing (MNT-006) so that an earlier master connection cannot carry a new session without new authentication. Documentation states that this does not stop a malicious client from keeping its own connection open. |

An `AuthorizedPrincipalsCommand` lookup alone does not give single use: one authentication may run several checks, and racing connections can consume or reuse state.

These limits are consequences of the access model. They are not penetration-test findings; the [SSH interoperability harness](../testing/README.md#reusable-manual-harnesses) exercises these boundaries.

Four further limitations are accepted for v1; this design does not add enforcement for them:

- **Persistent access after shell approval.** An approved shell can establish access that outlives its certificate, wherever the account's permissions allow: writing `authorized_keys`, creating jobs or background services, or retaining application credentials. An account with root-equivalent access can change SSH trust itself. Roger does not disable alternate login methods or prevent persistence. Approval grants the account's authority, including any actions that can outlast the login window.
- **Host IDs and host files.** Host IDs are globally unique. The phone derives each principal from the host ID and the account, but it cannot see a host's principals files. A host that admits another host's principal, or lists a principal under the wrong account, makes a certificate valid beyond the destination shown at approval. The operator is responsible for unique host IDs and for the deployed principals files under SSH-008.
- **Requester-chosen source addresses.** The requester names the CIDRs its certificate is limited to. The operator sees every one before approving, and authorizes the effective source scope. A broad range approved by mistake is usable from anywhere inside it until the certificate expires.
- **Unauthenticated sealed results and denials.** A sealed result proves that it was sealed for one request's key and item (PRO-050), not that the phone sealed it. A compromised broker can answer a secret request with a result of its own making, and the requester will open it and use fabricated values. It cannot read or return the real item: the token never leaves the phone, and a real result is ciphertext to the broker. Denial decisions are not signed either: a compromised broker can return any denial code and any note, and an agent that changes course because of the note (PRO-048) follows text the broker wrote. Authenticating the phone to requesters would mean enrolling a phone key on each of them, which v1 does not define (D35).


## 4. Host configuration

A Linux test host trusts the phone CA with three `sshd_config` directives:

```text
TrustedUserCAKeys /etc/ssh/roger/privileged-ca.pub
AuthorizedPrincipalsFile /etc/ssh/roger/principals/%u
RevokedKeys /etc/ssh/roger/revoked.krl
```

For the account `agent-ops` on `storage-01`, the file `/etc/ssh/roger/principals/agent-ops` contains exactly:

```text
storage-01:agent-ops
```

`sshd` accepts a certificate when one of its principals appears in the account's principals file. It does not interpret the principal's syntax. `AuthorizedPrincipalsFile` applies to keys trusted through `TrustedUserCAKeys`, not to `cert-authority` lines in `authorized_keys`. See [`sshd_config`](https://man.openbsd.org/sshd_config).

A login succeeds only when the target's configured principals file for that account admits the derived principal.

| ID | Requirement |
| --- | --- |
| SSH-007 | Every file that `sshd_config` references MUST exist before the directive is enabled. Trust and policy files are owned by root and not writable by any login user. `RevokedKeys` points to a valid KRL generated by `ssh-keygen -k`, never to an empty file. Validate it with `ssh-keygen -Q -l -f <krl>` before enabling or replacing it; `sshd -t` alone accepts an empty text revocation file. |
| SSH-008 | Each host admits only principals qualified with its own host ID. A generic principal such as `agent-ops` MUST NOT be accepted on more than one host, because approval promises one destination. The principal the phone derives (SSH-017) and the host's principals file MUST agree for each account the host admits. The broker holds no principal. |

## 5. Enrollment

Pairing a phone with a broker and enrolling its CA on hosts are separate trust changes. A public key is safe to transport, but substituting a different key transfers trust to whoever holds its private half.

The CA public key travels as one line of OpenSSH public-key text. There is no Roger bundle format: a fingerprint stored beside a key proves nothing, because whoever replaces the key replaces the fingerprint too. The check is always `ssh-keygen -lf` on the file being installed, compared with the phone's screen.

| Transport | Use | Verification |
| --- | --- | --- |
| Share sheet or AirDrop of the public key file | First deployment | Compare `ssh-keygen -lf` output with the fingerprint on the phone |
| The file the broker saved at registration | Repeatable export | The broker is transport only; compare with the phone |
| Configuration change generated from the public key | Auditable fleet rollout | Review the fingerprint and the exact hosts and accounts affected |

The phone shares the CA public key as a file and shows its fingerprint; it has no CA QR-code action (IOS-027).

The phone does not edit servers over SSH in v1. That would put deployment credentials and platform logic on the phone.

| ID | Requirement |
| --- | --- |
| SSH-009 | No component automatically installs an uploaded key as a trusted CA. The operator compares the fingerprint shown on the phone with the fingerprint of the key being installed, by eye, before any host trusts it. Bootstrap uses existing trusted access or console access. A fresh installation also requires explicit host trust changes. |
| SSH-010 | Rollout on each host follows this order: stage the files; validate with `sshd -t`; inspect the effective configuration with `sshd -T -C` for representative users and addresses; reload through the platform service manager; test a new login while a working recovery session stays open; then test that the wrong host, wrong account, and wrong source fail. Existing access is removed only after these pass. |

On NixOS, express the same settings through the system configuration. On macOS, verify the include paths. On Windows, verify the administrators override. Linux paths do not apply everywhere, and v1 validates Linux only.

The operator records SSH targets in requester configuration and manages host trust independently.

A signed certificate goes to `roger`, not into host files. Issuing a leaf needs no reload. Hosts change only for CA rotation, principal policy, or revocation distribution.

## 6. Rotation, revocation, and recovery

| ID | Requirement |
| --- | --- |
| SSH-011 | CA rotation requires a fresh broker installation. Verify the independent recovery path, install and test the verified new CA, then retire old trust. For a lost phone, take the old broker offline and retire its host trust before starting over. Deployment status is tracked per host. Deleting a CA key on the phone does not remove trust from any host, and an offline host keeps its old policy until it is updated. |
| SSH-012 | Revocation is distributed as an OpenSSH KRL. A leaf is revoked by CA public key and serial; a CA is revoked by removing it from `TrustedUserCAKeys` and adding its key to the KRL. The phone's history and the broker's audit record supply the CA fingerprint and serial needed to revoke a certificate that escaped after a rejected upload. |
| SSH-013 | Before any host depends on the phone CA, the operator establishes and tests an independent administrative recovery path. A separately protected SSH key, for example held in Secretive on an operator workstation, or independent console access is sufficient; a second CA is optional. Recovery credentials MUST NOT depend on Roger approval or be accessible to agents. The drill uses the actual recovery path with the phone unavailable. Loss of the phone, biometric re-enrollment, or app removal MUST NOT strand administration. |
| SSH-014 | Host certificates are a separate direction of trust with a separate host CA. The phone's user CA MUST NOT be installed as a host CA, and nothing in Roger treats it as verifying host identity. |

OpenSSH verifies host identity against Roger's private known-hosts file using the signed host ID as the alias. The requester target record supplies the address and port. Distinct host IDs need distinct verified entries.

### Use a Roger certificate with native OpenSSH

`roger ssh-config init HOST --account ACCOUNT` creates a dedicated OpenSSH
config for one requester profile, host ID, and login account. The selected
target must already exist in `sshTargets` and have an explicit pinned key in
`knownHostsFile`. Init uses local configuration and needs no approval.
The result includes the alias and config path. Use that config with stock
`ssh -F` or the tool's equivalent OpenSSH config option to isolate the alias
from other identities and settings. Roger writes only its own files.

`roger ssh-config refresh` requests a fresh certificate using the signed
account, source CIDRs, and duration. Once the phone approves and the CLI
rechecks broker enrollment and the paired CA, refresh publishes the leaf and
certificate together for that alias. The generated config points to a
private credential directory through a stable link. Roger switches the link
only after staging a complete generation. One refresh can run per alias.
A connection that opens the key files during a switch may need to retry.

Native OpenSSH authenticates with the published files until the signed
expiry, subject to the host's CA, principal, source and revocation checks.
Broker outage or requester revocation stops a subsequent Roger refresh.
To remove local access through the alias, remove its managed directory from
the requester. Host-side revocation still governs copies of a credential
that have already been made.

For stronger isolation an operator MAY use a distinct phone CA per trust domain, at the cost of more enrollment and recovery work.

## 7. Example commands

Create an empty KRL, then revoke one certificate by serial:

```sh
ssh-keygen -k -f /etc/ssh/roger/revoked.krl
printf 'serial: 8839127364519023847\n' > spec.txt
ssh-keygen -k -u -f /etc/ssh/roger/revoked.krl -s /etc/ssh/roger/privileged-ca.pub spec.txt
ssh-keygen -Q -f /etc/ssh/roger/revoked.krl id_ed25519-cert.pub
```

Print the fingerprint of a CA public key before installing it:

```sh
ssh-keygen -lf roger-ca.pub
```

Check the effective configuration for one user and source:

```sh
sshd -t
sshd -T -C user=agent-ops,host=storage-01,addr=100.64.0.10 | grep -Ei 'trustedusercakeys|authorizedprincipalsfile|revokedkeys'
```
