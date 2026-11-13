# 04 SSH policy and hosts

This document defines what a Rogers certificate contains, what each field really enforces, and how an operator enrolls the phone CA on SSH hosts. The server enforces access; the certificate only carries claims that stock `sshd` knows how to check. Formats are in [01 Protocol](01-protocol.md).

## 1. Certificate contents

| Field or option | Use in v1 | What it does not do |
| --- | --- | --- |
| Principal | One host-qualified name, derived as the host's `principalPrefix`, a colon, and the requested account, such as `example:storage-01:agent-ops` | It is not a login user name. It restricts the destination and the account only because each host admits only its own principal for each account |
| Validity | 300 seconds from approval for a shell, 60 seconds for a vault gate | Bounds the authentication window, not session length |
| Key ID | `rogers:<requestId>` | Correlates audit records; grants nothing |
| Serial | Random nonzero `uint64` | Identifies a certificate for revocation; does not make it single-use |
| `source-address` | Always present: the CIDRs the requester asked for and the operator reviewed | Restricts source, not destination; NAT and jump hosts change the observed source; `0.0.0.0/0` restricts nothing |
| `force-command` | Vault gate certificates only: the gate's release command for one item, or its list command | The gate and the release account's permissions decide the real scope |
| `permit-pty` | Shell certificates only | An interactive shell is as powerful as its account |

Rogers never emits `permit-port-forwarding`, `permit-agent-forwarding`, `permit-X11-forwarding`, or `permit-user-rc`, and its codec cannot encode them (PRO-009). For a login that needs to pass through another host, an operator can use `mint cert` and invoke `ssh` with `ProxyJump` and independently supplied jump-host access. v1 `mint ssh` does not inherit SSH proxy configuration (MNT-006).

| ID | Requirement |
| --- | --- |
| SSH-001 | A v1 certificate has exactly one non-empty host-qualified principal, the validity of its shape, the key ID `rogers:<requestId>`, a `source-address` option, and no other critical option or extension except those its shape defines. The encoder starts from no permissions, as `ssh-keygen -O clear` does. |
| SSH-005 | Rogers MUST NOT emit custom critical options or extensions such as `target-host`, `reason`, or `max-uses`. Stock `sshd` rejects unknown critical options and ignores unknown extensions, so neither can enforce such semantics. Rogers MUST NOT issue or rely on intermediate CA certificates; the OpenSSH format has no chain mechanism. Authorized-keys options (`restrict`, `permitopen`, `permitlisten`, `expiry-time`) and FIDO flags (`verify-required`, `no-touch-required`) are not certificate permissions and are not used. |

## 2. Certificate shapes

Rogers issues three certificate shapes. Each is fixed in the app. The shape is chosen by the `kind` of the host in phone policy and by whether the request names an item, never by the request or the broker.

| Shape | Host `kind` | Request | Options | Validity | Server-side boundary |
| --- | --- | --- | --- | --- | --- |
| Shell | `ssh` | Names no item | `source-address`, `permit-pty` | 300 seconds | The account's own permissions. Rogers claims no command restriction |
| Item release | `vault` | Names an item | `source-address`, `force-command` for that item | 60 seconds | The vault gate releases that item and nothing else; see [05](05-secret-release.md) |
| Item list | `vault` | Names no item | `source-address`, `force-command` for the list | 60 seconds | The vault gate prints item names and no value |

There are no profiles: phone policy cannot define a new shape, add an option, or change a validity. A certificate limited to one named command on an ordinary host is out of scope for v1.

| ID | Requirement |
| --- | --- |
| SSH-002 | The app builds each certificate from one of the three shapes above and from nothing else. The verified request supplies the account and the source addresses. Phone policy supplies the principal prefix and, for a vault host, the gate command. An optional guardrail (SSH-016) can refuse a request and can add nothing to a certificate. The review help text for a shell certificate states that it grants whatever the account can do, including any `sudo` the account has. |
| SSH-003 | Every certificate carries `source-address`, holding exactly the CIDRs that the request named, the intent covered, and the review displayed. The requester names the CIDRs that the host's `sshd` observes for it, across every network path it uses. A request without source addresses is rejected (PRO-047), so the phone never issues a certificate that omits the option. A requester may ask for a broad range, up to `0.0.0.0/0`. The phone encodes such a range only as requested and reviewed, never as a default, and the review labels it as any source address (IOS-019). The phone never adds, drops, widens, or narrows a CIDR. |
| SSH-004 | Only vault gate certificates carry a forced command. It names the gate executable from phone policy and a fixed action word. It MUST NOT interpolate the reason or any other requester-supplied text, with one exception: a release appends the requested item ID and the encoded item name in the form of PRO-044. Both appended words are restricted to letters, digits, `_`, and `-`, and the phone validates them before use. The gate receives them as data, validates them before acting, and never passes them to a shell. |
| SSH-016 | Phone policy MAY bound what a requester can ask for on a host with two optional guardrails, `allowedAccounts` and `allowedSourceCIDRs` (PRO-040). A guardrail that is absent or `null` adds no restriction on that dimension: every valid request is shown to the operator, who decides. It never means automatic approval. A guardrail that is an empty array permits nothing and MUST NOT be read as unrestricted. An account passes when it equals an `allowedAccounts` entry exactly. A requested CIDR passes when it lies entirely inside at least one `allowedSourceCIDRs` entry, and every requested CIDR must pass. A request that fails either guardrail is rejected whole with `policy_rejected`, before the review offers Approve. Guardrails are independent of requester enrollment and intent verification, which stay mandatory with or without them. They cannot broaden a certificate, change its shape, or change its validity. |
| SSH-017 | An SSH certificate carries principals, not a login user name. The phone derives the one principal of a certificate as the host's `principalPrefix` from phone policy, a colon, and the requested account. A request cannot supply a principal, and the phone has no other mapping. Two hosts never share a `principalPrefix` (PRO-040), so a principal names one host and one account. Which accounts accept which principals is decided on the target host: approval creates no account and overrides neither `sshd` nor operating-system permissions. An account for which the host lists no principal cannot be logged in to, whatever the phone approved. |

## 3. Known limitations

These limits follow from how OpenSSH works. They are properties of the design, not defects to hide.

| ID | Requirement |
| --- | --- |
| SSH-006 | Operator documentation and the phone's review screen help text MUST state each of the following. Certificate expiry does not end existing sessions or running jobs; a hard deadline needs a server-side supervisor, and SSH inactivity timeouts do not limit total duration. A valid certificate can authenticate repeatedly until it expires; deleting the key in `mint` is hygiene, not a guarantee. Approval covers a certificate, not a command or a single login. The reason shown is the requester's claim, not verified intent. Truly single-use access needs online atomic redemption on the server and is not provided. |
| SSH-015 | Approval-scoped invocations disable connection multiplexing (MNT-006) so that an earlier master connection cannot carry a new session without new authentication. Documentation states that this does not stop a malicious client from keeping its own connection open. |

An `AuthorizedPrincipalsCommand` lookup alone does not give single use: one authentication may run several checks, and racing connections can consume or reuse state.

These limits are consequences of the access model. They are not penetration-test findings; the scope tests in the [test specification](../testing/test-spec.md) are what confirm them.

Four further limitations are accepted for v1; this design does not add enforcement for them:

- **Persistent access after shell approval.** An approved shell can establish access that outlives its certificate, wherever the account's permissions allow: writing `authorized_keys`, creating jobs or background services, or retaining application credentials. An account with root-equivalent access can change SSH trust itself. Rogers does not disable alternate login methods or prevent persistence. Approval grants the account's authority; it does not contain an untrusted agent for five minutes.
- **Principal prefixes and host files.** Principal prefixes are operator-supplied strings. The phone derives each principal from the prefix and the account, and rejects a policy in which two hosts share a prefix, but it cannot see a host's principals files. A host that admits another host's principal, or lists a principal under the wrong account, makes a certificate valid beyond the destination shown at approval. The operator is responsible for the prefixes and for the deployed principals files under SSH-008; syntactically valid policy does not prove that isolation.
- **Requester-chosen source addresses.** The requester names the CIDRs its certificate is limited to. The operator sees every one before approving, and an optional guardrail can bound them, but nothing else does: phone policy does not pin a requester to an address. A broad range approved by mistake is usable from anywhere inside it until the certificate expires.
- **Broker-supplied destinations.** Host-key checking authenticates the address supplied by the broker; it does not independently bind that address to the requested host ID. A compromised broker can redirect a connection to another already-known host without a host-key error. An honestly configured host rejects a certificate whose principal it does not admit. If the substituted host is also attacker-controlled and its host key is already trusted by the requester, it can accept the connection and return fabricated command output or secret values, and receive commands or input sent to that connection. This does not grant access to the intended host or let the impostor replay the login to obtain the real vault item. Unknown or mismatched host keys still fail, and host keys must still be provisioned before first use (MNT-006). For a single homelab this risk is accepted: v1 adds no independent destination mapping or host-ID-based key pinning.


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

The host decides which accounts can be reached. Where phone policy sets no `allowedAccounts` guardrail, a request may name any account, but a login succeeds only for an account whose principals file lists the principal the phone derives for it.

| ID | Requirement |
| --- | --- |
| SSH-007 | Every file that `sshd_config` references MUST exist before the directive is enabled. Trust and policy files are owned by root and not writable by any login user. `RevokedKeys` points to a valid KRL generated by `ssh-keygen -k`, never to an empty file. |
| SSH-008 | Each host admits only principals qualified with its own host ID. A generic principal such as `agent-ops` MUST NOT be accepted on more than one host, because approval promises one destination. The principal the phone derives (SSH-017) and the host's principals file MUST agree for each account the host admits. The broker holds no principal. |

## 5. Enrollment

Pairing a phone with a broker and enrolling its CA on hosts are separate trust changes. A public key is safe to transport, but substituting a different key transfers trust to whoever holds its private half.

The CA public key travels as one line of OpenSSH public-key text. There is no Rogers bundle format: a fingerprint stored beside a key proves nothing, because whoever replaces the key replaces the fingerprint too. The check is always `ssh-keygen -lf` on the file being installed, compared with the phone's screen.

| Transport | Use | Verification |
| --- | --- | --- |
| Share sheet or AirDrop of the public key file | First deployment | Compare `ssh-keygen -lf` output with the fingerprint on the phone |
| QR code shown by the phone, scanned at a workstation | No shared storage | The same comparison, then an explicit install |
| The file the broker saved at registration | Repeatable export | The broker is transport only; compare with the phone |
| Configuration change generated from the public key | Auditable fleet rollout | Review the fingerprint and the exact hosts and accounts affected |

The phone does not edit servers over SSH in v1. That would put deployment credentials and platform logic on the phone.

| ID | Requirement |
| --- | --- |
| SSH-009 | No component automatically installs an uploaded key as a trusted CA. The operator compares the fingerprint shown on the phone with the fingerprint of the key being installed, by eye, before any host trusts it. Bootstrap uses existing trusted access or console access. Enrolling a new phone on the same broker still requires an explicit host trust change. |
| SSH-010 | Rollout on each host follows this order: stage the files; validate with `sshd -t`; inspect the effective configuration with `sshd -T -C` for representative users and addresses; reload through the platform service manager; test a new login while a working recovery session stays open; then test that the wrong host, wrong account, and wrong source fail. Existing access is removed only after these pass. |

On NixOS, express the same settings through the system configuration. On macOS, verify the include paths. On Windows, verify the administrators override. Linux paths do not apply everywhere, and v1 validates Linux only.

Adding a host to the broker manifest installs no trust, and removing an entry neither revokes certificates nor removes trust from that host. Public keys and certificates may be kept under version control, but avoid publishing reasons or inventory that need not be public.

A signed certificate goes to `mint`, not into host files. Issuing a leaf needs no reload. Hosts change only for CA rotation, principal policy, or revocation distribution.

## 6. Rotation, revocation, and recovery

| ID | Requirement |
| --- | --- |
| SSH-011 | CA rotation enrolls the new CA alongside the old, demonstrates issuance from the new phone and access through the backup path, then removes the old trust and distributes revocation. Deployment status is tracked per host. Deleting a CA key on the phone does not remove trust from any host, and an offline host keeps its old policy until it is updated. |
| SSH-012 | Revocation is distributed as an OpenSSH KRL. A leaf is revoked by CA public key and serial; a CA is revoked by removing it from `TrustedUserCAKeys` and adding its key to the KRL. The phone's history and the broker's audit record supply the CA fingerprint and serial needed to revoke a certificate that escaped after a rejected upload. |
| SSH-013 | Before any host depends on the phone CA, the operator establishes and tests an independent administrative recovery path. A separately protected SSH key, for example held in Secretive on an operator workstation, or independent console access is sufficient; a second CA is optional. Recovery credentials MUST NOT depend on Rogers approval or be accessible to agents. The drill uses the actual recovery path with the phone unavailable. Loss of the phone, biometric re-enrollment, or app removal MUST NOT strand administration. Recovery is through an administrative account or console, not the vault release account, which SHOULD trust only the phone CA (SEC-013). |
| SSH-014 | Host certificates are a separate direction of trust with a separate host CA. The phone's user CA MUST NOT be installed as a host CA, and nothing in Rogers treats it as verifying host identity. |

Rogers does not verify host identity itself. `mint` runs the requester machine's `ssh`, which checks the target's host key against `known_hosts` in the usual way (MNT-006). The address `mint` connects to comes from the broker's manifest. This check rejects unknown or mismatched host keys, but does not catch redirection to another already-known host; the accepted boundary is described in [Known limitations](#3-known-limitations).

For stronger isolation an operator MAY use a distinct phone CA per trust domain, at the cost of more enrollment and recovery work.

## 7. Example commands

Create an empty KRL, then revoke one certificate by serial:

```sh
ssh-keygen -k -f /etc/ssh/rogers/revoked.krl
printf 'serial: 8839127364519023847\n' > spec.txt
ssh-keygen -k -u -f /etc/ssh/rogers/revoked.krl -s /etc/ssh/rogers/privileged-ca.pub spec.txt
ssh-keygen -Q -f /etc/ssh/rogers/revoked.krl id_ed25519-cert.pub
```

Print the fingerprint of a CA public key before installing it:

```sh
ssh-keygen -lf rogers-ca.pub
```

Check the effective configuration for one user and source:

```sh
sshd -t
sshd -T -C user=agent-ops,host=storage-01,addr=100.64.0.10 | grep -Ei 'trustedusercakeys|authorizedprincipalsfile|revokedkeys'
```
