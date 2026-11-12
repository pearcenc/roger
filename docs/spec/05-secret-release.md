# 05 Secret release

Secret release is optional. A separate process, the vault gate, holds a 1Password service-account token for one vault. It publishes the vault's item names on an HTTP endpoint, and it releases a whole item to a requester who logs in over SSH with a phone-signed certificate that names that item.

A release is an ordinary certificate request. There is no second approval protocol, no second signing key, and no secret-specific state on the broker. Formats are in [01 Protocol, section 9](01-protocol.md).

## 1. How it works

1. The requester reads item IDs, names, and categories from the vault gate's metadata endpoint.
2. The requester asks the broker for a certificate for the vault host and names one item by ID and name. Its signed intent covers both.
3. The phone resolves the request in its own policy and shows the operator the item name, the requester, and the reason. The phone does not contact the vault gate.
4. On approval the phone signs a certificate whose forced command is `rogers-vault release` followed by the item ID and the encoded item name.
5. The requester logs in to the vault host with that certificate. `sshd` runs the forced command. The vault gate reads the item, confirms that it has the approved name, and writes it to the SSH channel.

The unit of release is the item. The specification has no notion of fields within an item, and no notion of more than one vault per gate.

## 2. Trust boundary

**The vault gate can read the vault without the phone.** Its 1Password credential reads the configured vault whether or not anyone approves. Approval is enforced by the `sshd` in front of the gate, which admits only a phone-signed certificate. A compromised vault gate host, a stolen service-account token, or a change to that host's SSH trust bypasses approval.

The broker is outside this boundary. It holds no 1Password credential and cannot read the vault. It cannot change the item name the operator sees, because the requester's signature covers the name and the phone verifies that signature with its own copy of the requester's key.

A design in which the phone holds decryption keys would be a separate mode. This integration does not promise it.

| ID | Requirement |
| --- | --- |
| SEC-001 | Secret release exists only where the operator configures it: a vault host in the broker manifest, an item-release profile in phone policy, and a running vault gate. Without them, a request that names an item is rejected and SSH issuance works unchanged. The broker binary contains no code that starts `op`, holds a 1Password credential, or connects to a vault gate. |
| SEC-002 | The vault gate runs under an OS account separate from every agent and from the release login account. Agents MUST NOT be able to read its service token, inspect its memory, modify its executable or configuration, or run `op` with its credentials. The vault gate MUST NOT run on a host where an agent can obtain root or root-equivalent access by any means, including a Rogers profile marked `rootEquivalent` that targets the same machine under another host ID. Root on that host can read the token and open the release socket, which bypasses approval. No master password, service token, or vault secret is embedded in the phone app, held by the broker, or given to a requester at enrollment. Documentation states that a same-user development setup does not provide this isolation, and carries the trust statement above. |
| SEC-003 | A vault gate serves exactly one vault, named by ID in its configuration. It passes that vault ID on every `op` call. A caller cannot supply a vault, an account, a CLI flag, an environment variable, an executable path, or an `op://` reference. The service account SHOULD have read access to that vault and no other, so that 1Password itself enforces the boundary. A second set of secrets is a second vault gate, listed as another host. |

## 3. Deployment

The vault gate is two things on one host: the `rogers-vault serve` process under its own account, and an `sshd` that admits a release account by certificate. How the operator packages them is the operator's choice.

| Arrangement | Notes |
| --- | --- |
| Same host as the broker or a requester, separate OS accounts, the host's own `sshd` | The baseline. Requesters on that host connect over loopback. Allowed only where no agent can obtain root-equivalent access on that host (SEC-002) |
| Separate machine or virtual machine | Isolation from the broker and requester hosts. Required when agents have root-equivalent access to every candidate shared host |
| Container | A packaging convenience. A container is not required and is not, by itself, treated as a security boundary; it shares the host's kernel and does not satisfy the rule against root-equivalent agent access on that host |

The security properties come from OS account separation (SEC-002), the `sshd` configuration (SEC-012), and the scope of the service account (SEC-003), not from the packaging. The tests exercise the baseline: the gate and its `sshd` on one host, under separate accounts, reached by SSH. They run that host as a Docker image; see the [test specification](../testing/test-spec.md).

A vault gate has its own host ID in the manifest and in phone policy, even when it shares an address with another entry. Its principal is qualified with that host ID (SSH-008).

The source address in a release certificate is the address that the vault host's `sshd` observes (SSH-003). Over loopback that is the loopback address. Behind container or NAT networking it is often a gateway address, and the operator confirms it before writing the route.

## 4. Configuration and startup

`rogers-vault serve` reads one JSON file, given by `--config`:

```json
{
  "listen": "127.0.0.1:8444",
  "socket": "/run/rogers-vault/release.sock",
  "socketGroup": "rogers-release",
  "vaultId": "<vault-id>",
  "opPath": "/usr/local/bin/op",
  "tokenFile": "/etc/rogers-vault/op-token",
  "timeoutSeconds": 10,
  "maxOutputBytes": 1048576
}
```

| Command | Effect |
| --- | --- |
| `rogers-vault serve --config FILE` | Run the gate: the metadata listener and the release socket |
| `rogers-vault release ITEM-ID ENCODED-NAME` | Ask the running gate for one item and write it to standard output. This is the forced command |

| ID | Requirement |
| --- | --- |
| SEC-004 | The gate decodes configuration strictly and validates it completely at startup, as the broker does (BRK-002). It refuses to start if its configuration or token file is readable or writable by group or other. It reads the token once at startup from the token file, or from `OP_SERVICE_ACCOUNT_TOKEN` in its environment, which it then removes from its own environment. It serves plain HTTP, binds to a loopback address by default, and refuses a non-loopback `listen` address unless started with `--allow-non-loopback`. It does not terminate TLS; the operator supplies HTTPS in front of the metadata listener, as for the broker (BRK-003). |

## 5. The op adapter

The gate reads 1Password through the installed CLI under a service account. See [service accounts with the CLI](https://developer.1password.com/docs/service-accounts/use-with-1password-cli/) and the [item command reference](https://developer.1password.com/docs/cli/reference/management-commands/item/).

The adapter issues exactly two commands:

```text
op item list --vault <vault-id> --format json
op item get <item-id> --vault <vault-id> --format json
```

| ID | Requirement |
| --- | --- |
| SEC-005 | The adapter runs the configured executable path with a fixed argument vector and no shell. The item ID is validated under PRO-004 before use. The subprocess environment is built from nothing and contains only `OP_SERVICE_ACCOUNT_TOKEN`, a fixed `PATH`, and a private `HOME`; no other `OP_*` variable can select another account or backend. Each run has a time limit and an output limit from configuration. The adapter invokes no write, share, or execution command. Standard output is treated as secret-bearing. Errors are reduced to a category (`auth`, `not-found`, `timeout`, `output-limit`, `malformed`, `other`); raw output never reaches a log, an API response, the release output, or an error value. Values never appear in an argument vector. |

## 6. Item names

The metadata endpoint returns item IDs, names, and categories. Requesters use it to choose an item and to learn the ID and name that a request must carry. Nothing else reads it; the phone never contacts the vault gate. Names can themselves be sensitive.

| ID | Requirement |
| --- | --- |
| SEC-006 | Metadata responses are an allowlisted projection built member by member into the types of PRO-045. The item list is answered from `op item list` alone, so the metadata path never reads a secret value. The adapter never forwards raw CLI output. The gate keeps the item list in memory for at most 30 seconds, so that repeated requests cannot drive unbounded `op` runs, and never writes it to disk or to a log. Selection is by item ID; two items with the same name are distinct entries. |
| SEC-007 | The metadata endpoint has no application-level authentication in v1. Anyone who can reach it can read the item names and categories of the vault, and nothing else. The operator MUST restrict its reachability to requester machines, for example with overlay network access rules. Operator documentation states this. The endpoint accepts only `GET`, changes no state, and never returns a value. |

## 7. Request and review

| ID | Requirement |
| --- | --- |
| SEC-008 | A release request is a certificate request for a vault host that carries an item ID and the item's name (PRO-043). The broker handles it as it handles any certificate request: it does not contact the vault gate, does not check the name, and stores no secret-specific state. Every requester with request permission for the vault host's access entry can ask for any item in that vault. Per-item control is the operator's approval and nothing else. |
| SEC-009 | The phone shows the item name that the request carries and contacts no one to check it (IOS-024). The name is a claim by the requester. It becomes trustworthy at release, not at review: the phone binds the name it displayed into the certificate, and the vault gate releases the item only if the item's name equals it (PRO-046). A requester that asks for one item under another item's name obtains a certificate that releases nothing. The app renders the name as bounded plain text with the item ID inspectable (IOS-022). Secret values never appear in a push, a request, or a review screen. Denial releases nothing. |
| SEC-010 | The phone signs a release certificate with its CA key through the unchanged pipeline of [02 section 4](02-ios-app.md). The certificate carries the forced command of PRO-044, no extension, and a validity of at most 120 seconds. Approval covers the item ID and the item name. An item renamed after approval is not released. The item's contents at the time of the read may differ from what they were at approval. |
| SEC-011 | Rogers does not make a release single-use, and does not rotate, expire, or revoke the secret itself. A release certificate can log in repeatedly until it expires, and each login returns the same item. A requester that receives a value can keep and reuse it until the upstream credential is rotated or revoked. Every user-facing surface that shows the expiry uses the wording of IOS-023 and none implies a limit on secret use. Operator documentation recommends narrowly scoped, short-lived source credentials, and one item per set of values that may be released together. |

## 8. The release account and sshd

The release account is the login the certificate authenticates to. A configuration for it:

```text
Match User rogers-release
    TrustedUserCAKeys /etc/ssh/rogers/vault-ca.pub
    AuthorizedPrincipalsFile /etc/ssh/rogers/principals/%u
    RevokedKeys /etc/ssh/rogers/revoked.krl
    AuthorizedKeysFile none
    AuthenticationMethods publickey
    PermitTTY no
    DisableForwarding yes
```

| ID | Requirement |
| --- | --- |
| SEC-012 | The release account is a dedicated login used for nothing else. It has no password, no authorized keys, and no `sudo` rights. `sshd` admits it only by a certificate from a CA listed for that account whose principal is the host-qualified release principal. `sshd` denies it a PTY and all forwarding. The server configuration MUST NOT set `ForceCommand` for this account, because the certificate's forced command is what binds a login to one item. The files `sshd` references follow SSH-007. |
| SEC-013 | Any CA trusted for the release account can release any item without the phone. The release account SHOULD trust only the phone CA. If the recovery CA of SSH-013 is also trusted for it, operator documentation says that the recovery CA can read the vault. Administration of the vault host does not depend on the release account. |
| SEC-015 | The release account cannot read the token file, the gate's configuration, or the gate's memory, and cannot run `op` with the gate's credentials. It reaches the gate only through the release socket, which is mode `0660`, owned by the gate account and the configured socket group. No other account can open the socket. |

## 9. Release

```mermaid
flowchart TD
    A["Login with release certificate"] --> B{"sshd: CA, principal, validity, source, not revoked?"}
    B -->|No| R1["Permission denied"]
    B -->|Yes| C["sshd runs the certificate's forced command"]
    C --> D{"A valid item ID and a valid encoded name?"}
    D -->|No| R2["invalid-argument; nothing on standard output"]
    D -->|Yes| E["Gate runs op item get, one read"]
    E --> F{"Read succeeded and decoded?"}
    F -->|No| R3["Error category; nothing on standard output"]
    F -->|Yes| H{"Item name equals the approved name?"}
    H -->|No| R4["name-mismatch; nothing on standard output"]
    H -->|Yes| G["Write the item projection to standard output"]
```

| ID | Requirement |
| --- | --- |
| SEC-014 | `rogers-vault release` accepts exactly two arguments. It validates the first as an item ID under PRO-004, decodes the second as unpadded URL-safe base64, and validates the result as an item name under PRO-005. It ignores standard input, `SSH_ORIGINAL_COMMAND`, and every other caller-supplied environment variable. It sends the item ID and name to the running gate over the release socket. The gate reads the item once with `op item get`, compares the item's name with the approved name byte for byte, and answers from that one snapshot. On a mismatch it releases nothing (PRO-046). |
| SEC-016 | The release output is the allowlisted projection of PRO-046: the item's ID, name, and category, and every field of the item with its value. Fields of the one-time-password type are omitted. File attachments and document contents are never read or returned. An item with no releasable field returns an empty field list. |
| SEC-017 | On any failure the release command writes nothing to standard output, writes one line naming the error category to standard error, and exits non-zero (PRO-046). A failure spends nothing: the requester may try again with the same certificate until it expires. |
| SEC-018 | Values travel only from the gate, over the release socket, to the release command's standard output, and through the SSH channel to the requester. They are held in memory only for that response. They MUST NOT enter the broker, the metadata endpoint, an HTTPS proxy, a database, a push, a log, an audit event, a temporary file, or an error report. |
| SEC-019 | The gate writes one structured JSON line to standard error for each release attempt, with a timestamp, the event `vault.release.completed` or `vault.release.failed`, the item ID, the error category, and the client address taken from `SSH_CONNECTION`. Lines MUST NOT carry values, fragments of values, hashes of values, or item names. The vault host's `sshd` authentication log records the certificate's key ID, serial, and CA fingerprint for the same login, which ties the read to the broker's audit record of the request (AUD-017). The phone keeps its own decision history (IOS-031). |

The release output is structured for the requester to consume. The requester decides deliberately whether a value enters its own output or a model's context. A later CLI that injects values into a child process could reduce accidental disclosure; v1 does not require it.

The SSH session encrypts the item in transit. Whether the requester is talking to the real vault host is decided by its own `ssh` host-key checking (MNT-006). An impostor host cannot obtain the item, because it cannot replay the requester's login to the real vault host, but without that check it could hand the requester a value of its own choosing.

An offline request (PRO-041) can name an item. The phone needs no network to review it. The requester still needs to reach the vault host to log in.
