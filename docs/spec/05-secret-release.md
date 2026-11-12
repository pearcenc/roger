# 05 Secret release

Secret release is an optional broker capability. An authenticated requester discovers item names and types in configured 1Password vaults, then asks for specific fields. The phone shows the vault and item and approves or denies. On approval the phone signs a grant; the broker verifies it, reads the fields once, and returns them to that requester. Formats are in [01 Protocol, section 9](01-protocol.md).

## 1. Trust boundary

**This mode trusts the broker with plaintext vault access.** The broker's 1Password credential can read the configured vaults whether or not the phone approves. Rogers enforces approval in its own release path. A compromised broker or a stolen service-account token bypasses that path. Vault scoping limits the exposure. This differs from SSH issuance, where the broker has no signing key.

A design in which the phone holds decryption keys would be a separate mode. This integration does not promise it.

| ID | Requirement |
| --- | --- |
| SEC-001 | Secret release is disabled by default in broker configuration and in phone policy. With it disabled, the secret routes return `not_found`, the broker never starts `op`, and SSH issuance works unchanged. All vaults, accounts, credentials, and requester permissions are operator configuration. |
| SEC-002 | The broker runs under an OS identity separate from every agent. Agents MUST NOT be able to read its service token, inspect its memory, modify its executable or configuration, or run `op` with its credentials. Documentation states that a same-user development setup does not provide this isolation. No master password, service token, or vault secret is embedded in the phone app or given to a requester at enrollment. Product and operator documentation carry the trust statement above. |

## 2. The op adapter

The broker reads 1Password through the installed CLI under a service account. See [service accounts with the CLI](https://developer.1password.com/docs/service-accounts/use-with-1password-cli/) and the [item command reference](https://developer.1password.com/docs/cli/reference/management-commands/item/).

The adapter issues exactly two commands:

```text
op item list --vault <vault-id> --format json
op item get <item-id> --vault <vault-id> --format json
```

| ID | Requirement |
| --- | --- |
| SEC-003 | The adapter runs the configured executable path with a fixed argument vector and no shell. IDs are validated under PRO-004 before use. The subprocess environment is built from nothing and contains only `OP_SERVICE_ACCOUNT_TOKEN`, a fixed `PATH`, and a private `HOME`; no other `OP_*` variable can select another account or backend. Each run has a time limit and an output limit from configuration. The adapter invokes no write, share, or execution command. Standard output is treated as secret-bearing. Errors are reduced to a category (`auth`, `not-found`, `timeout`, `output-limit`, `malformed`, `other`); raw output never reaches a log, audit event, API response, or error value. Values never appear in an argument vector. |

## 3. Discovery

Discovery returns names and categories without values and needs no phone approval. Names can themselves be sensitive, so discovery is authenticated and authorized.

| ID | Requirement |
| --- | --- |
| SEC-004 | The catalog is an allowlisted projection built field by field into the response type of PRO-031. The adapter never forwards raw CLI output. It normalizes the provider's category identifiers and lists an unsupported category with `release` set to `unsupported`. Catalog responses are not cached on disk and are not logged. |
| SEC-005 | The field-metadata route returns section and field IDs, labels, types, and supported modes only. Reading them through `op item get` exposes values inside the broker process; the adapter discards values immediately while decoding and never caches or logs the raw item. Concealment flags in the provider output are not treated as a security boundary. |
| SEC-006 | Selection uses source, vault, item, section, and field IDs. Names are for display, and duplicate titles never resolve by name. The broker maps a source ID to its configured account. A caller cannot supply an account, a CLI flag, an environment variable, an executable path, or an `op://` reference. A request for a vault outside the configured source fails even when the service account could read it. |
| SEC-007 | Discovery permission and release permission are separate (PRO-039). A visible item is not thereby releasable. The catalog reports `not-permitted` for items the caller can see but may not request. |

An operator MAY configure a field map for common item categories so that the broker can answer field-metadata queries without reading the item.

## 4. Request and review

| ID | Requirement |
| --- | --- |
| SEC-008 | To accept a `secret-release` request the broker verifies the requester's intent and release permission, reads the item once to resolve the vault name, item name, category, revision, and the label and type of each selected field, discards all values, and freezes those display values with the request. It rejects a selector that does not exist, an unsupported category or mode, and a display name over the bound of PRO-005. The request digest covers the intent and this metadata (PRO-025). |
| SEC-009 | Grants are signed by a dedicated approval key, separate from the transport key and the SSH CA key. The phone submits it with a possession proof, and it becomes usable only after the operator trusts it by CLI with a matching fingerprint (PRO-032, BRK-013). It needs no SSH host trust. It is rotated and revoked independently: revoking it stops new grants and leaves SSH issuance untouched. |
| SEC-010 | The phone reviews at the vault and item level under IOS-023. Field selectors are bound into the signed grant and checked against phone policy, but are not displayed. Vault names, item names, and the revision are broker assertions that the phone cannot verify independently; the app renders them as bounded plain text with IDs inspectable (IOS-022). Secret values never appear in a push, a request, or a review screen. Denial releases nothing. |
| SEC-018 | Request and grant deadlines govern approval and redemption only. Rogers does not rotate, expire, or revoke the secret itself. A requester that receives a value can keep and reuse it until the upstream credential is rotated or revoked. Every user-facing surface that shows the deadline uses the wording of IOS-023 and none implies a limit on secret use. Operator documentation recommends narrowly scoped, short-lived source credentials. |

## 5. Verification, read, and delivery

```mermaid
flowchart TD
    A["Grant uploaded"] --> B{"Signature, key trust, digest, time bounds valid?"}
    B -->|No| R1["Reject; request stays pending"]
    B -->|Yes| C["State approved"]
    C --> D["Requester calls redeem"]
    D --> E{"Owner, state approved, grant unexpired?"}
    E -->|No| R2["conflict or expired"]
    E -->|Yes| F["Compare-and-set to releasing with audit intent"]
    F --> G["op item get, one snapshot"]
    G --> H{"Revision and metadata equal approved snapshot, all fields present?"}
    H -->|No| I["State failed"]
    H -->|Yes| J["Write values in response"]
    J --> K["State released"]
```

| ID | Requirement |
| --- | --- |
| SEC-011 | The broker verifies a grant under PRO-033 against the independently trusted approval key, and also checks that the phone is active, holds `secret-approvals`, and that the request is still `pending`. A replayed, altered, expired, or conflicting grant, a grant for a denied or cancelled request, and a signature from the CA key or transport key are all rejected. A matching retry returns the stored decision and creates no second grant. |
| SEC-012 | A grant is valid for at most 60 seconds after approval and never past the request deadline. The broker rechecks grant expiry and phone revocation immediately before reserving a release. |
| SEC-013 | Redemption is bound to the authenticated original requester. Neither a request ID nor possession of the signed grant is sufficient. The broker reserves the grant with a durable compare-and-set to `releasing`, committed with its audit event, before it starts `op`. Concurrent redemptions cause exactly one provider read. |
| SEC-014 | The release read fetches the item once by vault and item ID, then validates and extracts from that same snapshot. The item's revision, vault, category, name, and each selected field's presence, label, and type MUST equal the approved snapshot. Any difference, including a move, deletion, or edit, ends the attempt as `failed` and a new request is required. The broker does not use `op read` secret references, which name the current value and pin no revision. |
| SEC-015 | Values are returned only in the redeem response to the requester, over the operator's HTTPS endpoint, with `Cache-Control: no-store`. They are held in memory only for that response. They MUST NOT enter the database, the approval queue, a push, a log, a trace, a response spool, an audit event, or an error report. Deployment guidance tells the operator to disable response-body logging at the proxy. |
| SEC-016 | The lifecycle follows PRO-035. Once a request enters `releasing`, the grant is spent even if `op` fails or the connection drops. A request found in `releasing` at startup becomes `delivery-unknown`. A new release always needs a new approval. This favors bounded disclosure over transparent retries. Denial and cancellation apply only before reservation and cannot recall a value already read or sent. |
| SEC-017 | The initial mode releases selected field values only. Bulk approval, whole-vault export, attachments, documents, and one-time-password seeds or codes are not supported and are rejected at request creation. |
| SEC-019 | Secret-release audit events carry request and grant IDs, resource IDs, the requester, the approval-key fingerprint, the decision, timestamps, the provider error category, and the release outcome. They MUST NOT carry values, fragments of values, or hashes of values. Vault and item labels appear only when the operator enables labels (AUD-014). Each state change commits with its audit event. The phone keeps its own decision history (IOS-031). |

The API returns structured values for the requester to consume. The requester decides deliberately whether a value enters its own output or a model's context. A later CLI that injects values into a child process could reduce accidental disclosure; v1 does not require it.

The revision used for comparison is the `version` member of the item JSON. Whether that value changes on every edit that matters MUST be confirmed with the supported CLI version before the feature is relied on; until then documentation does not claim atomic provider version pinning.
