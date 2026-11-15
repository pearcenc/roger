# 05 Secret release

Secret release is optional. The phone holds a 1Password service-account token for one vault, wrapped by a Secure Enclave key that needs the operator's biometrics for every use. Each approved request requires fresh biometric key authorization. The phone reuses that vault entry's authenticated 1Password client while the app is alive, signing in on first use or after invalidation, and reads one whole item or the list of the vault's item names, and seals the result to a key that the requester generated for that one request. The broker relays the sealed result and cannot open it.

A release travels through the ordinary request queue. There is no vault host, no SSH login, and no certificate: the approval is the read. Formats are in [01 Protocol, section 9](01-protocol.md).

## 1. How it works

1. The requester knows the item's ID and name, from its own configuration or from an earlier list.
2. The requester generates an X25519 key pair for this one request and asks the broker for a release from a vault entry, naming the item by ID and name. Its signed intent covers the item and the public key.
3. The phone resolves the request in its own policy and shows the operator the item name, the vault entry, the requester, and the reason. It contacts no one to do so.
4. The operator approves and authorizes with fresh biometrics against that vault entry's enclave key. If no authenticated client is cached for the entry and current token generation, the phone unwraps the token and signs in to 1Password. It then reads the item once and confirms that it has the approved name.
5. The phone seals the item to the requester's public key and uploads the sealed result to the broker.
6. The requester fetches the sealed result, opens it with its private key, and discards the key. It gives the fields it was told to bind to the one command it runs, and itself prints no value (MNT-015).

Listing works the same way. A request for a vault entry that names no item is answered with the item IDs, names, and categories, sealed the same way. This private listing path needs a phone approval. When the broker's optional metadata discovery feature is enabled, requesters can instead read an operator-published catalog without approval (section 5.1).

The unit of release is the item. The specification has no notion of fields within an item, and no notion of more than one vault per vault entry.

## 2. Trust boundary

**The phone can read the vault.** The token on the phone reads the configured vault. Approval is enforced by the app, which reads only for an approved request or an explicit operator-initiated catalog publication, with a fresh biometric token-key operation every time. The token key's access control protects token unwrapping. A cached 1Password client already holds usable session keys, so the per-read gate on that client is enforced by Roger; the SDK itself does not require an enclave operation. A compromised running app can bypass that gate and use its cached clients. The Secure Enclave protects the token at rest only. For the length of each sign-in the plaintext token is in the app's memory, and so, until it is sealed, is whatever the phone read. Unlike the CA key, an extracted token works anywhere, without the phone, until the service account is deleted. A compromised app, a compromised build path, or a phone compromised at the moment of a release can read every item in the vault.

The broker is outside this boundary. It holds no 1Password credential and sees a released item only as ciphertext for a key it never holds. It cannot change the item name the operator sees, because the requester's signature covers the name and the phone verifies that signature with its own copy of the requester's key. It can withhold a result. It can also replace one: a sealed result does not prove who sealed it, so a compromised broker can hand a requester values of its own making, though never the real ones. This is an accepted [known limitation](04-ssh-policy-and-hosts.md#3-known-limitations).

1Password's service is the party the phone reads from. Roger adds nothing to 1Password's own security model and takes nothing from it: the phone runs 1Password's client code with a service-account token, as any 1Password SDK client does.

The requester receives the item in plaintext and is trusted with it from then on.

| ID | Requirement |
| --- | --- |
| SEC-001 | Secret release exists only where the operator configures it: an entry of kind `vault` in the broker manifest and in phone policy, and a token enrolled on the phone for that entry. Without the manifest entry or the policy entry, a request that names a vault entry is rejected. Without a token it can be denied but not approved (IOS-046). SSH issuance works unchanged in every case. An app built from a policy with no `vault` entry bundles no 1Password core and offers no token enrollment (IOS-002). The broker and `roger` contain no code that holds a 1Password credential, starts `op`, or connects to 1Password. |
| SEC-002 | The service-account token exists in Roger in one place: on the phone, wrapped under SEC-021. It MUST NOT be embedded in the app bundle, the phone policy, the repository, or any build input, and it is never held by the broker, given to a requester, or carried in a request, a push, a log, or a backup. The only 1Password credential the app accepts is a service-account token: no account password, secret key, or other credential of a person's 1Password account is ever entered into it. Operator documentation carries the trust statement above, and states that a token extracted from the phone works without the phone until the service account is deleted. |
| SEC-003 | A vault entry serves exactly one vault, named by `vaultId` in phone policy. The phone passes that vault ID on every read. A request cannot supply a vault, an account, a sign-in address, or an `op://` reference. The app holds one token for each vault entry and uses it for that entry only. The service account SHOULD have read access to that vault and no other, SHOULD have no write permission, SHOULD be used by nothing but this phone, and SHOULD be created with an expiry, so that 1Password itself enforces the boundary and bounds a leaked token in reach and in time. A second set of secrets is a second vault entry with its own service account. |

## 3. Token enrollment and custody

The operator creates a service account in 1Password, which shows its token once, and moves that token to the phone. The token is never in a build. Both entry paths below feed the same validation and storage.

| Path | How | Exposure |
| --- | --- | --- |
| Paste | The operator copies the token on a workstation and taps the system paste control in the app | The token crosses the clipboard, and with Universal Clipboard, the operator's other devices. Clipboard managers can record it |
| QR code | The operator renders the token as a QR code in a terminal, straight from where it is stored, and scans it with the app's own scanner | The code is readable by anything that can see the screen while it is shown. The token touches no clipboard |

| ID | Requirement |
| --- | --- |
| SEC-020 | The operator enrolls a token at run time, in Settings, for one vault entry. The app offers two ways in: the system paste control, which reads the clipboard only when tapped, and an in-app scanner for a QR code. It does not accept a token from a file, the share sheet, a URL, the broker, or a notification. It accepts a token only if it begins with `ops_`, contains no whitespace, and is 20 to 8192 bytes long. It wraps and stores an accepted token at once (SEC-021), clears the entry field, clears the phone's clipboard after a paste without reading it, and never afterwards displays, exports, copies, or logs a token or any part of one. For each vault entry, Settings shows whether a token is enrolled and when, with **Replace token**, **Forget token**, and the explicit connection test of IOS-052. The connection test reports only status and an in-memory check time. Each of these two actions first needs a Face ID authorization: a new `LAContext` evaluating `.deviceOwnerAuthenticationWithBiometrics`, with no passcode fallback. A cancelled or failed authorization changes nothing. Forgetting deletes the wrapped token and its key. The app does not contact 1Password at enrollment: a wrong, expired, or revoked token is discovered at the first read, as the error category `auth`. |
| SEC-021 | A token is stored encrypted to its token key, a Secure Enclave P-256 key with the attributes of [02 section 2](02-ios-app.md), using ECIES (`eciesEncryptionCofactorVariableIVX963SHA256AESGCM`). The ciphertext is a Keychain item that is accessible only while the device is unlocked, bound to this device, not synchronized, and absent from backups. Every release, private list, retry, explicit connection test (IOS-052) and explicit catalog publication requires a new `LAContext`, biometric reuse duration zero, and biometric authorization against that vault entry's token key, with no passcode fallback. The key operation must succeed even on a cached session: cancellation, failure or an invalidated key performs no SDK invocation and releases nothing. On a warm read, authorize a local key signature bound to the approved operation; its bytes never leave the phone. On a cold read, unwrap the token under that authorization, pass it only to `init_client`, and drop the app's plaintext reference when sign-in returns. One interpreter loads lazily and retains separate authenticated clients for each vault entry and token generation until app close. Reads are serialized and perform no background vault reads. Token replacement, forgetting, policy removal or biometric-key invalidation evicts the corresponding client; an authentication error also evicts it without automatically signing in or repeating the read. Another attempt needs new biometric authorization. Client cleanup failure or an unusable interpreter refuses further reads until restart. A biometric change makes the token key unusable and the stored token unrecoverable, including for warm reads; report an invalidated token and require enrollment again. |
| SEC-024 | Operator documentation states: how to create a service account with read access to one vault and an expiry; that 1Password shows the token once; what each enrollment path exposes, and how to clear the clipboard or the screen afterwards; that a QR code for a token is never made with a web service; that revoking a phone at the broker, forgetting the token, and removing the app do not revoke the token; that a lost, stolen, or replaced phone is answered by deleting the service account in 1Password, which needs no access to the phone; that after a biometric change the operator SHOULD create a new service account instead of entering the old token again; and that 1Password retires old SDK versions, so the pinned core (SEC-022) must be refreshed and the app rebuilt from time to time, or releases stop working. |

## 4. The 1Password core

1Password publishes no library for iOS. Its SDKs share one core, written in Rust and compiled to WebAssembly, which performs sign-in, key derivation, and item decryption. The app runs that same module in a WebAssembly interpreter and supplies the small host interface it imports.

The interpreter and authenticated clients are reused for the app lifetime. Session keys and possibly residual token or item bytes remain in interpreter memory until the app closes; Roger does not claim to wipe the persistent interpreter between reads. The biometric gate for each read is enforced by Roger independently of the cached 1Password authentication.

On a cold read, `init_client` takes the token and returns a client ID. Every biometrically approved read calls `invoke` with that entry's client ID and one invocation. `release_client` runs on explicit invalidation or an authentication failure; app termination destroys the in-memory interpreter and its clients. These entry points exchange JSON.

| Read | Invocation | Parameters |
| --- | --- | --- |
| List | `ItemsList` | The vault ID from phone policy |
| Release | `ItemsGet` | The vault ID from phone policy and the requested item ID |

The core accepts `darwin`, `linux`, or `windows` as the client's operating system and refuses `ios`. The app reports `darwin`.

| ID | Requirement |
| --- | --- |
| SEC-022 | The app reads 1Password only through 1Password's own SDK core: the WebAssembly module that 1Password publishes inside its Go SDK, `github.com/1password/onepassword-sdk-go`. The repository pins one SDK version and the SHA-256 of that module. The unmodified module and its upstream license are committed under `third_party/onepassword/`, with the upstream version, commit, Go module checksum and file digest recorded there. Refreshing the vendored copy uses the Go module system to check the upstream archive against the Go checksum database. `build.sh` verifies the local file against the pinned SHA-256 and bundles it and its license; the build fails when the digest differs and never fetches the module. The module is never downloaded, replaced, or updated by the running app. The app instantiates it in a WebAssembly interpreter inside its own process, with no just-in-time compilation and no helper process. Settings shows the pinned SDK version and the module's digest. Roger contains no implementation of its own of 1Password's sign-in or item cryptography. |
| SEC-023 | The host gives the core exactly the imports it declares and nothing more: the Extism kernel's memory, input, output, and error functions; its HTTP request function; a source of random bytes backed by the system generator; the current time; and the UTC offset. It provides no WASI, no file system, no environment, and no other capability. The HTTP import sends a request only over HTTPS, with default TLS evaluation, to a host whose name ends in `.1password.com`, `.1password.ca`, or `.1password.eu`. It refuses every other host and every redirect, uses an ephemeral session with no cache and no cookies, and bounds each response before handing it to the core. Each read has a time limit ([01 section 11](01-protocol.md)). A trap in the core, a refused request, and a timeout each end the read with an error category. |
| SEC-005 | The app calls three entry points of the core, `init_client`, `invoke`, and `release_client`, and issues exactly the two invocations in the table above. It issues no invocation that creates, changes, shares, archives, or deletes anything, reads a file, or resolves a secret reference. The item ID is validated under PRO-004 before use, and it is the only text from a request that reaches the core. The core's output is treated as secret-bearing. Errors are reduced to a category (`auth`, `not-found`, `network`, `timeout`, `output-limit`, `malformed`, `other`). `not-found` is used only for an `ItemsGet` to which the core answered that the vault holds no item with that ID; a list never ends with it, and an answer that does not clearly say so is `other`. An `other` host failure may carry a fixed stage/reason code and an HTTP status number for connection-test diagnostics; these fields cannot contain provider text or request/response data. The core's own error text never reaches a log, the history, a sealed result, a denial, or the screen. |

## 5. Item names

Item names can themselves be sensitive. By default a list is released after phone approval and sealed to the requesting key. An optional, explicitly published catalog permits broker retention and approval-free discovery as described below.

| ID | Requirement |
| --- | --- |
| SEC-006 | A list is answered from one `ItemsList` invocation alone. The app asks the core for no item, and the overviews it receives carry no field value; what the core fetches or decrypts internally to produce them is 1Password's behavior. The plaintext is the allowlisted projection of PRO-045, built member by member; the app never forwards the core's output. On the private approval-and-seal path, the phone keeps no copy of the list after sealing, shows none of it on screen, and writes none of it to history or to a log. Selection is by item ID; two items with the same name are distinct entries. A requester may instead learn an item's ID and name from the operator, without any list. |

### 5.1 Optional published metadata catalog

The operator may enable `discovery.enabled` in the single broker config; it is
false when absent. It requires no background APNs push or
unattended 1Password access.

1. In the app's Settings for a configured vault, the operator taps **Publish item
   metadata** (or **Refresh published metadata** after a successful publication).
2. The app explains that the broker will retain the metadata and serve it to
   requesters authorized for that vault without asking again. The operator
   authorizes the vault read with fresh biometrics.
3. The phone reads the whole vault's item overviews, builds the explicitly
   allowlisted metadata projection, and uploads one complete snapshot to its
   paired broker. It sends no secret values or notes and never forwards raw SDK
   responses.
4. The broker atomically replaces that vault entry's previous catalog and retains
   it in SQLite across restarts. A failed read, validation, or upload leaves the
   previous snapshot intact; publication never silently truncates the vault.
5. Authorized requesters query the retained catalog directly. No approval request,
   Face ID prompt, recipient key, sealed result, or notification is involved in
   serving a catalog already published.

| ID | Requirement |
| --- | --- |
| SEC-025 | Catalog publication is an explicit app action per vault entry and needs fresh biometric authorization against that vault's token key, even when the 1Password client is cached. It reads item overviews, never individual item values. The app states that publication discloses metadata to the broker and to requesters authorized for that vault without further approval. Publication uses a strict allowlist, never arbitrary provider JSON. Only item ID, name and category are published. Secret field values and notes are excluded. |
| SEC-026 | The broker retains the last complete accepted catalog per vault entry until replaced or removed by the operator. It serves it only when discovery is enabled and the authenticated requester has a current approved grant for that vault under its current phone routing. “Without approval” removes per-query approval, not authentication or vault authorization. The uploader must be the registered, unrevoked phone currently assigned to that vault. A catalog from a different or revoked phone is not served. |
| SEC-027 | Discovery responses identify the vault entry and the broker-recorded publication time. The CLI and app describe the data as the last published snapshot, not a live view. Changes in 1Password do not update it until the operator republishes. A missing catalog is reported explicitly and never triggers an automatic approval request or vault read. Disabling discovery rejects both publication and reads immediately after the config restart; retained catalogs stay inaccessible and are not implicitly erased. |
| SEC-028 | A catalog grants no permission to retrieve secret values. Actual releases still require their own signed intent, phone approval and fresh biometrics, and compare the current item name to the reviewed name. An item renamed or deleted after publication follows the existing `name_mismatch` or `item_not_found` path. Published metadata is absent from logs, audit event bodies and push payloads; audit records may contain the vault entry, uploader identity, snapshot digest and item count. |

The implemented schema contains only item ID, name and category. No additional
provider metadata fields have been selected. Complete publication bodies are
bounded to 32 KiB, including their normalized encoding; an oversize vault fails
publication as a whole and leaves the previous catalog intact. Routes and wire
shapes are specified in [01 section 9.5](01-protocol.md#95-published-metadata-discovery).

## 6. Request and review

| ID | Requirement |
| --- | --- |
| SEC-008 | A request for a vault entry is a secret request: it carries a recipient key and either an item ID and the item's name, or neither, which asks for the list (PRO-043, PRO-049). The broker handles it as it handles any request: it does not contact 1Password, does not check the name, and cannot open the result. Every requester that phone policy lists for the vault entry can ask for the list and for any item in that vault. Per-item control is the operator's approval and nothing else. |
| SEC-009 | The phone shows the item name that the request carries and contacts no one to check it before the decision (IOS-024): reading the vault needs the token, and the token needs the approval. The name is a claim by the requester. It becomes trustworthy at release, not at review: after approval the phone reads the item and releases it only if the item's name equals the name the operator saw (PRO-046). A requester that asks for one item under another item's name receives nothing. The app renders the name as bounded plain text (IOS-022). The item ID is omitted from approval screens and remains inspectable in History. Secret values never appear in a push, a request, a review screen, or anywhere else on the phone's display. Denial, with or without a note (IOS-041), reads nothing: the token stays wrapped and the phone makes no connection to 1Password. |
| SEC-010 | One approval is one read. A release approval covers the item ID and the item name of one request, and results in at most one successful `ItemsGet` and one sealed result, for the recipient key of that request. A list approval likewise covers one `ItemsList` and one sealed result. A retry after a failed read needs a new biometric authorization (IOS-048). An item renamed between the request and the approval is not released. The item's contents are whatever they are at the moment of the read. |
| SEC-011 | Roger does not rotate, expire, or revoke the secret itself. A requester that receives a value can keep and reuse it until the upstream credential is rotated or revoked. No user-facing surface shows an expiry for a release or implies a limit on secret use; the release review says that released values stay valid until they are changed in 1Password (IOS-023). Operator documentation recommends narrowly scoped, short-lived source credentials, and one item per set of values that may be released together. |

## 7. Release

```mermaid
flowchart TD
    A["Operator approves a release"] --> B{"Fresh biometric key authorization succeeds?"}
    B -->|No| R1["Nothing read; the request stays pending"]
    B -->|Yes| C["Reuse entry client, or unwrap token and sign in on cache miss"]
    C --> D["ItemsGet with the policy's vault ID and the item ID, one read"]
    D --> E{"Read succeeded and decoded?"}
    E -->|No such item| R4["Denial item_not_found; nothing sealed"]
    E -->|Any other failure| R2["Error category; nothing sealed; the request stays pending"]
    E -->|Yes| H{"Item name equals the approved name?"}
    H -->|No| R3["Denial name_mismatch; nothing sealed"]
    H -->|Yes| G["Build the item projection"]
    G --> S["Seal to the request's recipient key"]
    S --> U["Persist the sealed result and upload it to the broker"]
```

| ID | Requirement |
| --- | --- |
| SEC-014 | For a release the phone validates the item ID under PRO-004 and the item name under PRO-005, reads the item once with `ItemsGet`, compares the item's title with the approved name byte for byte, and builds the plaintext from that one snapshot. On a mismatch it releases nothing and uploads the denial code `name_mismatch`. When the vault holds no such item it uploads `item_not_found` (PRO-046). |
| SEC-016 | The release plaintext is the allowlisted projection of PRO-046: the item's ID, name, and category, its notes, and every field of the item with its value. Fields of the one-time-password type are omitted. File attachments and document contents are never read or returned. An item with no releasable field returns an empty field list. A projection over the size limit of [01 section 11](01-protocol.md) is not released; the read ends with `output-limit`. |
| SEC-017 | A failure after approval seals nothing and uploads no result. Two outcomes of a release are final, and the phone uploads a denial code for each so that the requester stops waiting: a name that differs, as `name_mismatch`, and the category `not-found`, as `item_not_found`. For every other category, and for every failure of a list, the request stays pending on the phone with the category shown, and the operator may try again, which needs new biometric authorization and signs in only if the entry has no usable cached client, or deny (IOS-048). A failure never leaves a partial result, and the app never falls back to another vault, another token, or another item. |
| SEC-018 | Values exist in plaintext in two places only: in the phone app's memory, from the core's answer until the result is sealed, and on the requester, in `roger`'s memory after it opens the sealed result and in the environment or private files of the one command it runs with them (MNT-015). Between the two they travel only inside the sealed result (PRO-050), which the broker stores and relays as opaque bytes. Plaintext values MUST NOT enter the broker, an HTTP body, a database, a push, a log, an audit event, the phone's history, the phone's display, the clipboard, a temporary file other than those of MNT-015, an error report, or `roger`'s standard output or standard error, except as the command of MNT-015 prints them, with values of at least 8 bytes redacted. The phone removes sealed bytes on acknowledgment or an active/startup expiry pass, subject to iOS suspension (IOS-047); the broker expires its retained bytes independently (BRK-028). |
| SEC-019 | The phone records every release and list attempt in its history (IOS-031): the request ID, the vault entry, the item ID and the name shown for a release, the time, the outcome or error category, and the SHA-256 of the sealed result. The broker emits `secret.result.stored` when it stores a sealed result (AUD-003), with the same digest. Neither record carries values, fragments of values, or hashes of values, and the broker's carries no item name. 1Password's own record of the service account's activity, where the operator's account provides one, is independent evidence of the reads. |

Requesters are typically LLM agents, and an agent's tool runner captures whatever a command prints into the model's context, and from there into the model provider's logs and the session's transcript. Roger therefore never prints a released value of its own accord. `roger secrets exec` gives the fields it was told to bind to one command, in its environment or in private files, and redacts bound values of 8 bytes or more from that command's output (MNT-015). The agent decides which fields go where; it never has to read them. This keeps values out of the model's context by default; a value still reaches it if the command prints it and it is shorter than 8 bytes or printed in a form redaction does not match, such as encoded. It does not limit the requester itself, which is trusted with the item once it is released: the command, or any process of the same OS user, can read the values and keep them (SEC-011).

The sealed result protects the item between the phone and the requester, whatever the broker or the network does with it. It does not tell the requester who sealed it. Authenticating the phone to the requester would need a phone key enrolled on every requester, which v1 does not define; `roger` holds no phone key of any kind (MNT-002).

A cold sign-in runs 1Password's sign-in cryptography in an interpreter and takes a few seconds on a phone. Subsequent reads reuse the entry's authenticated client while still requiring fresh biometrics. The review shows progress while it runs (IOS-047).

All approval requests use the authenticated network lifecycle. File approval exchange is unsupported for every request kind (PRO-041), and no file can start a vault read.
