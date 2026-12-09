# 1Password secret release

Secret release is optional. Each configured entry on the phone holds a 1Password service-account token for one vault, wrapped by a Secure Enclave key that needs the operator's biometrics for every use. Each approved request requires fresh biometric key authorization. The phone reuses that vault entry's authenticated 1Password client while the app is alive, signing in on first use or after invalidation, and reads one whole item or the list of the vault's item names, and seals the result to a key that the requester generated for that one request. The broker relays the sealed result and cannot open it.

A release travels through the ordinary request queue. There is no vault host, no SSH login, and no certificate: the approval is the read. Formats are in [01 Protocol, section 9](../reference/protocol.md).

## 1. How it works

1. The requester knows the item's ID and name, from its own configuration or from an earlier list.
2. The requester generates an X25519 key pair for this one request and asks the broker for a release from a vault entry, naming the item by ID and name. Its signed intent covers the item and the public key.
3. The phone checks the active requester key and resolves the entry in its runtime vault records. The review leads with the locally enrolled vault name, claimed item name for a release, and verified requester label. It shows the requester’s reason and keeps the exact item, vault and requester identifiers and key fingerprint under Technical details. Item names are checked against the provider on approval.
4. The operator approves and authorizes with fresh biometrics against that vault entry's enclave key. If no authenticated client is cached for the entry and current token generation, the phone unwraps the token and signs in to 1Password. It then reads the item once and confirms that it has the approved name.
5. The phone seals the item to the requester's public key and uploads the sealed result to the broker.
6. The requester fetches the sealed result, opens it with its private key, and discards the key. It gives the fields it was told to bind to the one command it runs, and itself prints no value (MNT-015).

Listing items works the same way. A request for a vault entry that names no item is answered with the item IDs, names, and categories, sealed the same way. Every item list needs explicit phone approval. When the requester omits the vault, the phone requires exactly one configured entry and binds approval to the displayed entry and token generation.

An enrolled requester can also ask for the configured Roger entry IDs. The phone checks the requester and returns only the IDs, including entries needing token replacement. This automatic reply uses the same request-scoped encryption and delivery ledger. It does not open a token or contact 1Password. The broker and CLI keep no directory for later requests.

The unit of release is the item. An approval releases the whole supported item projection. Each entry identifies one vault.

## 2. Trust boundary

**The phone can read the vault.** The token on the phone reads the configured vault. Approval is enforced by the app, which reads only for an approved request or the operator’s connection test, with a fresh biometric token-key operation every time. The token key's access control protects token unwrapping. A cached 1Password client already holds usable session keys, so the per-read gate on that client is enforced by Roger; the SDK itself does not require an enclave operation. A compromised running app can bypass that gate and use its cached clients. The Secure Enclave protects the token at rest only. For the length of each sign-in the plaintext token is in the app's memory, and so, until it is sealed, is whatever the phone read. Unlike the CA key, an extracted token works anywhere, without the phone, until the service account is deleted. A compromised app, a compromised build path, or a phone compromised at the moment of a release can read every item in the vault.

The broker is outside this boundary. It holds no 1Password credential and sees a released item only as ciphertext for a key it never holds. It cannot change the item name the operator sees, because the requester's signature covers the name and the phone verifies that signature with its own copy of the requester's key. It can withhold a result. It can also replace one: a sealed result does not prove who sealed it, so a compromised broker can hand a requester values of its own making, though never the real ones. This is an accepted [known limitation](ssh.md#3-known-limitations).

1Password's service is the party the phone reads from. Roger adds nothing to 1Password's own security model and takes nothing from it: the phone runs 1Password's client code with a service-account token, as any 1Password SDK client does.

The requester receives the item in plaintext and is trusted with it from then on.

| ID | Requirement |
| --- | --- |
| SEC-001 | The operator enrolls each vault on the phone using its provider vault ID and a 1Password service-account token. A signed item request names the local vault entry or specifies the sole configured entry. Each registered requester can ask about any entry. SSH issuance is independent of vault setup. Neither Go binary holds provider credentials or calls 1Password. |
| SEC-002 | The service-account token exists in Roger in one place: on the phone, wrapped under SEC-021. It MUST NOT be embedded in the app bundle, the repository, or any build input, and it is never held by the broker, given to a requester, or carried in a request, a push, a log, or a backup. The only 1Password credential the app accepts is a service-account token: no account password, secret key, or other credential of a person's 1Password account is ever entered into it. Operator documentation carries the trust statement above, and states that a token extracted from the phone works without the phone until the service account is deleted. |
| SEC-003 | A protected runtime credential record binds a vault entry ID to the exact provider vault ID, one token, and its generation. A request cannot choose a provider ID, account, sign-in address or reference. Use a read-only service account limited to one vault. |

## 3. Token enrollment and custody

The operator creates a service account in 1Password, which shows its token once, and moves that token to the phone. The token is never in a build. Both entry paths below feed the same validation and storage.

| Path | How | Exposure |
| --- | --- | --- |
| Paste | The operator copies the token on a workstation and taps the system paste control in the app | The token crosses the clipboard, and with Universal Clipboard, the operator's other devices. Clipboard managers can record it |
| QR code | The operator renders the token as a QR code in a terminal, straight from where it is stored, and scans it with the app's own scanner | The code is readable by anything that can see the screen while it is shown. The token touches no clipboard |

| ID | Requirement |
| --- | --- |
| SEC-020 | The operator enrolls a token at run time, in Settings, for one vault entry. The app offers two ways in: the system paste control, which reads the clipboard only when tapped, and an in-app scanner for a QR code. It does not accept a token from a file, the share sheet, a URL, the broker, or a notification. It accepts a token only if it begins with `ops_`, contains no whitespace, and is 20 to 8192 bytes long. It wraps and stores an accepted token at once (SEC-021), clears the entry field, clears the phone's clipboard after a paste without reading it, and never afterwards displays, exports, copies, or logs a token or any part of one. For each vault entry, Settings shows whether a token is enrolled and when, with **Replace token**, **Forget token**, and the explicit connection test of IOS-052. The connection test reports only status and an in-memory check time. Each of these two actions first needs a Face ID authorization: a new `LAContext` evaluating `.deviceOwnerAuthenticationWithBiometrics`, with no passcode fallback. A cancelled or failed authorization changes nothing. Forgetting deletes the wrapped token and its key. The app does not contact 1Password at enrollment: a wrong, expired, or revoked token is discovered at the first read, as the error category `auth`. |
| SEC-021 | A token is stored encrypted to its token key, a Secure Enclave P-256 key with the attributes of [02 section 2](phone.md), using ECIES (`eciesEncryptionCofactorVariableIVX963SHA256AESGCM`). The ciphertext is a Keychain item that is accessible only while the device is unlocked, bound to this device, not synchronized, and absent from backups. Every release, private list, retry, explicit connection test (IOS-052) requires a new `LAContext`, biometric reuse duration zero, and biometric authorization against that vault entry's token key, with no passcode fallback. The key operation must succeed even on a cached session: cancellation, failure or an invalidated key performs no SDK invocation and releases nothing. On a warm read, authorize a local key signature bound to the approved operation; its bytes never leave the phone. On a cold read, unwrap the token under that authorization, pass it only to `init_client`, and drop the app's plaintext reference when sign-in returns. One interpreter loads lazily and retains separate authenticated clients for each vault entry and token generation while it remains usable. Reads are serialized and perform no background vault reads. Token replacement, forgetting or biometric-key invalidation evicts the corresponding client; an authentication error also evicts it without automatically signing in or repeating the read. Another attempt needs new biometric authorization. A trap, an interrupted SDK export, an unknown signed-in client ID, or failed client cleanup discards the interpreter and all its cached clients. The operation reports failure. The next explicitly authorized read loads a fresh interpreter and signs in for its own entry. A biometric change makes the token key unusable and the stored token unrecoverable, including for warm reads; report an invalidated token and require enrollment again. |
| SEC-024 | Operator documentation states: how to create a service account with read access to one vault and an expiry; that 1Password shows the token once; what each enrollment path exposes, and how to clear the clipboard or the screen afterwards; that a QR code for a token is never made with a web service; that forgetting the token, and removing the app do not revoke the token; that a lost, stolen, or replaced phone is answered by deleting the service account in 1Password, which needs no access to the phone; that after a biometric change the operator SHOULD create a new service account instead of entering the old token again; and that 1Password retires old SDK versions, so the pinned core (SEC-022) must be refreshed and the app rebuilt from time to time, or releases stop working. |

## 4. The 1Password core

1Password publishes no library for iOS. Its SDKs share one core, written in Rust and compiled to WebAssembly, which performs sign-in, key derivation, and item decryption. The app runs that same module in a WebAssembly interpreter and supplies the small host interface it imports.

The interpreter and authenticated clients are reused while the interpreter remains usable. Session keys and possibly residual token or item bytes remain in the interpreter’s memory between reads. Roger does not guarantee memory erasure when it discards the interpreter or the app closes. The biometric gate for each read is enforced by Roger independently of the cached 1Password authentication.

On a cold read, `init_client` takes the token and returns a client ID. Every biometrically approved read calls `invoke` with that entry's client ID and one invocation. `release_client` runs on explicit invalidation or an authentication failure; runtime failure discards the interpreter and all clients if its state may be inconsistent. App termination also destroys the in-memory interpreter and its clients. These entry points exchange JSON.

| Read | Invocation | Parameters |
| --- | --- | --- |
| List | `ItemsList` | The provider vault ID from the reviewed credential |
| Release | `ItemsGet` | The provider vault ID from the reviewed credential and the requested item ID |

The core accepts `darwin`, `linux`, or `windows` as the client's operating system and refuses `ios`. The app reports `darwin`.

| ID | Requirement |
| --- | --- |
| SEC-022 | The app reads 1Password only through 1Password's own SDK core: the WebAssembly module that 1Password publishes inside its Go SDK, `github.com/1password/onepassword-sdk-go`. The repository pins one SDK version and the SHA-256 of that module. The unmodified module and its upstream license are committed under `third_party/onepassword/`, with the upstream version, commit, Go module checksum and file digest recorded there. Refreshing the vendored copy uses the Go module system to check the upstream archive against the Go checksum database. `build.sh` verifies the local file against the pinned SHA-256 and bundles it and its license; the build fails when the digest differs and never fetches the module. The module is never downloaded, replaced, or updated by the running app. The app instantiates it in a WebAssembly interpreter inside its own process, with no just-in-time compilation and no helper process. Settings shows the pinned SDK version and the module's digest. Roger contains no implementation of its own of 1Password's sign-in or item cryptography. |
| SEC-023 | The host gives the core exactly the imports it declares and nothing more: the Extism kernel's memory, input, output, and error functions; its HTTP request function; a source of random bytes backed by the system generator; the current time; and the UTC offset. It provides no WASI, no file system, no environment, and no other capability. The HTTP import sends a request only over HTTPS, with default TLS evaluation, to a host whose name ends in `.1password.com`, `.1password.ca`, or `.1password.eu`. It refuses every other host and every redirect, uses an ephemeral session with no cache and no cookies, and bounds each response before handing it to the core. Each read has a time limit ([01 section 11](../reference/protocol.md)). A trap in the core, a refused request, and a timeout each end the read with an error category. |
| SEC-005 | The app calls three entry points of the core, `init_client`, `invoke`, and `release_client`, and issues exactly the two invocations in the table above. It issues no invocation that creates, changes, shares, archives, or deletes anything, reads a file, or resolves a secret reference. The item ID is validated under PRO-004 before use, and it is the only text from a request that reaches the core. The core's output is treated as secret-bearing. Errors are reduced to a category (`auth`, `not-found`, `network`, `timeout`, `output-limit`, `malformed`, `other`). `not-found` is used only for an `ItemsGet` to which the core answered that the vault holds no item with that ID; a list never ends with it, and an answer that does not clearly say so is `other`. An `other` host failure may carry a fixed stage/reason code and an HTTP status number for connection-test diagnostics; these fields cannot contain provider text or request/response data. The core's own error text never reaches a log, the history, a sealed result, a denial, or the screen. |

## 5. Item names

Item names can themselves be sensitive. A list is released after phone approval and sealed to the requesting key.

| ID | Requirement |
| --- | --- |
| SEC-006 | A list is answered from one `ItemsList` invocation alone. The app asks the core for no item, and the overviews it receives carry no field value; what the core fetches or decrypts internally to produce them is 1Password's behavior. The plaintext is the allowlisted projection of PRO-045, built member by member; the app never forwards the core's output. On the private approval-and-seal path, the phone keeps no copy of the list after sealing, shows none of it on screen, and writes none of it to history or to a log. Selection is by item ID; two items with the same name are distinct entries. A requester may instead learn an item's ID and name from the operator, without any list. |

| ID | Status |
| --- | --- |
| SEC-025 | Retired with metadata publication and discovery. |
| SEC-026 | Retired with metadata publication and discovery. |
| SEC-027 | Retired with metadata publication and discovery. |
| SEC-028 | Retired with metadata publication and discovery. |

## 6. Request and review

| ID | Requirement |
| --- | --- |
| SEC-008 | An approved requester can ask for an item or a private list from any enrolled vault. The operator approves each read. The broker can see request metadata and relays only sealed results. |
| SEC-009 | Show the signed item ID and claimed name plus the resolved vault entry and provider ID. Check the provider's returned item identity and compare the name byte for byte after approval. Denying never reads. No secret values appear on the phone's display. |
| SEC-010 | One approval is one read. A release approval covers the item ID and the item name of one request, and results in at most one successful `ItemsGet` and one sealed result, for the recipient key of that request. A list approval likewise covers one `ItemsList` and one sealed result. A retry after a failed read needs a new biometric authorization (IOS-048). An item renamed between the request and the approval is not released. The item's contents are whatever they are at the moment of the read. |
| SEC-011 | Roger does not rotate, expire, or revoke the secret itself. A requester can keep and reuse a released credential until it expires or the issuing service revokes it. Editing the item in 1Password leaves any already released credential usable for its remaining lifetime. The release review explains this limit without suggesting that Roger assigns the credential an expiry (IOS-023). Operator documentation recommends narrowly scoped, short-lived source credentials, and one item per set of values that may be released together. |

## 7. Release

```mermaid
flowchart TD
    A["Operator approves a release"] --> B{"Fresh biometric key authorization succeeds?"}
    B -->|No| R1["Nothing read; the request stays pending"]
    B -->|Yes| C["Reuse entry client, or unwrap token and sign in on cache miss"]
    C --> D["ItemsGet with the local record's vault ID and the item ID, one read"]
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
| SEC-016 | The release plaintext is the allowlisted projection of PRO-046: the item's ID, name, and category, its notes, and every field of the item with its value. Fields of the one-time-password type are omitted. File attachments and document contents are never read or returned. An item with no releasable field returns an empty field list. A projection over the size limit of [01 section 11](../reference/protocol.md) is not released; the read ends with `output-limit`. |
| SEC-017 | A failure after approval seals nothing and uploads no result. Two outcomes of a release are final, and the phone uploads a denial code for each so that the requester stops waiting: a name that differs, as `name_mismatch`, and the category `not-found`, as `item_not_found`. For every other category, and for every failure of a list, the request stays pending on the phone with the category shown, and the operator may try again, which needs new biometric authorization and signs in only if the entry has no usable cached client, or deny (IOS-048). A failure never leaves a partial result, and the app never falls back to another vault, another token, or another item. |
| SEC-018 | Values exist in plaintext in two places only: in the phone app's memory, from the core's answer until the result is sealed, and on the requester, in `roger`'s memory after it opens the sealed result and in the environment or private files of the one command it runs with them (MNT-015). Between the two they travel only inside the sealed result (PRO-050), which the broker stores and relays as opaque bytes. Plaintext values MUST NOT enter the broker, an HTTP body, a database, a push, a log, an audit event, the phone's history, the phone's display, the clipboard, a temporary file other than those of MNT-015, an error report, or `roger`'s standard output or standard error, except as the command of MNT-015 prints them, with values of at least 8 bytes redacted. The phone removes sealed bytes on acknowledgment or an active/startup expiry pass, subject to iOS suspension (IOS-047); the broker expires its retained bytes independently (BRK-028). |
| SEC-019 | The phone records every release and list attempt in its history (IOS-031): the request ID, the vault entry, the item ID and the name shown for a release, the time, the outcome or error category, and the SHA-256 of the sealed result. The broker emits `secret.result.stored` when it stores a sealed result (AUD-003), with the same digest. Neither record carries values, fragments of values, or hashes of values, and the broker's carries no item name. 1Password's own record of the service account's activity, where the operator's account provides one, is independent evidence of the reads. |

Requesters are typically LLM agents, and an agent's tool runner captures whatever a command prints into the model's context, and from there into the model provider's logs and the session's transcript. Roger therefore never prints a released value of its own accord. `roger secrets exec` gives the fields it was told to bind to one command, in its environment or in private files, and redacts bound values of 8 bytes or more from that command's output (MNT-015). The agent decides which fields go where; it never has to read them. This keeps values out of the model's context by default; a value still reaches it if the command prints it and it is shorter than 8 bytes or printed in a form redaction does not match, such as encoded. It does not limit the requester itself, which is trusted with the item once it is released: the command, or any process of the same OS user, can read the values and keep them (SEC-011).

The sealed result protects the item between the phone and the requester, whatever the broker or the network does with it. It does not tell the requester who sealed it. Authenticating the phone to the requester would need a phone key enrolled on every requester, which the current protocol does not define. `roger` holds no phone key for result authentication (MNT-002).

A cold sign-in runs 1Password's sign-in cryptography in an interpreter and takes a few seconds on a phone. Subsequent reads reuse the entry's authenticated client while still requiring fresh biometrics. The review shows progress while it runs (IOS-047).

All approval requests use the authenticated network lifecycle. File approval exchange is unsupported for every request kind (PRO-041), and no file can start a vault read.
