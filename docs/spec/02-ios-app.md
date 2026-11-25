# 02 iOS app

The app is the certificate authority and the approval surface. The operator sees it as **Roger**; its targets, bundle identifier, and keychain tags keep the name Roger (IOS-037). It holds the signing keys in the Secure Enclave, validates each request against its own policy, constructs the certificate, shows the operator exactly what will be signed, and signs after a biometric authorization. Where secret release is configured it is also the one component that reads 1Password: it keeps the service-account token under a Secure Enclave key, and after an approval it reads the item itself and seals it to the requester ([05 Secret release](05-secret-release.md)). Its main screen is the queue of pending requests. Formats are defined in [01 Protocol](01-protocol.md).

## 1. Package and build

```text
Package.swift
Sources/RogerCore/        wire codec, certificate encoder and decoder, policy, request validation,
                           canonical messages, release projections and sealing, approval state machine,
                           history model
Sources/OnePasswordCore/   host for 1Password's SDK core: WebAssembly imports, HTTP allowlist, core calls
Sources/Roger/            SwiftUI views, Secure Enclave signers, token store, networking, notifications,
                           storage
Tests/RogerCoreTests/     Swift Testing suites; run on macOS
Tests/OnePasswordCoreTests/  Swift Testing suites for the core host; run on macOS
Resources/Info.plist
Resources/Roger.entitlements.in  entitlements template; team ID and bundle ID are placeholders (IOS-051)
Resources/Logo.svg         editable source of the app icon and the in-app logo
Resources/policy.json      bundled phone policy, supplied by the operator at build time
build.sh                   build, bundle, sign, install
signing/setup.sh           writes signing/local.config for the developer's own Apple account (IOS-050)
signing/local.config.example  every per-developer key, documented
signing/README.md          how to build and install with your own Apple account
fixtures/                  public test vectors; never a real CA private key
```

| ID | Requirement |
| --- | --- |
| IOS-001 | The app is a SwiftPM package with two library targets, `RogerCore` and `OnePasswordCore`, and an executable target `Roger`. There is no Xcode project and no use of `xcodebuild`. `RogerCore` imports only Foundation and CryptoKit. It uses CryptoKit only for SHA-256, signature verification, and sealing to a request's recipient key (PRO-050), holds no long-lived key, and performs no private-key signing, UI, networking, or keychain access. `OnePasswordCore` imports Foundation and WasmKit, the package's one third-party dependency, pinned to an exact version. It also uses CryptoKit only to verify the pinned module's SHA-256 and Security only for system random bytes. It performs no UI and no keychain access, and its only networking is the core's HTTP import (SEC-023). `RogerCore` does not import `OnePasswordCore`. Signing and vault reads each reach `RogerCore` through an injected protocol (section 3), so that all core tests run on macOS with a software signer and a fake vault reader. |
| IOS-002 | `build.sh` is self-contained and contains no author-specific value: no team ID, bundle identifier, signing identity, device, or profile. It reads each per-developer input from the environment and then from the git-ignored `signing/local.config`, in that order, so an environment variable overrides the file: `TEAM_ID`, `BUNDLE_ID`, `DEV_IDENTITY`, `PROVISIONING_PROFILE`, `DEVICE_ID`, `APNS_ENVIRONMENT`, and `POLICY_FILE`. It takes no 1Password token. It cross-compiles for `arm64` iOS with the installed SDK, assembles `Roger.app` with `Info.plist`, the display name and icons of IOS-037, the embedded provisioning profile, and `policy.json`. When the policy lists a `vault` entry it also reads the vendored 1Password core, verifies it against the pinned digest, and bundles it (SEC-022); with no `vault` entry the bundle contains no core. It always builds in the release configuration, because an unoptimized interpreter does not finish a 1Password sign-in in usable time. It signs with `codesign` and the entitlements of IOS-051, verifies the signature and that the signed entitlements match the profile, prints the digest of the bundled policy and, when it bundled one, the SDK version and digest of the core, and with `--install` installs on `DEVICE_ID` with `xcrun devicectl`. When an input is missing it fails with a message that names each missing key and points to `signing/setup.sh`. |
| IOS-050 | A fresh clone builds and installs under the developer's own paid Apple Developer account after one command, `./signing/setup.sh`, which writes `signing/local.config`. It reads the Apple Development identities from the login keychain and asks which to use when there is more than one, takes the team ID from that certificate's subject, asks for a reverse-DNS prefix and derives the bundle ID as `<prefix>.roger`, and finds the phone with `xcrun devicectl list devices`. When the `asc` command-line tool is installed and authenticated, it registers the bundle ID with the Push Notifications capability, registers the phone, and downloads a development profile covering both into `signing/`. Otherwise it prints the developer-portal steps for those three things and asks for the downloaded profile's path. It refuses to overwrite an existing `signing/local.config` without `--force`, runs under the macOS system `bash` 3.2, and needs no other tool. `signing/local.config.example` documents every key of IOS-002, and `signing/README.md` explains the steps. `signing/local.config`, downloaded profiles, and the install record of IOS-051 are git-ignored, so no developer's identifiers enter the repository. |
| IOS-051 | `build.sh` generates the entitlements from `Resources/Roger.entitlements.in`, filling the team ID and bundle ID. The provisioning profile's application identifier MUST be `<TEAM_ID>.<BUNDLE_ID>`: an App ID with a legacy prefix that differs from the team ID is refused with a message saying to register a new bundle ID, which `signing/setup.sh` always does with the team ID as prefix. The entitlements declare exactly one keychain access group, `<TEAM_ID>.<BUNDLE_ID>`, the app's own, and every key of section 2 and every Keychain item of SEC-021 lives in it. `build.sh` refuses to sign when the signed entitlements name any other keychain access group or keep a placeholder. Because the keys are bound to that group, a build with a different team ID or bundle ID cannot reach the CA key, the transport key, or any token: the operator would need a new CA on every host, a new pairing, and a new token. `build.sh` therefore records the team ID and bundle ID of each successful install, per device, in the git-ignored `signing/installed`, and refuses to install a build whose identifiers differ from that device's record unless `--new-identity` is given, in which case it states what will be lost. It makes this check first, before it builds, signs, or validates the profile, so that the refusal is never masked by a later failure. Renewing or replacing the provisioning profile under the same identifiers keeps every key (IOS-037). Roger is distributed as source only: each operator builds with development signing under their own account and installs with `devicectl`; there is no TestFlight, App Store, or shared binary (D41). |
| IOS-003 | The package uses the Swift 6 language mode with complete concurrency checking. The minimum deployment target is iOS 18.0. The app targets iPhone only. |
| IOS-037 | The app's visible name is Roger: the Home Screen label, the name in iOS Settings, and the title of every notification. It carries no suffix such as “PoC”. The SwiftPM target and executable names, the bundle identifier, the keychain application tags of section 2, and the protocol's domain tags are not derived from the display name and do not change with it. A change to the display name, the icon, or the provisioning profile MUST NOT create or replace a key, change the CA fingerprint or the policy digest, or require pairing again. `Resources/Logo.svg` is the single editable source of the app icon and the in-app logo. `build.sh` renders every icon size from it with tools that ship with macOS and Xcode, with no third-party renderer such as Inkscape, and bundles icons for the Home Screen, iOS Settings, and notification banners. A correct notification icon is confirmed by looking at a delivered notification, not by an icon lookup. |

`Info.plist` MUST declare `NSFaceIDUsageDescription` and `NSCameraUsageDescription`. The entitlements template carries the application identifier, team identifier, the one keychain access group of IOS-051, and, when push is enabled, `aps-environment`. `build.sh` fills in the team ID and bundle ID, and omits `aps-environment` when no APNs environment is configured.

## 2. Keys

The app holds two Secure Enclave P-256 signing keys, and one more for each 1Password token it has enrolled. Each has one purpose and a stable application tag.

| Key | Tag suffix | Accessibility | Access control |
| --- | --- | --- | --- |
| CA key | `.ssh-ca.v1` | `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` | `.privateKeyUsage`, `.biometryCurrentSet` |
| Transport key | `.transport.v1` | `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` | `.privateKeyUsage` |
| Token key, one per enrolled generation | `.vault-token-key.v1.<generation UUID>` | `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` | `.privateKeyUsage`, `.biometryCurrentSet` |

A token key signs nothing. It decrypts the 1Password service-account token of one vault entry (SEC-021), with `SecKeyCreateDecryptedData`.

Keys are created with `SecKeyCreateRandomKey`, `kSecAttrTokenIDSecureEnclave`, and `kSecAttrIsPermanent`. Signing uses `SecKeyCreateSignature` with `.ecdsaSignatureMessageX962SHA256`, fed the original message and not a digest. A digest-signing API or CryptoKit's P-256 signing are acceptable alternatives only if hashing still happens exactly once and the same interoperability tests pass. See Apple's [Secure Enclave key protection](https://developer.apple.com/documentation/security/protecting-keys-with-the-secure-enclave) and [`biometryCurrentSet`](https://developer.apple.com/documentation/security/secaccesscontrolcreateflags/biometrycurrentset).

| ID | Requirement |
| --- | --- |
| IOS-004 | The CA key MUST be created in the Secure Enclave with the attributes above. The app creates it only on an explicit user action during setup and never replaces an existing key silently. |
| IOS-005 | The transport key is a separate Secure Enclave key with the attributes above. No key is reused for another purpose: the CA key signs certificates only, the transport key signs HTTP requests only, and a token key decrypts only its own token and authorizes reads for that vault entry with local signatures under SEC-021. These authorization signatures never leave the phone. No Secure Enclave key signs or decrypts a sealed result. |
| IOS-006 | Private keys never leave the enclave and the app offers no private-key export. The app exports public keys only, and shows the CA fingerprint in Settings in the same `SHA256:` form the broker prints. |
| IOS-007 | Each approval uses a new `LAContext` with `touchIDAuthenticationAllowableReuseDuration` set to zero, attached to that one signing operation, token decryption, or local token-key authorization signature (SEC-021), and invalidated when it completes or fails. Biometric authorization is enforced by the key's access control. A UI-only biometric check followed by an unrestricted key MUST NOT be used for the CA key or a token key. There is no passcode fallback for either. The Face ID check before **Replace token** and **Forget token** (SEC-020) is a UI-only check by design: neither action uses a key. |
| IOS-008 | A change to the enrolled biometrics invalidates access to the CA key. The app detects the resulting signing failure, enters a visible "key invalidated" state, refuses further approvals with that key, and directs the user to enroll a new key. Replacing the CA key is an explicit, confirmed action that also creates a new transport key and requires pairing and host enrollment again. The app describes the event as invalidation, not erasure. Biometric lockout is reported separately and clears when the user unlocks the device with the passcode. |
| IOS-045 | A token key is created in the Secure Enclave with the attributes above, when the operator enrolls a token for a vault entry (SEC-020), and deleted when the operator forgets or replaces that token. Each enrolled token has its own key. The app stores the token only as ciphertext under that key (SEC-021) and has no screen, export, log, or developer tool that reveals it. The app records, with each wrapped token, the `hostId` and the `vaultId` it was enrolled for. At launch it deletes the wrapped token and the token key of every pair that the bundled policy no longer contains, so that a token is never used for a vault other than the one it was enrolled for and none outlives its entry. A change to the enrolled biometrics invalidates every token key. The app detects the failed decryption, shows that vault entry's token as invalidated, refuses releases for it, and directs the operator to enroll a token again; the CA key's own invalidation is reported separately (IOS-008). Replacing the CA key does not touch a token key, and forgetting a token does not touch the CA key. |
| IOS-053 | Settings provides **Erase all local Roger data** under Device retirement. It requires the operator to type the exact confirmation phrase and then complete a fresh biometric-only `LAContext` authorization with zero reuse and no passcode fallback. Cancellation changes no persistent item. After authorization the app first invalidates every live 1Password SDK client; cleanup failure stops before persistent mutation. It then idempotently deletes and confirms absence of every Keychain item in the app's sole signed `<TEAM_ID>.<BUNDLE_ID>` access group, removes every item in Roger's protected Application Support directory, and clears the app's preferences domain. This includes the SSH CA and transport keys, vault records and keys, AWS configuration/keys in every local generation state, approval and secret history, requester trust, broker settings and exports. Success unregisters for remote notifications, clears pending/delivered notifications, drops all in-memory state and reloads the empty stores and bundled phone policy as at first launch. The system-owned iOS notification authorization remains until changed in iOS Settings. A partial failure is reported as incomplete and can be retried; the app never reports it as complete merely because some items disappeared. No AWS, 1Password, broker or SSH-host operation is a prerequisite or corequisite: the action always permits local reset when the app's own deletion adapters are available. The screen notes that local deletion does not alter those external systems or revoke an already issued certificate/session. App uninstall is not described as key erasure. |

## 3. Core seams

`RogerCore` defines the seam between policy code and key use:

```swift
public protocol P256MessageSigner: Sendable {
    /// Uncompressed X9.63 point, 65 bytes.
    var publicKey: Data { get }
    /// Signs `message` (hashing once with SHA-256) and returns the X9.62 DER signature.
    func sign(_ message: Data, reason: String) async throws -> Data
}
```

The app supplies `EnclaveSigner`. Tests supply `SoftwareSigner`, backed by CryptoKit. `RogerCore` converts the DER output and verifies every signature against `publicKey` before returning an artifact.

It defines a second seam between the release pipeline and 1Password:

```swift
public protocol VaultReading: Sendable {
    /// One approved read. Fresh biometric key authorization; reuse the entry client.
    func item(vaultID: String, itemID: String, reason: String) async throws -> VaultItem
    /// One approved read of the vault's item overviews.
    func overviews(vaultID: String, reason: String) async throws -> [VaultItemOverview]
}
```

The app supplies `OnePasswordVaultReader`, which obtains fresh biometric key authorization and drives `OnePasswordCore`, unwrapping the token only when the entry has no authenticated client. Tests supply a fake. `VaultItem` and `VaultItemOverview` are plain value types; `RogerCore` checks the name, builds the allowlisted projection, and seals it, and never sees a token.

## 4. Approval pipelines

Every request passes the same intake, intent, policy, and clock checks. A certificate request then goes through the signing pipeline of 4.1, and a secret request through the release pipeline of 4.2.

### 4.1 SSH signing

The pipeline runs in this order. A failure at any step stops it.

```mermaid
flowchart TD
    A["Fetch authenticated request"] --> B["Bound and decode typed request"]
    B --> C["Verify requester intent against policy key"]
    C --> D["Check host, requester, and guardrails in local policy; derive the principal"]
    D --> E["Check clock and deadline"]
    E --> F["Render review from the resolved certificate values"]
    F -->|Deny| W["Denial dialog: optional note"]
    W -->|Cancel| F
    W -->|Confirm| X["Persist and upload denial"]
    F -->|Approve| G["Encode prefix: fresh nonce and serial, validity from approval time"]
    G --> H["Decode those bytes and compare with the reviewed values"]
    H --> I["Biometric key use and signature"]
    I --> J["Convert, assemble, verify against CA key"]
    J --> K["Persist signed certificate"]
    K --> L["Upload stored certificate to broker"]
```

| ID | Requirement |
| --- | --- |
| IOS-009 | Intake decodes a bounded, typed request of the kind that the named host's entry in phone policy calls for: a certificate request for an `ssh` host, a secret request for a `vault` entry. It rejects oversized input, unknown members, unsupported `v`, anything resembling private-key material, invalid identifiers, and a member that belongs to the other kind of request. For a certificate request it rejects a leaf key that is not `ssh-ed25519`, a missing or invalid account, source addresses that fail PRO-047, and a missing or invalid duration (PRO-021). For a secret request it rejects a recipient key that is not 32 bytes, half an item, and an invalid item name (PRO-043, PRO-049). The app supplies no default for a missing member. A rejected request can be denied but not approved. |
| IOS-010 | The app rebuilds the intent message for the request's kind (PRO-024) from the typed fields and verifies the intent signature against the requester public key in its own policy. If the requester is absent from policy or the signature fails, the review shows the requester as unknown and offers only Deny. A login request never supplies requester identity: the app uses its bundled or explicitly enrolled local key. Broker-proposed enrollment names and keys are untrusted until the operator approves registration. This check does not depend on any guardrail: a policy with no restriction still verifies every intent. |
| IOS-011 | The account and the source addresses come from the request, where the verified intent covers them. Phone policy supplies the host's `kind`, its unique host ID, and the requesters allowed to ask for it. The app derives the one principal from the host ID and the account (SSH-017); a request cannot supply a principal. The remaining certificate contents come only from the fixed shape ([04 section 2](04-ssh-policy-and-hosts.md)). A host absent from policy, or a requester not listed for that host, is rejected with `policy_rejected`, for a certificate request and a secret request alike. So is a request that an optional guardrail refuses (SSH-016): the app never narrows, drops, or rewrites a requested account or CIDR to make a request fit. The account and the source addresses are the only request text that ever enters a certificate. The app signs a certificate only for a host of kind `ssh`: no request for a `vault` entry reaches the CA key. |
| IOS-012 | The app uses its own clock and the constants of [01 section 11](01-protocol.md). It refuses to approve when: online, its clock differs from `serverTime` by more than 90 seconds; the current time is at or after `expiresAt`; `createdAt` is more than 90 seconds in the future; or `expiresAt − createdAt` is outside 30 to 300 seconds. These checks apply to both kinds of request. On approval of a certificate request, `validAfter` is the approval time minus 60 seconds and `validBefore` is the approval time plus the verified `durationSeconds`. The phone checks the signed duration against PRO-021. A release has no validity window. |
| IOS-013 | The app draws the nonce and serial from the system random generator and regenerates a serial that is zero. |
| IOS-014 | The review screen is populated from the values the app will encode: the account, source addresses and duration of the verified request, and the fixed options; the principal is derived internally from host ID and account. It is never populated from a request member the intent does not cover, from display text, or from the broker. |
| IOS-015 | When the user taps Approve, the app encodes the certificate prefix once, with validity anchored to that instant, decodes those exact bytes with the strict decoder, and confirms that every decoded field equals the value the review showed and that the validity window has the reviewed duration. Any difference aborts without a biometric prompt. Only then does it request biometric authorization for those bytes. |
| IOS-016 | After the enclave signs the prefix, the app converts the signature, assembles the certificate, and verifies the signature against its own CA public key. A certificate that fails is discarded and never uploaded. |
| IOS-017 | The app writes the signed certificate to durable storage before any upload. A transport retry sends the stored artifact again. The app MUST NOT sign a second certificate for a request ID that already has a stored signed artifact. A cancelled or failed biometric prompt stores nothing, and the request may be approved again. |
| IOS-018 | Deny decides nothing by itself: it opens the denial dialog of section 5.4. A confirmed denial is recorded locally with its note, then uploaded. Denial requires no biometric authorization, never issues a certificate, and never unwraps a token or contacts 1Password. Policy and validation failures upload the matching denial code so that the requester stops waiting. |

### 4.2 Secret release

A request for a `vault` entry runs this pipeline. It involves no certificate and no CA key. A failure at any step stops it.

```mermaid
flowchart TD
    A["Fetch request"] --> B["Bound and decode typed secret request"]
    B --> C["Verify requester intent against policy key"]
    C --> D["Check vault entry, requester, and item rule in local policy; check that a token is enrolled"]
    D --> E["Check clock and deadline"]
    E --> F["Render review from the verified request and policy"]
    F -->|Deny| W["Denial dialog: optional note"]
    W -->|Cancel| F
    W -->|Confirm| X["Persist and upload denial"]
    F -->|Approve| G["Biometric authorization unwraps the token"]
    G --> H["Core signs in and reads once: ItemsGet or ItemsList"]
    H --> I["Release only: compare the item's name with the reviewed name"]
    I --> J["Build the allowlisted projection"]
    J --> K["Seal to the request's recipient key"]
    K --> L["Persist the sealed result"]
    L --> M["Upload"]
    H -->|No such item| X
    H -->|Any other failure| F
    I -->|Name differs| X
```

| ID | Requirement |
| --- | --- |
| IOS-046 | For a secret request, phone policy supplies the vault entry's `kind`, its `vaultId`, and the requesters allowed to ask for it. The verified request supplies the item ID, the item name, and the recipient key, and nothing else from it is used. A request for a vault entry with no enrolled token, or with an invalidated one (IOS-045), can be denied but not approved; its review says why and points to Settings. The app does not deny it automatically: the operator may enroll a token and approve while the request is still pending. The review path makes no network request and unwraps nothing. |
| IOS-047 | When the user taps Approve on a secret request the app, in this order: checks the deadline again (IOS-012); obtains fresh biometric key authorization (SEC-021), unwrapping the token only if sign-in is needed; performs the one read through `VaultReading` (SEC-005); for a release, compares the item's name with the name the review showed (SEC-014); builds the projection of PRO-045 or PRO-046 and checks its size; seals it to the request's recipient key (PRO-050); writes the sealed result to durable storage; and uploads it. Nothing after a failed step happens. While the read runs, the review shows progress, keeps the request's values on screen unchanged, and offers no second Approve. The plaintext exists only in memory and is discarded once sealed; the app never displays, stores, copies, or logs it. A transport retry sends the stored sealed result again, and never prompts, signs in, or reads again: the app MUST NOT read a second time for a request ID that has a stored sealed result. The app deletes the stored sealed result on acknowledgment or an active/startup expiry pass and keeps its SHA-256 in history. While iOS suspends the app, it cannot run a deletion timer; an expired encrypted result is purged when execution resumes. Expired requests cannot produce a new release. |
| IOS-048 | A cancelled or failed biometric prompt reads nothing, stores nothing, and returns to the review, where the request may be approved again. A release whose name comparison fails, or whose read ends with the category `not-found`, records and uploads the denial code `name_mismatch` or `item_not_found`, with no note and no further prompt (SEC-017). A read that ends with any other error category (SEC-005), and any failed list, returns to the review with the category shown in plain words; the request stays pending, Approve starts a new read with a new biometric authorization, and Deny works as usual. The app does not retry a read by itself. A request that expires during a read is reported as expired, and nothing is sealed or uploaded for it. |
| IOS-049 | Token enrollment lives in Settings, under the vault entry it belongs to, and follows SEC-020: the system paste control or the in-app QR scanner, validation, immediate wrapping, and a cleared field. The scanner is the app's own; the app does not ask the operator to use the system Camera. Enrollment, **Replace token**, and **Forget token** are explicit, confirmed actions, and none of them contacts 1Password or the broker. **Replace token** and **Forget token** each also need a Face ID authorization with no passcode fallback before they act (SEC-020); cancelling it leaves the enrolled token unchanged. An app built without a `vault` entry shows no 1Password section at all. |

## 5. Main screen and review

### 5.1 The pending queue

The main screen is the queue of pending requests, certificate and secret alike. It is an approval surface, not a diagnostics console.

| ID | Requirement |
| --- | --- |
| IOS-038 | The main screen adapts to the number of pending requests. With none, it shows a quiet empty state, “All clear” and “No requests waiting”, and nothing else: no history and no completed requests. With exactly one, it shows that request's full review directly in the content area, with no one-row list to tap through. With more than one, it shows a list in the content area; one tap opens the selected request's review in that same area, with a control that returns to the list. The same rule applies to shell, item-release, and item-list requests. |
| IOS-039 | When a request is completed, by approval, denial, or expiry, the main screen returns to the remaining queue: the review if one request remains, the list if several do, the empty state if none do. Approval and denial feedback is brief and inline on the main screen; there is no separate result screen for the operator to dismiss. Approve and Deny stay visible while the review's details scroll. Settings is reachable from the main screen and is never the main screen. |
| IOS-040 | Each refresh reconciles the queue by request ID. A selection or an open review follows its request ID, not a list position. When a refresh shows that the request under review is gone, decided, or expired, the app leaves the review, says why, and shows the remaining queue; it never leaves an approval screen up for a request that can no longer be approved. While a biometric authorization, a vault read, or a denial dialog is active, a refresh MUST NOT replace or alter the values being decided. If it shows that the request is no longer pending, the app reports that in the dialog, or as soon as the biometric operation or the read ends. |

### 5.2 Shell certificate review

| ID | Requirement |
| --- | --- |
| IOS-019 | The review of a request for an `ssh` host shows, from the values the app will encode and from local policy: the host display name and ID; prominently, the requested SSH login user, which is the account, and every requested source CIDR; the requester's locally trusted label and ID, or "Unknown requester"; the validity duration and the wall-clock expiry that approval now would produce; an explanation that repeated logins are allowed during the window and existing sessions can continue afterward; the time remaining on the request; and the reason under the heading "Requester-supplied reason". The login user and the CIDRs are part of the main review, not a technical-details disclosure. Each CIDR is shown in full, the list is never summarized or cut down to a count, and `0.0.0.0/0` is labeled as allowing any source address; the screen MUST NOT describe such a certificate as restricted by source. The screen shows nothing that originates from the broker rather than the signed request. |
| IOS-020 | The app offers no bulk approval: every request is decided by itself, in the single review and from the list alike. When two or more pending certificate requests share a requester, host, and account, or two or more pending secret requests share a requester, vault entry, and item, each is flagged as a possible duplicate. Approve needs no acknowledgment step beyond the biometric authorization. |
| IOS-021 | The app keeps four facts apart and never reports one as another: the certificate was signed, or the item was read and its result sealed; the artifact was written to durable storage; the broker acknowledged the decision; an SSH login happened, or the requester opened the result. The app can observe the first three. It MUST NOT state or imply the fourth: the broker's acknowledgment is not proof that a host accepted the certificate or that the requester received a secret. A request is complete on the phone when the broker acknowledges its decision. Until then it stays visible with a retry state that keeps the original artifact; a retry sends that artifact again and never signs another certificate, reads the vault again, or prompts again (IOS-017, IOS-047). A sealed result is kept for retry only until the request's deadline: after it, the app deletes the sealed result, removes the request from the queue, and records it as read and not delivered. The inline feedback after signing gives the certificate expiry and the delivery status, with the serial inspectable. The inline feedback after a release says that the item was read and gives the delivery status. If the broker rejects a certificate upload because the request expired, the app says that the certificate is still cryptographically valid until its expiry and names revocation as the remedy. If it rejects a sealed result for the same reason, the app says that the item was read and not delivered, and deletes the sealed result. |
| IOS-022 | All text that originates outside the app is rendered as plain text with a bounded line count. Control characters and bidirectional override characters are replaced with a visible placeholder. Truncated values are expandable to their full content, and stable IDs are inspectable beside display names, except that vault item IDs are omitted from approval screens and remain available in History. A stored denial note is rendered under the same rules wherever the app shows it. |

### 5.3 Secret reviews

A request for a `vault` entry runs the pipeline of section 4.2. Its review shows what the phone will read and for whom.

| ID | Requirement |
| --- | --- |
| IOS-023 | The review of a request that names an item is titled **Release 1Password secret**. It shows the vault entry's display name and ID, the requester label and fingerprint, the item name and the requester-supplied reason, with Approve and Deny. It omits the item ID. The signed item ID still selects the read, and the item name shown is compared after approval (SEC-014). The screen does not display item fields or values, before or after the read. It states that approving reads the item from 1Password on this phone and sends it, encrypted, to the requester, and that released values stay valid until they are changed in 1Password. It shows the time remaining on the request and no other expiry, because a release has none; it MUST NOT present anything as a secret expiry or a remaining secret lifetime. It shows no login user, source address, principal, or certificate detail: a release involves none of them. |
| IOS-024 | The item name comes from the request, where the requester's signed intent covers it. The app verifies that intent under IOS-010, displays the name under IOS-022, and makes no network request to check it before the decision: looking the name up would need the token, and so an approval, before the operator has seen the request. After approval the app reads the item and refuses the release if the item does not have the name it displayed (SEC-014). The review's help text says so. |
| IOS-036 | The review of a request for a vault entry that names no item is titled **List 1Password item names**. It shows the vault entry's display name and ID, the requester label and fingerprint, and the requester-supplied reason, with Approve and Deny. It states that approval reads the name of every item in the vault and sends the names, encrypted, to the requester, and that it releases no value. The names never appear on the phone's screen. |

### 5.4 Denial

Denying works the same way for shell, item-release, and item-list requests.

| ID | Requirement |
| --- | --- |
| IOS-041 | Tapping Deny opens a dialog; it is not a decision. The dialog holds an optional multi-line text field, a statement that the note is returned to the requesting agent, Cancel, and an explicit button that confirms the denial. Cancel closes the dialog and leaves the request pending and approvable. An empty note is a valid denial. On confirmation the app omits a note that is empty or only whitespace, and otherwise keeps the text exactly as entered, Unicode and line breaks included; it refuses to confirm a note over 4096 UTF-8 bytes. It records the decision and the note in one durable write (IOS-031), uploads them under PRO-029 and PRO-048, and removes the request from the queue when the broker acknowledges. |
| IOS-042 | A confirmed denial is final on the phone: the app never offers Approve for that request again, whatever happens to the upload. When the upload fails, the request stays visible as denied and undelivered, with the recorded note shown and a retry that re-sends the identical decision; the app MUST NOT discard or alter the note. When the request expires or is decided elsewhere while the dialog is open, the dialog says so, offers only to close, and sends nothing. When the broker answers a denial upload with `conflict`, the app shows the state the broker reported and keeps its own record. No failure on the denial path issues a certificate, reads a vault, or approves a request. |

## 6. Pairing and enrollment

| ID | Requirement |
| --- | --- |
| IOS-025 | The app accepts a typed broker HTTPS URL, validates it under PRO-036, displays the origin, and saves it after the operator taps Connect. No pairing QR scanner, Photos import or Files import is required. |
| IOS-026 | After the broker URL is saved and the CA key exists, the app registers under PRO-026, then performs notification setup under IOS-030 as part of that same pairing flow. Registration success and notification readiness are separate facts. With sending configured, alert permission allowed, an APNs device token obtained, and broker acceptance of that token, it shows “Connected — notifications ready”. Otherwise pairing still completes, and it shows “Notifications unavailable — open Roger to check requests”, with the specific cause in Settings. It shows the CA fingerprint for host enrollment and explains that default routing installs no SSH trust. It re-reads `GET /v1/phones/me` on each foreground and reports a registration no longer accepted by the broker. |
| IOS-027 | The app exports the CA public key through the share sheet as a file holding one line of OpenSSH public-key text, and shows its fingerprint in Settings. There is no CA QR-code action. Export is available with no broker configured. |

### Vault connection test

| ID | Requirement |
| --- | --- |
| IOS-052 | For an enrolled, valid vault entry, Settings offers **Test connection**. An explicit tap requires fresh biometric token-key authorization under SEC-021, then performs one `ItemsList` through the existing reader for that entry's policy vault ID. It requests no item, publishes nothing, contacts no broker, and displays or persists no item names, counts or values. An accessible empty vault succeeds. Only after a successful typed overview response for the configured vault does Settings show **Connection verified** with an in-memory check time. Failure replaces prior success with a fixed, sanitized message and triggers no retry. Cancellation reads nothing. Every subsequent tap requires fresh authorization, including cached-session reads. Replacing or forgetting the token clears the previous test status; a restart starts untested. Token enrollment itself still makes no provider request. |

### Vault metadata publication

When paired with a broker that enables metadata discovery, Settings for each
configured vault offers **Publish item metadata** and, after publication,
**Refresh published metadata**. The action explains broker retention and
approval-free access by requesters authorized for that vault, then performs one
fresh biometric-authorized overview read and publishes the complete catalog
under SEC-025 through SEC-028. Settings reports the last successful publication
time and upload failures without claiming a failed upload updated the catalog.
Notification delivery and publication are separate; no background push initiates
a vault read. Ordinary secret approvals use their independent review and biometric authorization.

## 7. Networking

| ID | Requirement |
| --- | --- |
| IOS-028 | Networking uses an ephemeral `URLSession` with no cache, no cookies, and default TLS evaluation. The session delegate refuses every redirect. Every request is signed with the transport key under PRO-017. The broker is the only origin the app's own networking contacts. The one other connection the app makes is the 1Password core's, to 1Password's service, during an approved read and at no other time; it goes through the core's HTTP import and its host allowlist (SEC-023), never through the broker session, and carries no Roger key or signature. The app sets no App Transport Security exceptions. Response bodies are bounded before decoding. |
| IOS-029 | The app fetches pending approvals whenever it becomes active, when a notification opens it, on an explicit refresh, and every 5 seconds while the main screen is visible. It needs no push notification to discover work. |

## 8. Notifications

| ID | Requirement |
| --- | --- |
| IOS-030 | During initial pairing the app checks broker push configuration, requests alert permission, registers for remote notifications, and uploads the device token under PRO-027. Denial, a missing broker configuration, or token/transport failure does not undo phone registration or prevent foreground use. Failed token uploads retry automatically, and changed tokens replace the old registration. Settings tracks broker push configuration, permission, token issuance, token acceptance and APNs environment separately. “Notifications ready” describes setup, never proof of delivery. Tapping a notification opens the main screen and fetches requests; it never approves or denies. The app defines no notification actions and uses ordinary alerts, not time-sensitive or critical ones. |

Receiving the device token requires a `UIApplicationDelegateAdaptor`. Sandbox and production APNs environments must match the provisioning profile; `build.sh` checks this.

## 9. Local storage

| ID | Requirement |
| --- | --- |
| IOS-031 | The app presents one chronological History view containing SSH, vault-item and vault-list records. Collapsed entries use compact summaries with the name, request kind, time and Approved or Denied status; details take space only while expanded, and unfinished entries show Pending or Expired. For every request it acted on, it keeps the request ID, decision, timestamps, the digest of the policy in force, CA fingerprint, the account and source addresses approved, serial, the signed artifact, delivery status, a denial's code and note, and, for a release or a list, the vault entry, the item ID and the name shown at approval, the outcome or error category of each read, and the SHA-256 of the sealed result (SEC-019). Records are written atomically with complete file protection, excluded from backup, and retained until the user deletes them. History distinguishes never signed, signed but not delivered, and delivered, and a denial recorded from a denial delivered. The broker cannot erase it. History never contains secret values, item lists or a token. Pending encrypted delivery retains sealed bytes only until acknowledgment or the active/startup expiry pass; ordinary history retains the digest. The main screen never shows history (IOS-038). That is a presentation rule: it removes no record and weakens no audit. The records stay inspectable in the app, away from the main screen, because revocation needs the serial (SSH-012). |
| IOS-032 | The app validates the bundled host inventory and optional bootstrap requesters under PRO-040. New requesters can enroll dynamically: the phone displays their self-proposed name, identity and fingerprint, and the operator explicitly approves selected local SSH hosts or 1Password vault entries, or denies enrollment. Decisions and public-key trust are stored atomically under complete file protection, excluded from backup, scoped to the exact broker origin, and saved before delivery. They survive relaunch and app update; failed uploads retry the identical decision. Enrollment cannot overwrite a bundled identity or its guardrails: a broker enrollment whose ID and public key both equal a bundled bootstrap requester confirms that identity instead of adding one. Its label and guardrails stay as bundled, approval can only keep or narrow the hosts the bundle grants it, and denial removes it from effective policy. The same ID under another key, or the same key under another ID, is refused. Enrollment also cannot introduce a host, change certificate shape, or authorize a login without a separate biometric approval. Host inventory and bootstrap guardrails still change through rebuilding; there is no file or broker policy import. Settings shows effective policy and registered requesters. |

AWS profile and requester-grant configuration has a separate protected local
archive and explicit Settings review. Its current contracts and limitations are
in [AWS local trust](07-aws-intent.md#local-profile-acceptance-and-requester-grants).
This enables configuration only; no AWS credential request is dispatched.

## 10. Network-only approval exchange

| ID | Requirement |
| --- | --- |
| IOS-033 | The app receives certificate requests through its authenticated broker client and returns durable decisions automatically. It declares no approval-document type, file importer, or certificate-return share sheet. CA public-key file export remains available for host enrollment (IOS-027). |

## 11. Logging and accessibility

| ID | Requirement |
| --- | --- |
| IOS-034 | The app logs through `os.Logger`. Log messages MUST NOT contain reasons, denial notes, item names, item values, 1Password tokens, the core's own output or error text, signatures, request bodies, or device tokens. Request IDs and error categories are permitted. The core host writes no trace of its HTTP exchanges in a release build. |
| IOS-035 | Every screen supports Dynamic Type and VoiceOver. Approve and Deny have distinct labels and are never adjacent to a destructive default. The queue list, the reviews, the denial dialog, and Settings rows stay compact and readable at every Dynamic Type size, with no status row that expands into a large empty region and no placeholder or debug text. |

## 12. Structure

`Roger` uses SwiftUI with the Observation framework. Views read `@Observable` models; models call actors that own I/O.

| Type | Kind | Responsibility |
| --- | --- | --- |
| `RogerApp` | `App` | Scene, delegate adaptor, dependency wiring |
| `AppModel` | `@Observable`, main actor | Setup state, broker registration state, navigation |
| `QueueModel` | `@Observable`, main actor | Pending approvals, refresh and reconciliation by request ID, selection, duplicate flags |
| `ReviewModel` | `@Observable`, main actor | One request's pipeline state, denial dialog, and decision |
| `SettingsModel` | `@Observable`, main actor | Observed connection, registration, notification, policy, and token enrollment state |
| `BrokerClient` | actor | Signed HTTP calls and bounded decoding |
| `KeyStore` | actor | Key creation, lookup, public export, invalidation detection |
| `EnclaveSigner` | `P256MessageSigner` | One biometric signing operation |
| `TokenStore` | actor | Token keys, wrapped tokens, enrollment state; fresh biometric key authorization per read; token unwrap on client cache miss |
| `OnePasswordVaultReader` | `VaultReading` | One biometrically approved read through `OnePasswordCore`; reuse the entry client, unwrap and sign in only on a cache miss |
| `HistoryStore` | actor | Decisions, artifacts, delivery status |
| `PolicyStore` | actor | Loads and validates the bundled policy |
| `PushRegistrar` | main actor | Authorization, token registration |

Screens: Setup, Main (the empty state, a single review, or the list), Shell Review, Secret Review, the denial dialog, History, Settings, and token enrollment within Settings. There is no result screen.

The review state machine lives in `RogerCore` so that it can be tested without UI:

```mermaid
stateDiagram-v2
    [*] --> Loaded
    Loaded --> Rejected: validation or policy failure
    Loaded --> Reviewing: request resolved against policy
    Reviewing --> Denying: user taps Deny
    Reviewing --> Withdrawn: gone, decided, or expired on refresh
    Denying --> Reviewing: cancel
    Denying --> Withdrawn: expired or decided elsewhere
    Denying --> DenialRecorded: user confirms, decision and note persisted
    DenialRecorded --> DenialDelivered: broker acknowledged
    DenialRecorded --> DenialRecorded: transport retry with same decision
    DenialRecorded --> UploadRejected: broker refused
    Reviewing --> Authorizing: user approves, and a certificate's encoding matches the review
    Authorizing --> Reviewing: biometric cancelled
    Authorizing --> KeyUnavailable: lockout or invalidated key
    Authorizing --> Signed: signature verified and persisted
    Signed --> Delivered: broker acknowledged
    Signed --> UploadRejected: broker refused, artifact still valid
    Signed --> Signed: transport retry with same artifact
    Authorizing --> Reading: biometric key authorization succeeds, secret request
    Reading --> Reviewing: read failed, category shown
    Reading --> Withdrawn: expired during the read
    Reading --> DenialRecorded: name mismatch or no such item
    Reading --> Sealed: read, name check, sealed result persisted
    Sealed --> Delivered: broker acknowledged
    Sealed --> UploadRejected: broker refused, sealed result deleted
    Sealed --> Sealed: transport retry with same sealed result
    Sealed --> Undelivered: deadline passed unacknowledged, sealed result deleted
    DenialDelivered --> [*]
    Withdrawn --> [*]
    Rejected --> [*]
    Delivered --> [*]
    UploadRejected --> [*]
    Undelivered --> [*]
    KeyUnavailable --> [*]
```

`Delivered` and `DenialDelivered` mean that the broker acknowledged the decision. `KeyUnavailable` covers the CA key for a certificate request and the token key for a secret request. No state means that a login happened or that a requester opened a result (IOS-021).

## 13. Settings

| ID | Requirement |
| --- | --- |
| IOS-043 | Settings shows real configuration and observed state, never a placeholder. It shows: the complete configured broker HTTPS URL, selectable and copyable; the connection state and the time of the last successful contact, both derived only from actual request outcomes, so that a broker that is merely configured is not shown as connected and a failed check clears a connected state; the system notification permission, whether APNs issued a device token, whether the broker accepted it, and the APNs environment of the signed build, each as a separate fact; the broker registration state of IOS-026; registered requesters, each with its allowed SSH hosts and 1Password vaults and any explicit SSH account/source restrictions; there is no separate Policy section; the CA fingerprint and the public-key export of IOS-027; for each vault entry, its display name and ID, its 1Password vault ID, whether a token is enrolled, when it was enrolled, and whether it has been invalidated, with the actions of IOS-049; the pinned SDK version and digest of the bundled 1Password core (SEC-022); and the app version and build. After successful registration, the Broker section shows configured origin, observed connection state, last contact and Check connection. The URL field and Register this phone action are hidden even while offline. A destructive Remove broker action at the section bottom requires confirmation, clears the local connection, and restores setup; CA keys, origin-scoped requester trust and history are retained. Checking the connection and enabling notifications are explicit actions there. Settings MUST NOT display a private key, a bearer credential, a 1Password token or any part of one, or the APNs device token. No screen calls a requester verified except on a request whose intent signature the app has verified (IOS-010). |
| IOS-044 | Ordinary screens look like an approval app. Raw public-key text, test setup, and every other developer control live in a Developer tools section of Settings that is collapsed by default. Nothing in Developer tools can sign or read a vault outside the pipelines of section 4, reveal a private key or a token, or change policy. |

The approval UI uses a plain full-width header with a small logo, green Roger
wordmark and trailing History and Settings icons, with History immediately left of the gear and both icons inside one white capsule-shaped holder with a subtle recessed edge. The title bar uses a very light grey background. History opens directly from its icon. Field labels use body-sized text. The login
user uses regular weight. Host, login user, source addresses and **Requested by**
remain visible; principal and requester-key fingerprint are not shown on the
login review. The enrollment screen separately shows the proposed identity
fingerprint and host selection so the operator can establish trust.

The SSH review uses side-by-side green-check and red-X controls with
accessible Approve/Deny names. It omits Request ID, principal, requester-key
fingerprint and explanatory prose; a compact login-window/expiry/countdown block
replaces the prose. Field values are indented beneath explicit labels. There is
no dismissible status banner beneath the app header.
