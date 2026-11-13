# 02 iOS app

The app is the certificate authority and the approval surface. The operator sees it as **Roger**; its targets, bundle identifier, and keychain tags keep the name Rogers (IOS-037). It holds the signing keys in the Secure Enclave, validates each request against its own policy, constructs the certificate, shows the operator exactly what will be signed, and signs after a biometric authorization. Its main screen is the queue of pending requests. Formats are defined in [01 Protocol](01-protocol.md).

## 1. Package and build

```text
Package.swift
Sources/RogersCore/        wire codec, certificate encoder and decoder, policy, request validation,
                           canonical messages, approval state machine, history model
Sources/Rogers/            SwiftUI views, Secure Enclave signers, networking, notifications, storage
Tests/RogersCoreTests/     Swift Testing suites; run on macOS
Resources/Info.plist
Resources/Rogers.entitlements
Resources/Logo.svg         editable source of the app icon and the in-app logo
Resources/policy.json      bundled phone policy, supplied by the operator at build time
build.sh                   build, bundle, sign, install
fixtures/                  public test vectors; never a real CA private key
```

| ID | Requirement |
| --- | --- |
| IOS-001 | The app is a SwiftPM package with a library target `RogersCore` and an executable target `Rogers`. There is no Xcode project and no use of `xcodebuild`. `RogersCore` imports only Foundation and CryptoKit, uses CryptoKit only for SHA-256 and signature verification, and performs no key generation, private-key signing, UI, networking, or keychain access. Signing reaches `RogersCore` through an injected protocol so that all core tests run on macOS with a software signer. |
| IOS-002 | `build.sh` is self-contained. It reads the Apple team ID, bundle identifier, signing identity, provisioning profile path, APNs environment, and policy file from environment variables or a git-ignored `build.env`; it contains no author-specific value. It cross-compiles for `arm64` iOS with the installed SDK, assembles `Rogers.app` with `Info.plist`, the display name and icons of IOS-037, the embedded provisioning profile, and `policy.json`, signs with `codesign` and the entitlements file, verifies the signature and that the signed entitlements match the profile, prints the digest of the bundled policy, and optionally installs with `xcrun devicectl`. It fails with a clear message when any input is missing. |
| IOS-003 | The package uses the Swift 6 language mode with complete concurrency checking. The minimum deployment target is iOS 18.0. The app targets iPhone only. |
| IOS-037 | The app's visible name is Roger: the Home Screen label, the name in iOS Settings, and the title of every notification. It carries no suffix such as “PoC”. The SwiftPM target and executable names, the bundle identifier, the keychain application tags of section 2, and the protocol's domain tags are not derived from the display name and do not change with it. A change to the display name, the icon, or the provisioning profile MUST NOT create or replace a key, change the CA fingerprint or the policy digest, or require pairing again. `Resources/Logo.svg` is the single editable source of the app icon and the in-app logo. `build.sh` renders every icon size from it with tools that ship with macOS and Xcode, with no third-party renderer such as Inkscape, and bundles icons for the Home Screen, iOS Settings, and notification banners. A correct notification icon is confirmed by looking at a delivered notification, not by an icon lookup. |

`Info.plist` MUST declare `NSFaceIDUsageDescription` and `NSCameraUsageDescription`. The entitlements file carries the application identifier, team identifier, keychain access group, and, when push is enabled, `aps-environment`. `build.sh` omits `aps-environment` when no APNs environment is configured.

## 2. Keys

The app holds two Secure Enclave P-256 keys. Each has one purpose and a stable application tag.

| Key | Tag suffix | Accessibility | Access control |
| --- | --- | --- | --- |
| CA key | `.ssh-ca.v1` | `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` | `.privateKeyUsage`, `.biometryCurrentSet` |
| Transport key | `.transport.v1` | `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` | `.privateKeyUsage` |

Keys are created with `SecKeyCreateRandomKey`, `kSecAttrTokenIDSecureEnclave`, and `kSecAttrIsPermanent`. Signing uses `SecKeyCreateSignature` with `.ecdsaSignatureMessageX962SHA256`, fed the original message and not a digest. A digest-signing API or CryptoKit's P-256 signing are acceptable alternatives only if hashing still happens exactly once and the same interoperability tests pass. See Apple's [Secure Enclave key protection](https://developer.apple.com/documentation/security/protecting-keys-with-the-secure-enclave) and [`biometryCurrentSet`](https://developer.apple.com/documentation/security/secaccesscontrolcreateflags/biometrycurrentset).

| ID | Requirement |
| --- | --- |
| IOS-004 | The CA key MUST be created in the Secure Enclave with the attributes above. The app creates it only on an explicit user action during setup and never replaces an existing key silently. |
| IOS-005 | The transport key is a separate Secure Enclave key with the attributes above. Neither key is reused for another purpose: the CA key signs certificates only, including those for a vault gate, and the transport key signs HTTP requests only. |
| IOS-006 | Private keys never leave the enclave and the app offers no private-key export. The app exports public keys only, and shows the CA fingerprint in Settings in the same `SHA256:` form the broker prints. |
| IOS-007 | Each approval uses a new `LAContext` with `touchIDAuthenticationAllowableReuseDuration` set to zero, attached to that one signing operation and invalidated when it completes or fails. Biometric authorization is enforced by the key's access control. A UI-only biometric check followed by an unrestricted key MUST NOT be used for the CA key. There is no passcode fallback for that key. |
| IOS-008 | A change to the enrolled biometrics invalidates access to the CA key. The app detects the resulting signing failure, enters a visible "key invalidated" state, refuses further approvals with that key, and directs the user to enroll a new key. Replacing the CA key is an explicit, confirmed action that also creates a new transport key and requires pairing and host enrollment again. The app describes the event as invalidation, not erasure. Biometric lockout is reported separately and clears when the user unlocks the device with the passcode. |

## 3. Core signer abstraction

`RogersCore` defines the seam between policy code and key use:

```swift
public protocol P256MessageSigner: Sendable {
    /// Uncompressed X9.63 point, 65 bytes.
    var publicKey: Data { get }
    /// Signs `message` (hashing once with SHA-256) and returns the X9.62 DER signature.
    func sign(_ message: Data, reason: String) async throws -> Data
}
```

The app supplies `EnclaveSigner`. Tests supply `SoftwareSigner`, backed by CryptoKit. `RogersCore` converts the DER output and verifies every signature against `publicKey` before returning an artifact.

## 4. SSH signing pipeline

The pipeline runs in this order. A failure at any step stops it.

```mermaid
flowchart TD
    A["Fetch or import request"] --> B["Bound and decode typed request"]
    B --> C["Verify requester intent against policy key"]
    C --> D["Check host, requester, guardrails, and item rule in local policy; derive the principal"]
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
    K --> L["Upload or export"]
```

| ID | Requirement |
| --- | --- |
| IOS-009 | Intake decodes a bounded, typed request. It rejects oversized input, unknown members, unsupported `v`, a leaf key that is not `ssh-ed25519`, anything resembling private-key material, invalid identifiers, a missing or invalid account, source addresses that fail PRO-047, and an invalid item name. The app supplies no default for a missing member. A rejected request can be denied but not approved. |
| IOS-010 | The app rebuilds the intent message from the typed fields and verifies the intent signature against the requester public key in its own policy. If the requester is absent from policy or the signature fails, the review shows the requester as unknown and offers only Deny. The app never trusts a requester label, key, or fingerprint supplied by the broker. This check does not depend on any guardrail: a policy with no restriction still verifies every intent. |
| IOS-011 | The account and the source addresses come from the request, where the verified intent covers them. Phone policy supplies the host's `kind`, its principal prefix, its gate command, and the requesters allowed to ask for it. The app derives the one principal from the principal prefix and the account (SSH-017); a request cannot supply a principal. The remaining certificate contents come only from the fixed shape for the host's `kind` ([04 section 2](04-ssh-policy-and-hosts.md)). A host absent from policy, or a requester not listed for that host, is rejected with `policy_rejected`. So is a request that an optional guardrail refuses (SSH-016): the app never narrows, drops, or rewrites a requested account or CIDR to make a request fit. For a vault host the forced command is built under PRO-044. The account, the source addresses, the item ID, and the encoded item name are the only request text that ever enters a certificate. A request that names an item for an `ssh` host is rejected with `policy_rejected`. |
| IOS-012 | The app uses its own clock and the constants of [01 section 11](01-protocol.md). It refuses to approve when: online, its clock differs from `serverTime` by more than 90 seconds; the current time is at or after `expiresAt`; `createdAt` is more than 90 seconds in the future; or `expiresAt − createdAt` is outside 30 to 300 seconds. On approval, `validAfter` is the approval time minus 60 seconds, and `validBefore` is the approval time plus 300 seconds for an `ssh` host or 60 seconds for a `vault` host. A request cannot ask for a different validity. |
| IOS-013 | The app draws the nonce and serial from the system random generator and regenerates a serial that is zero. |
| IOS-014 | The review screen is populated from the values the app will encode: the account and the source addresses of the verified request, the principal derived from policy, and the fixed shape. It is never populated from a request member the intent does not cover, from display text, or from the broker. |
| IOS-015 | When the user taps Approve, the app encodes the certificate prefix once, with validity anchored to that instant, decodes those exact bytes with the strict decoder, and confirms that every decoded field equals the value the review showed and that the validity window has the reviewed duration. Any difference aborts without a biometric prompt. Only then does it request biometric authorization for those bytes. |
| IOS-016 | After the enclave signs the prefix, the app converts the signature, assembles the certificate, and verifies the signature against its own CA public key. A certificate that fails is discarded and never uploaded or exported. |
| IOS-017 | The app writes the signed certificate to durable storage before any upload or export. A transport retry sends the stored artifact again. The app MUST NOT sign a second certificate for a request ID that already has a stored signed artifact. A cancelled or failed biometric prompt stores nothing, and the request may be approved again. |
| IOS-018 | Deny decides nothing by itself: it opens the denial dialog of section 5.4. A confirmed denial is recorded locally with its note, then uploaded. Denial requires no biometric authorization and never issues a certificate. Policy and validation failures upload the matching denial code so that the requester stops waiting. |

## 5. Main screen and review

### 5.1 The pending queue

The main screen is the queue of pending requests, shell and vault alike. It is an approval surface, not a diagnostics console.

| ID | Requirement |
| --- | --- |
| IOS-038 | The main screen adapts to the number of pending requests. With none, it shows a quiet empty state, “All clear” and “No requests waiting”, and nothing else: no history and no completed requests. With exactly one, it shows that request's full review directly in the content area, with no one-row list to tap through. With more than one, it shows a list in the content area; one tap opens the selected request's review in that same area, with a control that returns to the list. The same rule applies to shell, item-release, and item-list requests. |
| IOS-039 | When a request is completed, by approval, denial, or expiry, the main screen returns to the remaining queue: the review if one request remains, the list if several do, the empty state if none do. Approval and denial feedback is brief and inline on the main screen; there is no separate result screen for the operator to dismiss. Approve and Deny stay visible while the review's details scroll. Settings is reachable from the main screen and is never the main screen. |
| IOS-040 | Each refresh reconciles the queue by request ID. A selection or an open review follows its request ID, not a list position. When a refresh shows that the request under review is gone, decided, or expired, the app leaves the review, says why, and shows the remaining queue; it never leaves an approval screen up for a request that can no longer be approved. While a biometric authorization or a denial dialog is active, a refresh MUST NOT replace or alter the values being decided. If it shows that the request is no longer pending, the app reports that in the dialog, or as soon as the biometric operation ends. |

### 5.2 Shell certificate review

| ID | Requirement |
| --- | --- |
| IOS-019 | The review of a request for an `ssh` host shows, from the values the app will encode and from local policy: the host display name and ID; prominently, the requested SSH login user, which is the account, and every requested source CIDR; the derived principal; the requester's policy label and key fingerprint, or "Unknown requester"; that the certificate grants an interactive login to that account; the validity duration and the wall-clock expiry that approval now would produce; the time remaining on the request; and the reason under the heading "Requester-supplied reason". The login user and the CIDRs are part of the main review, not a technical-details disclosure. Each CIDR is shown in full, the list is never summarized or cut down to a count, and `0.0.0.0/0` is labeled as allowing any source address; the screen MUST NOT describe such a certificate as restricted by source. The screen shows nothing that originates from the broker rather than the signed request. |
| IOS-020 | The app offers no bulk approval: every request is decided by itself, in the single review and from the list alike. When two or more pending requests share a requester, host, account, and item, each is flagged as a possible duplicate. Approve needs no acknowledgment step beyond the biometric authorization. |
| IOS-021 | The app keeps four facts apart and never reports one as another: the certificate was signed; it was written to durable storage; the broker acknowledged the decision; an SSH login or a release happened. The app can observe the first three. It MUST NOT state or imply the fourth: the broker's acknowledgment is not proof that a host accepted the certificate or that a secret was released. A request is complete on the phone when the broker acknowledges its decision. Until then it stays visible with a retry state that keeps the original artifact; a retry sends that artifact again and never signs another certificate or prompts again (IOS-017). The inline feedback after signing gives the certificate expiry and the delivery status, with the serial inspectable. If the broker rejects the upload because the request expired, the app says that the certificate is still cryptographically valid until its expiry and names revocation as the remedy. |
| IOS-022 | All text that originates outside the app is rendered as plain text with a bounded line count. Control characters and bidirectional override characters are replaced with a visible placeholder. Truncated values are expandable to their full content, and stable IDs are inspectable beside display names. A stored denial note is rendered under the same rules wherever the app shows it. |

### 5.3 Vault gate reviews

A request for a `vault` host is a certificate request like any other. It runs the pipeline of section 4 unchanged and is signed by the CA key. Only the review screen differs.

| ID | Requirement |
| --- | --- |
| IOS-023 | The review of a request that names an item is titled **Release 1Password secret**. It shows the vault host's display name and ID, the requester label and fingerprint, the item name, the item ID, and the requester-supplied reason, with Approve and Deny. The item name and ID shown are the values the app will place in the forced command; IOS-015 confirms that the encoded command carries them. The screen does not display item fields or values. The certificate expiry that approval now would produce is labeled **Expires**, and beside or beneath it, in a smaller font, appears exactly: “for cert only. 1P secrets probably remain valid”. The screen MUST NOT present the expiry as a secret expiry or a remaining secret lifetime. The requested login user and every requested source CIDR are shown as IOS-019 requires. The forced command and the principal are inspectable. |
| IOS-024 | The item name comes from the request, where the requester's signed intent covers it. The app verifies that intent under IOS-010, displays the name under IOS-022, and makes no network request to check it: the app never contacts the vault gate. The name the operator approves is bound into the certificate's forced command ([01 section 9.2](01-protocol.md)), and the vault gate refuses the release if the item does not have that name. The review's help text says so. |
| IOS-036 | The review of a request for a vault host that names no item is titled **List 1Password item names**. It shows the vault host's display name and ID, the requester label and fingerprint, and the requester-supplied reason, with Approve and Deny. It states that approval reveals the name of every item in the vault to the requester and releases no value. The requested login user and every requested source CIDR are shown as IOS-019 requires. The forced command, the principal, and the certificate expiry are inspectable. |

### 5.4 Denial

Denying works the same way for shell, item-release, and item-list requests.

| ID | Requirement |
| --- | --- |
| IOS-041 | Tapping Deny opens a dialog; it is not a decision. The dialog holds an optional multi-line text field, a statement that the note is returned to the requesting agent, Cancel, and an explicit button that confirms the denial. Cancel closes the dialog and leaves the request pending and approvable. An empty note is a valid denial. On confirmation the app omits a note that is empty or only whitespace, and otherwise keeps the text exactly as entered, Unicode and line breaks included; it refuses to confirm a note over 4096 UTF-8 bytes. It records the decision and the note in one durable write (IOS-031), uploads them under PRO-029 and PRO-048, and removes the request from the queue when the broker acknowledges. |
| IOS-042 | A confirmed denial is final on the phone: the app never offers Approve for that request again, whatever happens to the upload. When the upload fails, the request stays visible as denied and undelivered, with the recorded note shown and a retry that re-sends the identical decision; the app MUST NOT discard or alter the note. When the request expires or is decided elsewhere while the dialog is open, the dialog says so, offers only to close, and sends nothing. When the broker answers a denial upload with `conflict`, the app shows the state the broker reported and keeps its own record. No failure on the denial path issues a certificate or approves a request. |

## 6. Pairing and enrollment

| ID | Requirement |
| --- | --- |
| IOS-025 | The app scans the pairing QR code with the camera and also accepts a QR image from Photos or Files and a typed URL. It validates the payload under PRO-036, shows the broker origin, and saves it only after the user confirms. It bounds input size before parsing. |
| IOS-026 | After the broker URL is saved and the CA key exists, the app registers under PRO-026 and then shows that the broker holds its registration, with the CA fingerprint to compare. It explains that requests arrive once the operator names that fingerprint for a host in the broker's manifest. It re-reads `GET /v1/phones/me` on each foreground and reports a registration the broker no longer accepts. |
| IOS-027 | The app exports the CA public key through the share sheet as a file holding one line of OpenSSH public-key text, and can display the same text as a QR code. Both show the fingerprint. Export is available with no broker configured. |

## 7. Networking

| ID | Requirement |
| --- | --- |
| IOS-028 | Networking uses an ephemeral `URLSession` with no cache, no cookies, and default TLS evaluation. The session delegate refuses every redirect. Every request is signed with the transport key under PRO-017. The broker is the only origin the app contacts. The app sets no App Transport Security exceptions. Response bodies are bounded before decoding. |
| IOS-029 | The app fetches pending approvals whenever it becomes active, when a notification opens it, on an explicit refresh, and every 5 seconds while the main screen is visible. It needs no push notification to discover work. |

## 8. Notifications

| ID | Requirement |
| --- | --- |
| IOS-030 | Push is optional. When enabled, the app requests alert authorization, registers for remote notifications, and uploads the device token under PRO-027 whenever it changes. It tracks three facts separately: the system notification permission, whether APNs issued a device token, and whether the broker accepted that token (IOS-043). Tapping a notification opens the main screen and fetches from the broker; it never approves or denies. The app defines no notification actions. It uses ordinary alert notifications, not time-sensitive or critical ones. With notification permission denied, the app works by foreground refresh. |

Receiving the device token requires a `UIApplicationDelegateAdaptor`. Sandbox and production APNs environments must match the provisioning profile; `build.sh` checks this.

## 9. Local storage

| ID | Requirement |
| --- | --- |
| IOS-031 | The app keeps its own history: for every request it acted on, the request ID, decision, timestamps, the digest of the policy in force, CA fingerprint, the account and source addresses approved, serial, the signed artifact, delivery status, a denial's code and note, and, for an item release, the item ID and the name shown at approval. Records are written atomically with complete file protection, excluded from backup, and retained until the user deletes them. History distinguishes never signed, signed but not delivered, and delivered, and a denial recorded from a denial delivered. The broker cannot erase it. History never contains secret values. The main screen never shows history (IOS-038). That is a presentation rule: it removes no record and weakens no audit. The records stay inspectable in the app, away from the main screen, because revocation needs the serial (SSH-012). |
| IOS-032 | The only phone policy is the one bundled into the app at build time. The app validates it under PRO-040 at launch and refuses to approve anything when it is invalid. The app has no policy import and no policy editor: it never accepts a policy or a guardrail from the broker API, a file, the share sheet, a QR code, or a settings screen. The operator changes policy by rebuilding and reinstalling the app, which keeps the enclave keys and the history. The policy digest is shown in Settings, in the form `build.sh` prints, with the guardrails in force (IOS-043). |

## 10. Offline exchange

| ID | Requirement |
| --- | --- |
| IOS-033 | The app imports an offline request file under PRO-041, opened from the share sheet or Files or picked in Developer tools (IOS-044), runs the full pipeline of section 4, and exports the signed certificate file through the share sheet. Offline requests appear in history marked as offline and are never uploaded. An offline denial produces no file: the decision and any note stay in history. |

## 11. Logging and accessibility

| ID | Requirement |
| --- | --- |
| IOS-034 | The app logs through `os.Logger`. Log messages MUST NOT contain reasons, denial notes, item names, signatures, request bodies, or device tokens. Request IDs and error categories are permitted. |
| IOS-035 | Every screen supports Dynamic Type and VoiceOver. Approve and Deny have distinct labels and are never adjacent to a destructive default. The queue list, the reviews, the denial dialog, and Settings rows stay compact and readable at every Dynamic Type size, with no status row that expands into a large empty region and no placeholder or debug text. The small-font note of IOS-023 scales with Dynamic Type and remains readable at the default size. |

## 12. Structure

`Rogers` uses SwiftUI with the Observation framework. Views read `@Observable` models; models call actors that own I/O.

| Type | Kind | Responsibility |
| --- | --- | --- |
| `RogersApp` | `App` | Scene, delegate adaptor, dependency wiring |
| `AppModel` | `@Observable`, main actor | Setup state, broker registration state, navigation |
| `QueueModel` | `@Observable`, main actor | Pending approvals, refresh and reconciliation by request ID, selection, duplicate flags |
| `ReviewModel` | `@Observable`, main actor | One request's pipeline state, denial dialog, and decision |
| `SettingsModel` | `@Observable`, main actor | Observed connection, registration, notification, and policy state |
| `BrokerClient` | actor | Signed HTTP calls and bounded decoding |
| `KeyStore` | actor | Key creation, lookup, public export, invalidation detection |
| `EnclaveSigner` | `P256MessageSigner` | One biometric signing operation |
| `HistoryStore` | actor | Decisions, artifacts, delivery status |
| `PolicyStore` | actor | Loads and validates the bundled policy |
| `PushRegistrar` | main actor | Authorization, token registration |

Screens: Setup, Main (the empty state, a single review, or the list), Shell Review, Vault Review, the denial dialog, History, and Settings. There is no result screen.

The review state machine lives in `RogersCore` so that it can be tested without UI:

```mermaid
stateDiagram-v2
    [*] --> Loaded
    Loaded --> Rejected: validation or policy failure
    Loaded --> Reviewing: certificate values resolved
    Reviewing --> Denying: user taps Deny
    Reviewing --> Withdrawn: gone, decided, or expired on refresh
    Denying --> Reviewing: cancel
    Denying --> Withdrawn: expired or decided elsewhere
    Denying --> DenialRecorded: user confirms, decision and note persisted
    DenialRecorded --> DenialDelivered: broker acknowledged
    DenialRecorded --> DenialRecorded: transport retry with same decision
    DenialRecorded --> UploadRejected: broker refused
    Reviewing --> Authorizing: user approves, encoding matches the review
    Authorizing --> Reviewing: biometric cancelled
    Authorizing --> KeyUnavailable: lockout or invalidated key
    Authorizing --> Signed: signature verified and persisted
    Signed --> Delivered: broker acknowledged
    Signed --> UploadRejected: broker refused, artifact still valid
    Signed --> Signed: transport retry with same artifact
    DenialDelivered --> [*]
    Withdrawn --> [*]
    Rejected --> [*]
    Delivered --> [*]
    UploadRejected --> [*]
    KeyUnavailable --> [*]
```

`Delivered` and `DenialDelivered` mean that the broker acknowledged the decision. No state means that a login or a release happened (IOS-021).

## 13. Settings

| ID | Requirement |
| --- | --- |
| IOS-043 | Settings shows real configuration and observed state, never a placeholder. It shows: the complete configured broker HTTPS URL, selectable and copyable; the connection state and the time of the last successful contact, both derived only from actual request outcomes, so that a broker that is merely configured is not shown as connected and a failed check clears a connected state; the system notification permission, whether APNs issued a device token, whether the broker accepted it, and the APNs environment of the signed build, each as a separate fact; the broker registration state of IOS-026; the policy digest and, for each host and requester, the guardrails in force, or a plain statement that the account or the source addresses are unrestricted and each request needs approval; the CA fingerprint and the public-key export of IOS-027; and the app version and build. Checking the connection and enabling notifications are explicit actions there. Settings MUST NOT display a private key, a bearer credential, or the APNs device token. No screen calls a requester verified except on a request whose intent signature the app has verified (IOS-010). |
| IOS-044 | Ordinary screens look like an approval app. Manual request import, raw key text, test setup, and every other developer control live in a Developer tools section of Settings that is collapsed by default. Nothing in Developer tools can sign outside the pipeline of section 4, reveal a private key, or change policy. |
