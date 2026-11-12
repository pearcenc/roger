# 02 iOS app

The Rogers app is the certificate authority and the approval surface. It holds the signing keys in the Secure Enclave, validates each request against its own policy, constructs the certificate, shows the operator exactly what will be signed, and signs after a biometric authorization. Formats are defined in [01 Protocol](01-protocol.md).

## 1. Package and build

```text
Package.swift
Sources/RogersCore/        wire codec, certificate encoder and decoder, policy, request validation,
                           canonical messages, approval state machine, history model
Sources/Rogers/            SwiftUI views, Secure Enclave signers, networking, notifications, storage
Tests/RogersCoreTests/     Swift Testing suites; run on macOS
Resources/Info.plist
Resources/Rogers.entitlements
Resources/policy.json      bundled phone policy, supplied by the operator at build time
build.sh                   build, bundle, sign, install
fixtures/                  public test vectors; never a real CA private key
```

| ID | Requirement |
| --- | --- |
| IOS-001 | The app is a SwiftPM package with a library target `RogersCore` and an executable target `Rogers`. There is no Xcode project and no use of `xcodebuild`. `RogersCore` imports only Foundation and CryptoKit, uses CryptoKit only for SHA-256 and signature verification, and performs no key generation, private-key signing, UI, networking, or keychain access. Signing reaches `RogersCore` through an injected protocol so that all core tests run on macOS with a software signer. |
| IOS-002 | `build.sh` is self-contained. It reads the Apple team ID, bundle identifier, signing identity, provisioning profile path, APNs environment, and policy file from environment variables or a git-ignored `build.env`; it contains no author-specific value. It cross-compiles for `arm64` iOS with the installed SDK, assembles `Rogers.app` with `Info.plist`, the embedded provisioning profile, and `policy.json`, signs with `codesign` and the entitlements file, verifies the signature and that the signed entitlements match the profile, prints the digest of the bundled policy, and optionally installs with `xcrun devicectl`. It fails with a clear message when any input is missing. |
| IOS-003 | The package uses the Swift 6 language mode with complete concurrency checking. The minimum deployment target is iOS 18.0. The app targets iPhone only. |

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
    C --> D["Resolve host, account, requester, and item rule in local policy"]
    D --> E["Check clock and deadline"]
    E --> F["Render review from the resolved certificate values"]
    F -->|Deny| X["Persist and upload denial"]
    F -->|Approve| G["Encode prefix: fresh nonce and serial, validity from approval time"]
    G --> H["Decode those bytes and compare with the reviewed values"]
    H --> I["Biometric key use and signature"]
    I --> J["Convert, assemble, verify against CA key"]
    J --> K["Persist signed certificate"]
    K --> L["Upload or export"]
```

| ID | Requirement |
| --- | --- |
| IOS-009 | Intake decodes a bounded, typed request. It rejects oversized input, unknown members, unsupported `v`, a leaf key that is not `ssh-ed25519`, anything resembling private-key material, invalid identifiers, and an invalid item name. A rejected request can be denied but not approved. |
| IOS-010 | The app rebuilds the intent message from the typed fields and verifies the intent signature against the requester public key in its own policy. If the requester is absent from policy or the signature fails, the review shows the requester as unknown and offers only Deny. The app never trusts a requester label, key, or fingerprint supplied by the broker. |
| IOS-011 | The principal and source addresses come only from phone policy, and the remaining certificate contents come only from the fixed shape for the host's `kind` ([04 section 2](04-ssh-policy-and-hosts.md)). The request names a host and an account; policy maps them, for the verified requester, to exactly one principal and one source-address list. An unmapped host or account, or a requester not listed for that access entry, is rejected with `policy_rejected`. For a vault host the forced command is built under PRO-044; the item ID and encoded item name are the only request text that ever enters a certificate. A request that names an item for an `ssh` host is rejected with `policy_rejected`. |
| IOS-012 | The app uses its own clock and the constants of [01 section 11](01-protocol.md). It refuses to approve when: online, its clock differs from `serverTime` by more than 90 seconds; the current time is at or after `expiresAt`; `createdAt` is more than 90 seconds in the future; or `expiresAt − createdAt` is outside 30 to 300 seconds. On approval, `validAfter` is the approval time minus 60 seconds, and `validBefore` is the approval time plus 300 seconds for an `ssh` host or 60 seconds for a `vault` host. A request cannot ask for a different validity. |
| IOS-013 | The app draws the nonce and serial from the system random generator and regenerates a serial that is zero. |
| IOS-014 | The review screen is populated from the certificate values the app has resolved from its own policy and the fixed shape: the values it will encode. It is never populated from display text in the request or from the broker. |
| IOS-015 | When the user taps Approve, the app encodes the certificate prefix once, with validity anchored to that instant, decodes those exact bytes with the strict decoder, and confirms that every decoded field equals the value the review showed and that the validity window has the reviewed duration. Any difference aborts without a biometric prompt. Only then does it request biometric authorization for those bytes. |
| IOS-016 | After the enclave signs the prefix, the app converts the signature, assembles the certificate, and verifies the signature against its own CA public key. A certificate that fails is discarded and never uploaded or exported. |
| IOS-017 | The app writes the signed certificate to durable storage before any upload or export. A transport retry sends the stored artifact again. The app MUST NOT sign a second certificate for a request ID that already has a stored signed artifact. A cancelled or failed biometric prompt stores nothing, and the request may be approved again. |
| IOS-018 | Deny records the decision locally, then uploads a denial. Denial requires no biometric authorization. Policy and validation failures upload the matching denial code so that the requester stops waiting. |

## 5. Review screens

### 5.1 Shell certificate review

| ID | Requirement |
| --- | --- |
| IOS-019 | The review of a request for an `ssh` host shows, from the resolved certificate values and local policy: the host display name and ID; the account; the principal; the requester's policy label and key fingerprint, or "Unknown requester"; that the certificate grants an interactive login to that account; the permitted source addresses; the validity duration and the wall-clock expiry that approval now would produce; the time remaining on the request; and the reason under the heading "Requester-supplied reason". The screen shows nothing that originates from the broker rather than the signed request. |
| IOS-020 | The app offers no bulk approval. When two or more pending requests share a requester, host, account, and item, each is flagged as a possible duplicate. Approve needs no acknowledgment step beyond the biometric authorization. |
| IOS-021 | After signing, the result screen shows the exact certificate expiry, serial, and delivery status. It states separately whether the certificate was signed and whether the broker accepted it. If the broker rejects the upload because the request expired, the screen says that the certificate is still cryptographically valid until its expiry and names revocation as the remedy. |
| IOS-022 | All text that originates outside the app is rendered as plain text with a bounded line count. Control characters and bidirectional override characters are replaced with a visible placeholder. Truncated values are expandable to their full content, and stable IDs are inspectable beside display names. |

### 5.2 Vault gate reviews

A request for a `vault` host is a certificate request like any other. It runs the pipeline of section 4 unchanged and is signed by the CA key. Only the review screen differs.

| ID | Requirement |
| --- | --- |
| IOS-023 | The review of a request that names an item is titled **Release 1Password secret**. It shows the vault host's display name and ID, the requester label and fingerprint, the item name, the item ID, and the requester-supplied reason, with Approve and Deny. The item name and ID shown are the values the app will place in the forced command; IOS-015 confirms that the encoded command carries them. The screen does not display item fields or values. The certificate expiry that approval now would produce is labeled **Expires**, and beside or beneath it, in a smaller font, appears exactly: “for cert only. 1P secrets probably remain valid”. The screen MUST NOT present the expiry as a secret expiry or a remaining secret lifetime. The forced command, principal, and permitted source addresses are inspectable. |
| IOS-024 | The item name comes from the request, where the requester's signed intent covers it. The app verifies that intent under IOS-010, displays the name under IOS-022, and makes no network request to check it: the app never contacts the vault gate. The name the operator approves is bound into the certificate's forced command ([01 section 9.2](01-protocol.md)), and the vault gate refuses the release if the item does not have that name. The review's help text says so. |
| IOS-036 | The review of a request for a vault host that names no item is titled **List 1Password item names**. It shows the vault host's display name and ID, the requester label and fingerprint, and the requester-supplied reason, with Approve and Deny. It states that approval reveals the name of every item in the vault to the requester and releases no value. The forced command, principal, permitted source addresses, and certificate expiry are inspectable. |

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
| IOS-029 | The app fetches pending approvals whenever it becomes active, on pull-to-refresh, and every 5 seconds while the queue screen is visible. It needs no push notification to discover work. |

## 8. Notifications

| ID | Requirement |
| --- | --- |
| IOS-030 | Push is optional. When enabled, the app requests alert authorization, registers for remote notifications, and uploads the device token under PRO-027 whenever it changes. Tapping a notification opens the queue and fetches from the broker; it never approves or denies. The app defines no notification actions. It uses ordinary alert notifications, not time-sensitive or critical ones. With notification permission denied, the app works by foreground refresh. |

Receiving the device token requires a `UIApplicationDelegateAdaptor`. Sandbox and production APNs environments must match the provisioning profile; `build.sh` checks this.

## 9. Local storage

| ID | Requirement |
| --- | --- |
| IOS-031 | The app keeps its own history: for every request it acted on, the request ID, decision, timestamps, the digest of the policy in force, CA fingerprint, serial, the signed artifact, delivery status, and, for an item release, the item ID and the name shown at approval. Records are written atomically with complete file protection, excluded from backup, and retained until the user deletes them. History distinguishes never signed, signed but not delivered, and delivered. The broker cannot erase it. History never contains secret values. |
| IOS-032 | The only phone policy is the one bundled into the app at build time. The app validates it under PRO-040 at launch and refuses to approve anything when it is invalid. The app has no policy import: it never accepts a policy from the broker API, a file, the share sheet, or a QR code. The operator changes policy by rebuilding and reinstalling the app, which keeps the enclave keys and the history. The policy digest is shown in Settings, in the form `build.sh` prints. |

## 10. Offline exchange

| ID | Requirement |
| --- | --- |
| IOS-033 | The app imports an offline request file under PRO-041 through the share sheet or Files, runs the full pipeline of section 4, and exports the signed certificate file through the share sheet. Offline requests appear in history marked as offline and are never uploaded. |

## 11. Logging and accessibility

| ID | Requirement |
| --- | --- |
| IOS-034 | The app logs through `os.Logger`. Log messages MUST NOT contain reasons, item names, signatures, request bodies, or device tokens. Request IDs and error categories are permitted. |
| IOS-035 | Every screen supports Dynamic Type and VoiceOver. Approve and Deny have distinct labels and are never adjacent to a destructive default. The small-font note of IOS-023 scales with Dynamic Type and remains readable at the default size. |

## 12. Structure

`Rogers` uses SwiftUI with the Observation framework. Views read `@Observable` models; models call actors that own I/O.

| Type | Kind | Responsibility |
| --- | --- | --- |
| `RogersApp` | `App` | Scene, delegate adaptor, dependency wiring |
| `AppModel` | `@Observable`, main actor | Setup state, broker registration state, navigation |
| `QueueModel` | `@Observable`, main actor | Pending approvals, refresh, duplicate flags |
| `ReviewModel` | `@Observable`, main actor | One request's pipeline state and decision |
| `BrokerClient` | actor | Signed HTTP calls and bounded decoding |
| `KeyStore` | actor | Key creation, lookup, public export, invalidation detection |
| `EnclaveSigner` | `P256MessageSigner` | One biometric signing operation |
| `HistoryStore` | actor | Decisions, artifacts, delivery status |
| `PolicyStore` | actor | Loads and validates the bundled policy |
| `PushRegistrar` | main actor | Authorization, token registration |

Screens: Setup, Queue, Shell Review, Vault Review, Result, History, and Settings.

The review state machine lives in `RogersCore` so that it can be tested without UI:

```mermaid
stateDiagram-v2
    [*] --> Loaded
    Loaded --> Rejected: validation or policy failure
    Loaded --> Reviewing: certificate values resolved
    Reviewing --> Denied: user denies
    Reviewing --> Authorizing: user approves, encoding matches the review
    Authorizing --> Reviewing: biometric cancelled
    Authorizing --> KeyUnavailable: lockout or invalidated key
    Authorizing --> Signed: signature verified and persisted
    Signed --> Delivered: broker accepted
    Signed --> UploadRejected: broker refused, artifact still valid
    Signed --> Signed: transport retry with same artifact
    Denied --> [*]
    Rejected --> [*]
    Delivered --> [*]
    UploadRejected --> [*]
    KeyUnavailable --> [*]
```
