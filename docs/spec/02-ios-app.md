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
| IOS-002 | `build.sh` is self-contained. It reads the Apple team ID, bundle identifier, signing identity, provisioning profile path, APNs environment, and policy file from environment variables or a git-ignored `build.env`; it contains no author-specific value. It cross-compiles for `arm64` iOS with the installed SDK, assembles `Rogers.app` with `Info.plist`, the embedded provisioning profile, and `policy.json`, signs with `codesign` and the entitlements file, verifies the signature and that the signed entitlements match the profile, and optionally installs with `xcrun devicectl`. It fails with a clear message when any input is missing. |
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
| IOS-005 | The transport key is a separate Secure Enclave key with the attributes above. Neither key is reused for another purpose: the CA key signs certificates only, including those that release a vault item, and the transport key signs HTTP requests only. |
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
    B --> C["Recompute request digest"]
    C --> D["Verify requester intent against policy key"]
    D --> E["Resolve host, account, profile, route, and item rule in local policy"]
    E --> F["Check clock, deadline, pending age"]
    F --> G["Encode draft prefix with fresh nonce and serial"]
    G --> H["Decode draft bytes and render review"]
    H -->|Deny| X["Persist and upload denial"]
    H -->|Approve| I["Re-encode with validity from approval time"]
    I --> J["Decode final bytes and compare with draft"]
    J --> K["Persist attempt record"]
    K --> L["Biometric key use and signature"]
    L --> M["Convert, assemble, verify against CA key"]
    M --> N["Persist signed certificate"]
    N --> O["Upload or export"]
```

| ID | Requirement |
| --- | --- |
| IOS-009 | Intake decodes a bounded, typed request. It rejects oversized input, unknown members, unsupported `v` or `kind`, a leaf key that is not `ssh-ed25519`, anything resembling private-key material, invalid identifiers, and an invalid item name. A rejected request can be denied but not approved. |
| IOS-010 | The app recomputes the request digest and verifies the intent signature against the requester public key in its own policy. If the requester is absent from policy or the signature fails, the review shows the requester as unknown and offers only Deny. The app never trusts a requester label supplied by the broker. |
| IOS-011 | Principals, critical options, extensions, and validity limits come only from phone policy. The request names a host, account, profile, and route; policy maps them to exactly one principal and one option set. An unmapped combination, or a requester not listed for that access entry, is rejected with `policy_rejected`. For an item-release profile the forced command is the profile's `forceCommand` followed by the request's item ID and encoded item name (PRO-044); these are the only request text that ever enters a certificate option. A request that names an item for an ordinary profile, or names none for an item-release profile, is rejected with `policy_rejected`. |
| IOS-012 | The app uses its own clock. It refuses to approve when: its clock differs from `serverTime` by more than `maxClockSkewSeconds`; the current time is at or after `expiresAt`; the request is older than `maxPendingAgeSeconds`; or `expiresAt − createdAt` exceeds `maxRequestLifetimeSeconds`. On approval, `validAfter` is the approval time minus `backdateSeconds`, and `validBefore` is the approval time plus the lesser of the requested validity and the profile's `maxValiditySeconds`. A request that asks for zero validity gets the profile's `validitySeconds`. |
| IOS-013 | The app draws the nonce and serial from the system random generator. It regenerates a serial that is zero or already present in local history for the same CA fingerprint. |
| IOS-014 | Before review, the app encodes a draft certificate prefix, decodes those exact bytes with the strict decoder, and populates the review screen from the decoded values, not from the request. |
| IOS-015 | When the user taps Approve, the app re-encodes the prefix with validity anchored to that instant, decodes the final bytes, and confirms that every field except `validAfter` and `validBefore` equals the reviewed draft. It then freezes the SHA-256 of the final prefix and durably writes an attempt record holding the request ID, request digest, prefix digest, CA fingerprint, and serial, before requesting biometric authorization. |
| IOS-016 | After the enclave signs the frozen prefix, the app converts the signature, assembles the certificate, re-decodes it, and verifies the signature against its own CA public key. A certificate that fails any of these checks is discarded and never uploaded. |
| IOS-017 | The app writes the signed certificate to durable storage before any upload or export. A transport retry sends the stored artifact again. The app MUST NOT sign a second certificate for a request ID that already has a stored signed artifact. An attempt record with no artifact is marked abandoned on next launch, and the request may be reviewed again with a new serial. |
| IOS-018 | Deny records the decision locally, then uploads a denial bound to the request digest. Denial requires no biometric authorization. Policy and validation failures upload the matching denial code so that the requester stops waiting. |

## 5. Review screens

### 5.1 SSH certificate review

| ID | Requirement |
| --- | --- |
| IOS-019 | The SSH review shows, from the decoded draft and local policy: the host display name and ID; the account; the principal; the requester's policy label and key fingerprint, or "Unknown requester"; the profile title; each enabled permission by name; the forced command, if any; the permitted source addresses, or an explicit "any source" warning; the validity duration and the wall-clock expiry that approval now would produce; the time remaining on the request; and the reason under the heading "Requester-supplied reason". Broker-observed data is labeled as a broker claim. |
| IOS-020 | A profile marked `rootEquivalent` requires the user to tick an acknowledgment before Approve is enabled. The app offers no bulk approval. When two or more pending requests share a requester, host, account, profile, and item, each is flagged as a possible duplicate. |
| IOS-021 | After signing, the result screen shows the exact certificate expiry, serial, and delivery status. It states separately whether the certificate was signed and whether the broker accepted it. If the broker rejects the upload because the request expired or was cancelled, the screen says that the certificate is still cryptographically valid until its expiry and names revocation as the remedy. |
| IOS-022 | All text that originates outside the app is rendered as plain text with a bounded line count. Control characters and bidirectional override characters are replaced with a visible placeholder. Truncated values are expandable to their full content, and stable IDs are inspectable beside display names. |

### 5.2 Secret-release review

A request under an item-release profile is a certificate request like any other. It runs the pipeline of section 4 unchanged and is signed by the CA key. Only the review screen differs.

| ID | Requirement |
| --- | --- |
| IOS-023 | The review of an item-release request is titled **Release 1Password secret**. It shows the vault host's display name and ID, the requester label and fingerprint, the item name, the item ID, and the requester-supplied reason, with Approve and Deny. The item name and ID are read from the forced command of the decoded draft (IOS-014). The screen does not display item fields or values. The certificate expiry that approval now would produce is labeled **Expires**, and beside or beneath it, in a smaller font, appears exactly: “for cert only. 1P secrets probably remain valid”. The screen MUST NOT present the expiry as a secret expiry or a remaining secret lifetime. The forced command, principal, and permitted source addresses are inspectable. |
| IOS-024 | The item name comes from the request, where the requester's signed intent covers it. The app verifies that intent under IOS-010, displays the name under IOS-022, and makes no network request to check it: the app never contacts the vault gate. The name the operator approves is bound into the certificate's forced command ([01 section 9.2](01-protocol.md)), and the vault gate refuses the release if the item does not have that name. The review's help text says so. |

## 6. Pairing and enrollment

| ID | Requirement |
| --- | --- |
| IOS-025 | The app scans the pairing QR code with the camera and also accepts a QR image from Photos or Files and a typed URL. It validates the payload under PRO-036, shows the broker origin, and saves it only after the user confirms. It bounds input size before parsing. |
| IOS-026 | After the broker URL is saved and the CA key exists, the app registers under PRO-026 and then shows the broker's reported state and scopes. While no scope is granted it shows "Waiting for operator to grant access" with the CA fingerprint to compare. It re-reads `GET /v1/phones/me` on each foreground. |
| IOS-027 | The app exports the enrollment bundle of PRO-037 through the share sheet and can display the CA public key as a QR code. Both show the fingerprint. Export is available with no broker configured. |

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
| IOS-031 | The app keeps its own history: for every request it acted on, the request ID, kind, request digest, decision, timestamps, the policy version in force, CA fingerprint, serial, the signed artifact, delivery status, and, for an item release, the item ID and the name shown at approval. Records are written atomically with complete file protection, excluded from backup, and retained until the user deletes them. History distinguishes never signed, signed but not delivered, and delivered. The broker cannot erase it. History never contains secret values. |
| IOS-032 | The app starts with the bundled policy. It can import a policy file through the share sheet or Files. Import validates the file under PRO-040, requires `policyVersion` to be strictly greater than the active version, shows the new digest and a summary of added and removed requesters, hosts, profiles, and vault hosts, and requires a biometric confirmation before activation. The app never accepts a policy from the broker API. The active policy version and digest are shown in Settings and sent at registration. |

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
| `AppModel` | `@Observable`, main actor | Setup state, broker enrollment state, navigation |
| `QueueModel` | `@Observable`, main actor | Pending approvals, refresh, duplicate flags |
| `ReviewModel` | `@Observable`, main actor | One request's pipeline state and decision |
| `BrokerClient` | actor | Signed HTTP calls and bounded decoding |
| `KeyStore` | actor | Key creation, lookup, public export, invalidation detection |
| `EnclaveSigner` | `P256MessageSigner` | One biometric signing operation |
| `HistoryStore` | actor | Attempt records, artifacts, delivery status |
| `PolicyStore` | actor | Bundled and imported policy, version checks |
| `PushRegistrar` | main actor | Authorization, token registration |

Screens: Setup, Queue, SSH Review, Secret Review, Result, History, Settings, and Policy Import.

The review state machine lives in `RogersCore` so that it can be tested without UI:

```mermaid
stateDiagram-v2
    [*] --> Loaded
    Loaded --> Rejected: validation or policy failure
    Loaded --> Reviewing: draft decoded
    Reviewing --> Denied: user denies
    Reviewing --> Authorizing: user approves, attempt persisted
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
