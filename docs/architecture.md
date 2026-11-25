# Roger architecture

This document shows how the parts of Roger fit together: the components, who trusts whom, where each piece runs, and how each flow proceeds. The diagrams use Mermaid. The normative detail is in the [specification](spec/00-overview.md); where a diagram and a requirement disagree, the requirement governs.

## 1. System context

```mermaid
flowchart LR
    subgraph phone ["iPhone"]
        APP["Roger app"]
        SE["Secure Enclave: CA key, transport key, token key"]
        CORE["1Password SDK core, WebAssembly, in an interpreter"]
        APP --- SE
        APP --> CORE
    end
    subgraph agenthost ["Requester machine"]
        AGENT["Agent"]
        MINT["roger CLI"]
        AGENT --> MINT
    end
    subgraph brokerhost ["Broker host"]
        PROXY["HTTPS reverse proxy, e.g. Tailscale Serve"]
        BROKER["roger-broker"]
        DB[("State database")]
        STREAM["Service stdout: JSON Lines"]
        CONSUMER["System logger and operator processing"]
        PROXY --> BROKER
        BROKER --- DB
        BROKER --> STREAM
        STREAM -->|"JSON Lines on stdout"| CONSUMER
    end
    TARGET["Target host: sshd"]
    APNS["Apple Push Notification service"]
    ONEP["1Password service (optional)"]
    OPERATOR(["Operator"])

    MINT -->|"signed HTTPS"| PROXY
    APP -->|"signed HTTPS"| PROXY
    BROKER -->|"wake-up hint"| APNS
    APNS -.-> APP
    MINT -->|"ssh with leaf key and certificate"| TARGET
    CORE -->|"HTTPS, during an approved read only"| ONEP
    OPERATOR -->|"types broker URL, enrolls requesters, reviews and approves"| APP
    OPERATOR -->|"deploys CA trust and principals"| TARGET
    OPERATOR -->|"edits configuration, administers phones"| BROKER
```

The phone always initiates its connections: to the broker, and, during an approved read, to 1Password. Nothing connects inbound to the phone. No other component holds a 1Password credential or contacts 1Password, and a released item reaches the requester through the broker as a sealed result that only the requester can open.

Every approval request travels through the broker's authenticated HTTPS API. There is no offline or file exchange for any kind of request. A fresh broker accepts its first phone automatically, and a requester proposes itself with `roger register` and waits for the operator to approve it on the phone.

Request bodies expose item IDs and names to the broker. When the operator enables discovery and publishes from the phone, the broker additionally retains an item metadata catalog, without secret values ([7.11](#711-metadata-catalog-publication)).

## 2. Trust boundaries

| Component | Holds | If compromised, an attacker can | Cannot |
| --- | --- | --- | --- |
| Phone app and enclave | CA key, transport key, bundled policy, locally approved requester keys and host grants, history; where secret release is configured, the 1Password token encrypted to its token key, and the 1Password core with authenticated clients cached in memory per vault entry/token generation | Misrepresent a request to the operator and obtain signatures the operator did not intend; bypass the app's read gate and use any cached authenticated client; read every item in the vault whenever the token is unwrapped; take the token, which then reads the vault without the phone | Extract private keys; unwrap the token without the operator's biometrics |
| Broker | Queue, phone public keys, requester enrollments and their host grants, the default phone route, artifacts, sealed results until their deadline, denial notes, APNs key; where discovery is enabled, the last published item metadata catalog; signed AWS profile proposals and their decisions; pending AWS credential requests, with their sealed results until the deadline | Lie about inventory; drop or delay requests; propose a requester enrollment, which the operator must still approve on the phone; point `roger` at another address, which then fails host-key checking because `roger` looks keys up by host ID; withhold a sealed result, or replace it with one of its own making, so that a requester receives fabricated values; fabricate a denial code or note; disclose a published metadata catalog | Sign an SSH certificate; forge or alter a requester's intent, including the account and source addresses it names; create requester trust on the phone; add fields to a certificate the phone builds; open a sealed result; read the vault; change the item name the operator sees |
| Requester machine | Identity key, ephemeral leaf keys and recipient keys, released items | Request access as that requester, for any account and source addresses that the phone's guardrails do not refuse; reuse a valid certificate until expiry; ask for an item under a false name; keep and reuse a released value; read a published metadata catalog for a vault entry it is granted | Approve its own request or its own enrollment; hide the account or source addresses from the review; obtain an item whose real name the operator did not approve; read an item's values without an approval |
| 1Password service | The vault and the service account | Refuse or delay a read; whatever a compromise of 1Password itself allows, which Roger does not limit | Sign an SSH certificate; approve a request; reach vaults the token cannot |
| App build path, including the pinned 1Password core and the WebAssembly interpreter | The code that runs on the phone | Everything the phone app can do | Nothing here limits it; the core is pinned by digest and the interpreter by exact version, and both need the same protection as the app's own source |
| Target host | CA public keys, principals, KRL | Whatever its own accounts allow | Affect other hosts, given host-qualified principals |
| Configuration deployment path | Ability to change `sshd` trust | Bypass the CA entirely | Nothing here limits it; protect this path independently |
| Audit consumer | JSON Lines emitted on service stdout | Read audit metadata | Read keys, database, or tokens |
| APNs | Opaque request IDs | Delay or drop wake-ups | Approve anything |

These consequences shape the design:

- The phone constructs certificates from the verified request, its own policy, and one fixed shape, so a compromised broker cannot hide a field or widen a permission.
- Requests carry a requester-signed intent that the phone verifies against keys it trusts locally: those bundled in its policy and those the operator approved on the phone. A compromised broker therefore cannot attribute a request to a known machine or change what it asks for. The account and the source addresses are inside that intent and in full view on the review. The broker adds nothing to what the phone reviews.
- Requester trust is created on the phone and nowhere else. The broker relays a requester's self-signed proposal and stores the phone's decision, but its own record only lets a requester discover hosts and create requests. Broker configuration cannot pre-authorize an identity, and an enrollment grant authorizes asking, never a login.
- Routing is not authority. The first paired phone is the default route for hosts that name no CA fingerprint, and an explicit fingerprint overrides it. Neither grants phone policy, requester trust, or SSH host trust.
- Secret release puts the 1Password token on the phone, under a key that needs the operator's biometrics, and seals every result to the requester. The broker can neither release an item, nor read one, nor relabel one. The phone holds plaintext while signing in and reading, and its cached SDK clients hold session keys between approvals. The normal app requires a fresh biometric enclave-key operation before every read, including cached reads. The SDK does not enforce that gate: a compromised running app can use a cached client without another token unwrap. A token that leaves the phone also reads the vault without it.

## 3. Key inventory

```mermaid
classDiagram
    class CAKey {
        P-256 in Secure Enclave
        biometryCurrentSet
        signs OpenSSH user certificates only
    }
    class TransportKey {
        P-256 in Secure Enclave
        no biometric requirement
        signs HTTP requests
    }
    class RequesterIdentityKey {
        Ed25519 in a private file
        signs HTTP requests and intents
    }
    class LeafKey {
        Ed25519, ephemeral
        authenticates to sshd
    }
    class TokenKey {
        P-256 in Secure Enclave, one per enrolled token generation
        biometryCurrentSet
        decrypts its token on a client cache miss
        signs a local read-authorization challenge
    }
    class ServiceAccountToken {
        1Password credential for one vault
        at rest only as ciphertext under the token key
    }
    class AuthenticatedClient {
        SDK client ID and session keys in Wasm memory
        scoped to vault entry and token generation
        retained until app close or invalidation
    }
    class RecipientKey {
        X25519, ephemeral, in memory only
        opens one sealed result
    }
    class RecoveryAccess {
        protected operator key or console
        independent of Roger approvals
    }
    class APNsProviderKey {
        P-256 from the operator Apple account
        authenticates to APNs only
    }
    Phone *-- CAKey
    Phone *-- TransportKey
    Phone *-- TokenKey
    Phone *-- ServiceAccountToken
    Phone *-- AuthenticatedClient
    Requester *-- RecipientKey
    TokenKey ..> ServiceAccountToken : decrypts on a client cache miss
    TokenKey ..> AuthenticatedClient : fresh local key operation before each read
    Phone ..> RecipientKey : seals to public half
    Requester *-- RequesterIdentityKey
    Requester *-- LeafKey
    Operator *-- RecoveryAccess
    Broker *-- APNsProviderKey
    CAKey ..> LeafKey : certifies public half
    TargetHost ..> CAKey : trusts public half
    TargetHost ..> RecoveryAccess : independent administrative access
    Broker ..> TransportKey : enrolls public half
    Broker ..> RequesterIdentityKey : stores proposed public half and the phone decision
    Phone ..> RequesterIdentityKey : trusts bundled or locally approved public half
```

The broker holds no key that can sign an SSH certificate or open a sealed result. It and the phone each keep their own copy of a requester's public key, and the phone's copy is the one that authority rests on. The CA key takes no part in secret release. A token-key signature is a local biometric authorization check bound to the vault operation and a fresh nonce; its bytes never leave the phone. Token decryption is needed only for a client cache miss. Neither that local signature nor the CA authenticates a sealed result to the requester, so a sealed result still carries no proof of its sender.

## 4. Components

### 4.1 iOS app

[Local AWS key staging](spec/09-aws-local-keys.md) separates pure certificate
encoding in RogerCore, generation orchestration in AWSAuth, and enclave/Keychain,
protected storage and Settings adapters in the iOS app. Staged generations have
no remote enrollment or credential-release authority.

AWSAuth also owns a provider-independent durable enrollment state machine. It
binds attempts to the accepted origin/profile revision and exact generation,
persists progress before remote mutation, requires anchor fingerprint readback
and authentication verification, and fails into an explicit uncertain state.
The configured anchor represents one current CA bundle; updating it replaces the
prior CA rather than adding another key.
RogerCore stores only public progress. The iOS app connects an ephemeral
SSO/bootstrap adapter and exact-anchor management adapter to this engine; live
AWS mutation requires explicit operator action. Physical-phone readback
confirmed CA replacement and disablement after a local verification failure.
A subsequent explicit reconciliation enabled the matching anchor and verified
remote authentication.

AWS integration provides local Settings profile acceptance, separate requester
grants, protected local storage, signed CLI proposal export/phone paste,
authenticated broker proposal delivery, explicit key enrollment, isolated AWS
credential-request routing, phone review, fresh Roles Anywhere issuance and
request-bound encrypted CLI consumption. Release decisions persist ciphertext
only and retry without another provider call.
AWS setup derives the selected profile's status and next step from local trust
and the protected generation archive. Advanced recovery shows retained
generations and conflicts. Enrollment persists a fixed failure category with
the resulting generation state so a relaunch can distinguish authorization
failure from a possible anchor change.

The separate `AWSAuth` module and an iOS AuthenticationServices adapter provide
an explicit [SSO compatibility check](spec/08-aws-sso-check.md) for accepted
profiles. AWSAuth owns transient OIDC state and provider networking; RogerCore
supplies only generic strict-JSON validation. The broker receives no OIDC material.
Phone callback/token exchange and browser cancellation have been observed;
which factor satisfied the IdP policy remains unverified. The [AWS contracts](spec/07-aws-intent.md)
describe the implemented boundary; feature #0012 tracks the remaining integration.

The implemented app uses `AppModel` and SwiftUI views for queue, review and
Settings behavior. Notification setup uses `AppModel`, `PushDelegate` and the
token-free `RogerCore.PushSetup` state. `TokenStore`, `TokenReadAccess` and
`OnePasswordVaultReader` now implement enrollment, custody and the biometric SDK
adapter. The secret approval pipeline calls that adapter through `ApprovalVaultReader`,
with `SecretReview` for local validation and `SecretLedger` for encrypted retries. `QueueModel`, `ReviewModel`, `SettingsModel`
and `PolicyStore` remain proposed separations, not current source types.

```mermaid
flowchart TB
    subgraph app ["Roger executable target"]
        VIEWS["SwiftUI queue, reviews, Settings, token paste and QR scanner"]
        MODEL["AppModel"]
        CLIENT["BrokerClient actor"]
        KEYS["KeyStore actor and EnclaveSigner"]
        HIST["HistoryStore actor"]
        PUSH["PushDelegate and notification setup"]
        TOKENS["TokenStore actor: enrollment, replacement, forgetting, policy cleanup"]
        ACCESS["TokenReadAccess: fresh biometric key signature, optional token decrypt"]
        READER["OnePasswordVaultReader: SDK response to typed snapshots"]
        VIEWS --> MODEL
        MODEL --> CLIENT
        MODEL --> KEYS
        MODEL --> HIST
        MODEL --> PUSH
        MODEL --> TOKENS
        MODEL -. constructs .-> READER
        READER --> TOKENS
        TOKENS --> ACCESS
    end
    KC["Device-only Keychain: encrypted token records and enclave key references"]
    TOKENS --> KC
    ACCESS --> KC
    subgraph opcore ["OnePasswordCore: Foundation, WasmKit; CryptoKit for module digest, Security for random bytes"]
        WORKER["SDKWorker: lazy app-lifetime thread"]
        COORD["SDKReadCoordinator: clients per entry and token generation"]
        HOST["SDKInstance: restricted imports and core calls"]
        HTTP["CoreHTTP: ephemeral HTTPS, host allowlist, no redirects, bounded responses"]
        KERNEL["ExtismKernel: bounded host memory"]
        WASM["Bundled 1Password SDK core, verified by digest"]
        WORKER --> COORD
        COORD --> HOST
        HOST --> HTTP
        HOST --> KERNEL
        HOST --> WASM
    end
    TOKENS --> WORKER
    COORD -. authorization before every read .-> ACCESS
    subgraph core ["RogerCore: Foundation and CryptoKit"]
        CERT["Wire codec, messages, certificate validation and encoding"]
        POLICY["PhonePolicy, requester trust and guardrails"]
        LEDGER["CertificateReview and ApprovalLedger"]
        SIGNER["P256MessageSigner protocol"]
        SNAP["VaultItem and VaultItemOverview: strict SDK decoding"]
        PROJ["SecretProjection: identity/name checks, allowlist, 32 KiB bound"]
        VREAD["VaultReading protocol"]
        ENROLL["Token syntax and one-use replacement authorization"]
    end
    MODEL --> LEDGER
    LEDGER --> CERT
    LEDGER --> POLICY
    LEDGER --> SIGNER
    KEYS -. implements .-> SIGNER
    TOKENS --> ENROLL
    READER -. implements .-> VREAD
    READER --> SNAP
    PROJ --> SNAP
    SEAL["SealedSecret: native PRO-050 HPKE helper"]
    TARGET["SecretReview / SecretLedger: review, read and durable encrypted delivery"]
    TARGET -. calls .-> VREAD
    TARGET -. projects .-> PROJ
    TARGET -. seals .-> SEAL
```

`RogerCore` never imports `OnePasswordCore` and never sees a token. Its
`VaultReading` seam, typed projection and read/seal ledger are implemented. `OnePasswordVaultReader`
strictly decodes SDK output into snapshots. Raw SDK errors are reduced to
categories, and no view or history receives token or item values.

The worker loads the pinned Wasm instance lazily and keeps it resident until app
close. All reads run serially. The coordinator caches an authenticated client per
vault entry and token generation. Each invocation first runs `TokenReadAccess`
with a new `LAContext`, biometric reuse duration zero, no passcode fallback and an
actual enclave-key signature. A warm read never unwraps the service-account
token. A cold read decrypts it under that read's authorization and passes it to
`init_client`, dropping the app's plaintext reference when sign-in returns.

Token replacement, forgetting, policy removal or biometric-key invalidation
evicts the relevant client. An SDK authentication failure also evicts it and
returns an error; it never silently signs in or repeats the invocation. A network
failure may retain the client, but a retry still needs fresh biometric approval.
A failed client cleanup or unusable interpreter prevents further reads until app
restart. Host imports and HTTP enforce the read deadline, and interpreter fuel
bounds computation. The pinned WasmKit epoch-interruption revision also checks
function entries and loop headers: an independent watchdog polls the continuous
clock every 10 ms and advances the runtime epoch at the read's 60-second deadline.
An interrupted export makes the interpreter unusable until restart; cleanup has
an independent one-second limit. This is cooperative interruption, subject to
timer scheduling and the next checkpoint, rather than a real-time OS guarantee.
Failed SDK responses map only their own call's HTTP status to fixed categories;
unknown errors remain `other`, and item-only 404 handling cannot finalize a list
or sign-in failure. Open validation and hardening work is tracked in `issues/`.

The effective policy is the bundled policy plus the requester keys and host grants that the operator approved on the phone. That local trust is stored per broker origin, survives relaunch and app updates, and cannot overwrite a bundled identity, introduce a host, or change the certificate shape. `AppModel` and `PushDelegate` set up notifications as part of pairing; a failure there leaves the phone registered and polling.

### 4.2 Broker and roger

The diagram follows the current source packages and their direct imports.
Configuration, authentication, storage, routing, pairing, request handling and
audit emission currently live together in `internal/broker`.

```mermaid
flowchart TB
    subgraph cmds ["cmd"]
        BMAIN["roger-broker"]
        MMAIN["roger"]
    end
    subgraph internal ["internal"]
        BROKER["broker: configuration, auth, SQLite, routes, pairing, requests, audit"]
        APNSP["apns: provider client"]
        API["api"]
        INT["intents"]
        WIREG["wire"]
        SSHC["sshcert"]
        MCLI["rogercli"]
        SEALED["sealed: requester-side HPKE"]
    end
    BMAIN --> BROKER
    MMAIN --> MCLI
    BROKER --> APNSP
    BROKER --> API
    BROKER --> INT
    BROKER --> WIREG
    BROKER --> SSHC
    MCLI --> API
    MCLI --> INT
    MCLI --> WIREG
    MCLI --> SEALED
    INT --> API
    INT --> WIREG
    SEALED --> WIREG
```

`wire`, `sshcert`, `api` and `apns` import no other Roger package. `intents`
validates a typed request and builds its canonical intent message for both the
broker and `roger`. The CLI checks certificate responses and keeps pending and
issued SSH access in private requester runtime state so later invocations can
finish or reuse the exact approved scope. It does not directly import `sshcert`.
No Go package talks to 1Password.

The broker loads its one JSON configuration and validates the embedded `hosts`
array. There is no separate hosts file or requester file: phone-approved
requester enrollments live in SQLite. The same package owns automatic first
registration and the setup windows that `roger-broker pair` opens for later
phones.

[03 section 1](spec/03-broker.md#1-layout) lists the current packages.
`sealed` uses native Go HPKE for requester-side cryptography and shared fixtures;
the broker does not import it. `internal/version` supplies the release version
embedded in both Go binaries and used by app packaging.

## 5. Deployment

```mermaid
flowchart LR
    subgraph overlay ["Operator network, e.g. a tailnet"]
        subgraph bh ["Broker host, dedicated service account"]
            TS["tailscale serve: HTTPS :443"]
            RB["roger-broker: HTTP 127.0.0.1:8443"]
            ST[("stateDir 0700")]
            CF["One configuration file: broker settings and the hosts array"]
            AS["JSON Lines on stdout to system logger"]
            TS --> RB
            RB --- ST
            RB --- CF
            RB --> AS
        end
        subgraph ah ["Agent host, agent account"]
            MI["roger and identity key"]
        end
        subgraph th ["Target host"]
            SD["sshd with TrustedUserCAKeys, AuthorizedPrincipalsFile, RevokedKeys"]
        end
        PH["iPhone with Roger, and an enrolled 1Password token (optional)"]
    end
    PH --> TS
    MI --> TS
    MI --> SD
    RB --> EXT["APNs host for the token's environment"]
    PH --> OPX["1Password, hosts under 1password.com, .ca, .eu"]
```

The broker and the agent run under different OS accounts. On a shared development machine they do not, and the isolation the design assumes is absent.

The broker reads its one configuration file at startup. A change takes effect on restart, and pending requests, phone registrations, and requester enrollments survive it because they live in the state database.

Secret release adds no machine. The 1Password token is on the phone, and the phone reaches 1Password over whatever network it has; that connection does not pass through the operator's overlay network or the broker. The phone still needs the overlay to fetch the request and to upload the sealed result.

## 6. Domain model

```mermaid
classDiagram
    class Request {
        requestId
        requesterId
        createdAt
        expiresAt
        reason
        leafPublicKey
        hostId
        account
        sourceAddresses
        durationSeconds
        recipientKey
        itemId
        itemName
        intentSignature
        state
        denialCode
        denialReason
    }
    class Certificate {
        serial
        keyId
        principal
        validAfter
        validBefore
        criticalOptions
        extensions
        caFingerprint
    }
    class SealedResult {
        digest
        bytes until the request deadline
    }
    class Phone {
        transportFingerprint
        caFingerprint
        revoked
        pushToken
    }
    class Requester {
        requesterId
        label
        identityPublicKey
        enrollmentState
        grantedHosts
    }
    class HostEntry {
        hostId
        kind
        address
        port
        caFingerprint, optional
        accounts
    }
    class PolicyHost {
        hostId
        kind
        vaultId
    }
    class PolicyRequester {
        requesterId
        allowedAccounts
        allowedSourceCIDRs
    }
    class TrustedRequester {
        requesterId
        label
        publicKey
        bundled, or approved for one broker origin
    }
    class MetadataCatalog {
        publishedAt
        digest
        item metadata, no values
    }
    class AuditEvent {
        sequence
        event
        outcome
    }
    Requester "1" --> "*" Request : creates
    Phone "1" --> "*" Requester : decides enrollment of
    Request "1" --> "0..1" Certificate : issued as
    Phone "1" --> "*" Certificate : signs
    Request "1" --> "0..1" SealedResult : released as
    Phone "1" --> "*" SealedResult : seals
    Request --> HostEntry : targets
    HostEntry "*" --> "0..1" Phone : routes to by explicit CA or default
    HostEntry "1" --> "0..1" MetadataCatalog : optional snapshot for a vault entry
    PolicyHost "1" *-- "*" PolicyRequester
    PolicyRequester --> TrustedRequester : names
    Request "1" --> "*" AuditEvent : produces
```

A host appears twice on purpose, and the two copies hold different things. `HostEntry` in the `hosts` array of the broker's configuration holds what discovery and routing need: the address, the accounts when the operator restricts them, and a phone CA fingerprint when the operator overrides the default route. `PolicyHost` in the phone's policy holds what authority needs: the unique host ID, the requesters that may ask for the host, and their optional guardrails, or, for a vault entry, the 1Password vault ID. Only the phone's copy decides what gets signed or read. A certificate request carries a leaf key, an account, source addresses, and a login duration in its signed intent. The app uses fixed certificate options and bases expiry on approval time plus the signed duration. A secret request carries a recipient key and an optional item.

A requester appears twice for the same reason. `Requester` is the broker's durable enrollment: a proposed key, a state, and the host grants the phone approved. `TrustedRequester` is the phone's own record of a key, bundled at build time or approved by the operator for one broker origin. The broker's copy governs discovery and request creation; the phone's copy verifies every intent.

## 7. Flows

### 7.1 Pairing

```mermaid
sequenceDiagram
    actor Op as Operator
    participant B as Broker service
    participant P as Phone app
    participant SE as Secure Enclave
    participant A as APNs
    Note over B: Fresh database, initial registration open
    Op->>P: Type the broker HTTPS URL
    P->>P: Validate the URL, show the origin
    Op->>P: Connect
    P->>SE: Create CA key and transport key if absent
    P->>B: POST /v1/phones, signed by transport key
    B->>B: Verify signature against key in body
    B->>B: In one transaction, store phone, record it as default route, close initial registration
    B->>B: Save CA public key file, audit
    B-->>P: 200 registered
    P->>B: GET /v1/phones/me
    B-->>P: pushConfigured
    P-->>Op: Ask for alert permission
    opt Permission allowed and build supports APNs
        P->>A: Register for remote notifications
        A-->>P: Device token
        opt Broker has APNs sending configured
            P->>B: PUT /v1/phones/me/push-token
            B-->>P: 200 token accepted
        end
    end
    P-->>Op: Registration state, notification readiness, CA fingerprint
    Op->>B: roger-broker phone list
    B-->>Op: Phone and CA fingerprints
    Op->>Op: Compare fingerprint on phone and terminal
    P->>B: GET /v1/approvals
    B-->>P: Requests for hosts routed to this phone
```

Pairing lets the phone authenticate to the broker, and makes the first phone the durable default route for every configured host that names no CA fingerprint. It installs no SSH trust and grants no phone policy. There is no pairing QR code: the operator types the broker's HTTPS origin, and normal TLS validation authenticates the broker.

Registration and notification readiness are separate facts. Pairing completes when push setup fails or APNs is not configured, and the phone then finds work by polling.

The automatic acceptance happens once. Revocation, deletion, restarts, and upgrades never reopen it or pick a new default. An additional or replacement phone needs `roger-broker pair`, which opens one bounded setup window for one registration; that phone receives only the hosts whose entry names its CA fingerprint.

### 7.2 CA enrollment on hosts

```mermaid
sequenceDiagram
    actor Op as Operator
    participant P as Phone app
    participant W as Operator workstation
    participant T as Target host
    participant B as Broker
    P-->>Op: Show CA fingerprint
    P->>W: Export CA public key by share sheet, or use the file the broker saved
    Op->>W: ssh-keygen -lf, compare fingerprint with phone
    W->>T: Stage CA key, principals file, valid KRL
    W->>T: sshd -t and sshd -T -C
    W->>T: Reload sshd, keep recovery session open
    Op->>T: Test login with a phone-signed certificate
    Op->>T: Test wrong host, wrong account, wrong source all fail
    Op->>B: List the host in the broker configuration, restart broker
```

Enrollment is an explicit operator change on each host. A key the broker received is never trusted automatically. Listing a host in the broker configuration routes its requests to a phone and installs no trust; a `caFingerprint` on the entry is needed only to override the default route.

### 7.3 Request authentication

```mermaid
sequenceDiagram
    participant C as Caller: roger or phone
    participant B as Broker auth middleware
    participant DB as State database
    C->>C: Build http-auth message: audience, key, method, target, ts, body hash
    C->>C: Sign with identity or transport key
    C->>B: Request with Authorization Roger1 header
    B->>B: Parse header strictly
    B->>DB: Look up enrolled, unrevoked key by fingerprint
    B->>B: Check ts within 90 seconds
    B->>B: Rebuild message and verify signature
    alt all checks pass
        B->>B: Attach typed caller identity to context
    else any check fails
        B-->>C: 401 unauthenticated, no detail
    end
```

There is no nonce and no replay cache. Creation and decision routes bind an ID to exact bytes and immutable state, returning `conflict` for a different body, so replaying one inside the 90-second window changes nothing. Replacement routes are not replay-safe. Replaying an older signed `PUT` or `DELETE /v1/catalogs/{host}` after a newer publication can restore or remove published metadata (#0011), and replaying an older `PUT /v1/phones/me/push-token` would restore a superseded APNs token, which affects only push delivery. None of these grants a certificate or a secret read, which still require a fresh phone approval.

Two routes are signed by a key the broker does not know yet, and each verifies the signature against the key in its own body: `POST /v1/phones` and `POST /v1/requesters`. A requester key that is pending or denied authenticates only to read its own enrollment.

### 7.4 Requester enrollment

```mermaid
sequenceDiagram
    actor Op as Operator
    participant M as roger
    participant B as Broker
    participant P as Phone app
    M->>M: roger register creates the identity key and config if absent
    M->>B: POST /v1/requesters with ID, label, and public key, signed by that key
    B->>B: Verify signature, reject ID or key collisions, replay an identical proposal
    B->>B: Select the phone, store the proposal as pending
    B-->>M: pending
    M->>B: GET /v1/requesters/me, repeated while pending
    P->>B: GET /v1/enrollments
    B-->>P: Pending proposals for this phone
    P-->>Op: Proposed name, ID, key fingerprint, host selection
    alt Approve
        Op->>P: Select hosts, approve
        P->>P: Store the key and host grants locally, scoped to this broker origin
        P->>B: POST /v1/enrollments/ID/result approved, with the hosts
        B->>B: Check the hosts route to this phone, commit one immutable decision
        B-->>P: 200
        B-->>M: approved
    else Deny
        Op->>P: Deny
        P->>P: Persist the denial
        P->>B: POST /v1/enrollments/ID/result denied, with no hosts
        B-->>P: 200
        B-->>M: denied
        M->>M: Exit 2
    end
```

Enrollment creates two independent records. The phone stores the requester's key and host grants first, and that local record is what authority rests on: it verifies every later intent. The broker's record lets the requester discover hosts and create requests. A proposal names a phone by its CA fingerprint, which is public and not a credential, and may omit it only when one unrevoked phone exists.

A proposed name and key are untrusted until the operator approves them. An approved grant authorizes asking for a host, never a login: each certificate still needs its own review and biometric approval, the broker's account restrictions still apply, and a routing change cannot move a grant to another phone. There is no requester configuration file. Enrollment is open to anything that can reach the broker on the operator's network, bounded by the broker's pending total.

### 7.5 SSH certificate issuance

```mermaid
sequenceDiagram
    actor Op as Operator
    participant M as roger
    participant B as Broker
    participant A as APNs
    participant P as Phone app
    participant SE as Secure Enclave
    M->>M: Generate ephemeral Ed25519 leaf key
    M->>M: Build and sign intent
    M->>B: POST /v1/requests
    B->>B: Verify intent, enrollment grant, and account
    B->>B: Resolve target phone from the host's CA fingerprint or the default route
    B->>B: Commit request, then emit audit event on stdout
    B-->>M: 201 pending
    opt APNs enabled
        B->>A: Push with opaque request ID
        A-->>P: Alert
    end
    M->>B: GET /v1/requests/ID?wait=30
    Op->>P: Open app
    P->>B: GET /v1/approvals then GET /v1/approvals/ID
    P->>P: Verify intent with the locally trusted requester key
    P->>P: Check host, requester, and guardrails in policy, derive the principal, take options from the shape
    P->>P: Render review from the resolved values
    Op->>P: Approve
    P->>P: Encode prefix with signed duration from now, decode it, compare with the review
    P->>SE: Sign prefix, biometric authorization
    SE-->>P: DER signature
    P->>P: Convert to mpints, assemble, verify, persist certificate
    P->>B: POST /v1/approvals/ID/result
    B->>B: Verify signature, leaf key, key ID, and CA against request and routing
    B->>B: Commit artifact and issued state, then emit audit event
    B-->>P: 200
    B-->>M: 200 issued with certificate
    M->>M: Check leaf key and validity window, write certificate file
```

The phone needs no push to find work. It fetches pending approvals when it becomes active, when a notification opens it, on a refresh, and every 5 seconds while the main screen is visible.

### 7.6 Authentication to the host

```mermaid
sequenceDiagram
    participant M as roger
    participant S as ssh client
    participant D as sshd on target
    M->>S: exec ssh with identity, certificate, IdentitiesOnly, no multiplexing
    S->>D: Offer certificate
    D->>D: CA key in TrustedUserCAKeys
    D->>D: Certificate and CA not in RevokedKeys
    D->>D: Signature valid, type user, time within validity
    D->>D: Principal listed in AuthorizedPrincipalsFile for the account
    D->>D: Source address matches source-address option
    D-->>S: Challenge
    S->>D: Signature by leaf private key
    D-->>S: Session, with the certificate's permit-pty extension
    S-->>M: Exit status
    M->>M: Remove key directory
```

The broker and the phone play no part in authentication. A broker outage stops new issuance, not logins with certificates already issued. With the broker down there is no other way to obtain a certificate: Roger has no offline exchange, and administration then depends on the independent recovery path.

### 7.7 Secret release

The phone reviews signed requester metadata, performs one freshly authorized
vault read, seals the allowlisted result and retries only its stored ciphertext.

```mermaid
sequenceDiagram
    actor Op as Operator
    participant M as roger
    participant B as Broker
    participant P as Phone app
    participant SE as Secure Enclave
    participant C as 1Password core in the app
    participant O as 1Password service
    M->>M: Generate ephemeral X25519 recipient key, in memory
    M->>B: POST /v1/requests for the vault entry with recipient key, item ID and name, signed secret intent
    B->>B: Verify intent and access, commit request, then emit audit event
    B-->>M: 201 pending
    P->>B: GET /v1/approvals/ID
    P->>P: Verify intent, resolve the vault entry in policy, check that a token is enrolled
    P-->>Op: Item name, item ID, vault entry, requester, reason
    Op->>P: Approve
    P->>P: Check enrolled token generation and biometric-state binding
    P->>SE: Sign local operation challenge with fresh biometric key authorization
    SE-->>P: Local signature succeeds (no passcode fallback)
    opt No cached client for entry and token generation
        P->>SE: Decrypt wrapped token under this authorization
        SE-->>P: Token, in memory
        P->>C: init_client with the token
        C->>O: Sign in over HTTPS
        P->>P: Drop the token
    end
    P->>C: invoke ItemsGet with the entry's client, policy vault ID and item ID
    C->>O: Fetch and decrypt the item
    C-->>P: Item
    Note over P,C: Retain authenticated client until app close or invalidation
    P->>P: Compare the item's name with the approved name
    alt name matches
        P->>P: Build the projection, seal it to the recipient key, persist the sealed result
        P->>B: POST /v1/approvals/ID/result with sealedResult
        B->>B: Check size, commit released state, then emit audit event
        B-->>P: 200
        P->>P: Delete the stored sealed result, keep its digest in history
        B-->>M: 200 released with sealedResult
        M->>M: Open with the recipient key, check item ID and name, discard the key, run the command with the bound fields
    else name differs or the item does not exist
        P->>B: POST /v1/approvals/ID/result with denialCode name_mismatch or item_not_found
        B-->>M: 200 denied
    else any other read failure
        P-->>Op: Error category. Retry with a new biometric authorization, or deny
    end
```

The phone talks to two parties: the broker, with Roger signatures, and 1Password, through 1Password's own client code. The broker takes no part in the read and sees the item only as ciphertext. The CA key is not involved, and no certificate exists.

Listing the vault's item names follows the same sequence. The request names no item, the review is titled **List 1Password item names**, the invocation is `ItemsList`, and the sealed result holds IDs, names, and categories only. A requester can skip this approval only where the operator has published a catalog ([7.11](#711-metadata-catalog-publication)).

### 7.8 Phone policy change

```mermaid
sequenceDiagram
    actor Op as Operator
    participant W as Operator workstation
    participant P as Phone app
    Op->>W: Edit the policy file
    W->>W: build.sh validates inputs, bundles the policy, signs the app
    W-->>Op: Policy digest
    W->>P: Install the new build
    P->>P: Validate the bundled policy at launch
    P-->>Op: Policy digest in Settings
    Op->>Op: Compare the two digests
```

This flow changes the bundled part of the policy: the host inventory, the vault entries, and the bootstrap requesters with their guardrails. The app has no policy import or general policy editor. Requester keys and host grants can also be added without a rebuild, by the enrollment of [7.4](#74-requester-enrollment): the broker proposes, and only an explicit operator decision on the phone creates local key trust and selected host grants. The broker cannot supply host inventory or guardrails as policy, and an enrollment cannot overwrite a bundled identity or its guardrails. Installing the new build keeps the enclave keys, the locally approved requesters, and the history.

### 7.9 Denial

```mermaid
sequenceDiagram
    actor Op as Operator
    participant M as roger
    participant B as Broker
    participant P as Phone app
    M->>B: GET /v1/requests/ID?wait=30
    Op->>P: Tap Deny
    P-->>Op: Dialog with optional note, Cancel, and confirm
    alt Cancel
        P->>P: Request stays pending and approvable
    else Confirm
        P->>P: Persist decision and note, no biometric prompt
        P->>B: POST /v1/approvals/ID/result with denialCode and optional denialReason
        B->>B: Commit denied state and note, then emit request.denied without the note
        B-->>P: 200
        P->>P: Remove the request from the queue
        B-->>M: 200 denied with denialCode and denialReason
        M->>M: Exit 2, note on standard error as untrusted text
    end
```

A denial issues nothing and reads nothing. The note travels only from the phone to the broker's stored decision to the owning requester; it enters no push, log, or audit event.

### 7.10 Token enrollment

Enrollment and its storage/authorization paths are implemented. Camera, Face ID,
Secure Enclave wrapping and persistence still need physical-phone acceptance.

```mermaid
sequenceDiagram
    actor Op as Operator
    participant OP as 1Password
    participant W as Operator workstation
    participant P as Phone Settings and TokenStore
    participant SE as Secure Enclave
    participant KC as Device-only Keychain
    participant C as Cached SDK client
    Op->>OP: Create a service account with read access to one vault and an expiry
    OP-->>Op: Token, shown once
    Op->>P: Open Enroll token or Replace token for a policy vault entry
    opt Replacing an enrolled token
        P-->>Op: Fresh biometric-only authorization
        Op->>P: Authenticate
        P->>P: Issue one-use permit bound to entry and old token generation, valid 60 seconds
    end
    alt Paste
        Op->>W: Copy the token
        Op->>P: Tap the system paste control
        P->>P: Clear the phone clipboard without reading it
    else QR code
        W-->>Op: Token as a locally generated QR code in the terminal
        Op->>P: Scan with the app scanner, allowing camera access
    end
    P->>P: Check ops_ prefix, no whitespace, 20 to 8192 UTF-8 bytes
    opt Replacement
        P->>P: Consume and validate the replacement permit
    end
    P->>C: Evict any client for this entry, without a vault read
    P->>SE: Create a new generation-specific token key with biometryCurrentSet
    SE-->>P: Public key
    P->>P: ECIES-wrap token; drop plaintext after enrollment completes
    P->>KC: Atomically add or replace the encrypted record
    KC-->>P: Record committed
    opt Previous enrolled generation
        P->>SE: Delete the previous token key
    end
    P-->>Op: Enrollment status and time, no token displayed
    Op->>W: Clear the workstation clipboard or terminal screen
```

The record holds the vault entry, policy vault ID, generation, enrollment time,
wrapped token and opaque biometric-state hash. It is accessible only while the
device is unlocked, bound to this device and not synchronized. Private keys stay
in the Secure Enclave. Failed wrapping or record writes remove the staged new
key and preserve the previous record/key. A failed old-key cleanup after commit
is reported separately. Launch cleanup removes records outside current phone
policy and keys orphaned by interrupted enrollment or replacement. It touches
neither CA nor transport keys.

**Forget token** first needs fresh biometric-only authorization, then evicts the
entry's client and removes its encrypted record and key. Cancellation changes
none of the stored credentials. A biometric-state change blocks warm reads as
well as token unwrapping. That state can also change across major iOS updates,
which fails closed and requires enrollment again.

Enrollment contacts neither 1Password nor the broker, and no build contains a
token. An invalid, expired or revoked token is discovered only when an approved
read tries to sign in. Forgetting the token, removing Roger or revoking the phone
at the broker does not revoke the service account; the operator does that in
1Password, without needing access to the phone.

### 7.11 Metadata catalog publication

This flow is optional and off unless the broker configuration sets `discovery.enabled`.
Settings reads overviews under fresh biometric authorization, then uploads the
ID/name/category projection with `PUT /v1/catalogs/{host}`. The catalog table
(added in schema v6) atomically retains one complete snapshot and its uploader, publication time and
digest per vault entry. Requester GET verifies the current grant, phone route
and uploader in the same transaction; CLI `secrets discover` reports that last
snapshot without an approval request. Phone status returns no item metadata;
the authenticated removal API remains available for administrative cleanup.
Settings has no removal button. Disabled discovery retains snapshots while
rejecting publication and requester reads. The full wire contract is in
[protocol section 9.5](spec/01-protocol.md#95-published-metadata-discovery).

```mermaid
sequenceDiagram
    actor Op as Operator
    participant M as roger
    participant B as Broker
    participant P as Phone app
    participant SE as Secure Enclave
    participant C as 1Password core in the app
    participant O as 1Password service
    Op->>P: Publish item metadata, in Settings under the vault entry
    P-->>Op: Explain broker retention and approval-free access
    Op->>P: Confirm
    P->>SE: Fresh biometric token-key signature for this publication
    SE-->>P: Local authorization succeeds
    opt No cached client for entry and token generation
        P->>SE: Decrypt wrapped token under this authorization
        SE-->>P: Token, in memory
        P->>C: init_client with the token
        C->>O: Sign in over HTTPS
        P->>P: Drop the token
    end
    P->>C: Invoke ItemsList once with the entry client
    C->>O: Fetch item overviews over HTTPS
    C-->>P: Item overviews
    Note over P,C: Retain client until app close or invalidation
    P->>P: Build the allowlisted metadata projection, no values and no notes
    P->>B: Upload one complete snapshot
    B->>B: Check the uploader is the phone routed for this vault entry
    B->>B: Replace the previous catalog atomically
    B-->>P: Accepted
    P-->>Op: Time of the last successful publication
    M->>B: Read the catalog, signed by the identity key
    B->>B: Check discovery is enabled and the requester holds a current grant for this vault entry
    B-->>M: Last published snapshot and its publication time
```

Publication is an explicit operator action with its own biometric authorization; no push and no request starts it. It adds a retained discovery catalog to the item IDs and names the broker already sees in individual requests. The catalog holds metadata only, without values or notes. Serving a published catalog involves no approval, recipient key, sealed result, or notification, but it still needs an authenticated requester with a current grant for that vault entry.

The catalog is a snapshot, not a live view. A failed read or upload leaves the previous snapshot in place, and a missing catalog never triggers a vault read. It grants no permission to retrieve values: a release still follows [7.7](#77-secret-release), and an item renamed or deleted since publication ends in `name_mismatch` or `item_not_found`.

## 8. State machines

### 8.1 Request on the broker

```mermaid
stateDiagram-v2
    [*] --> pending: request stored
    pending --> issued: valid certificate stored
    pending --> released: sealed result stored
    pending --> denied: phone denial
    pending --> expired: deadline reached
    issued --> [*]
    released --> [*]
    denied --> [*]
    expired --> [*]
```

Queue state is not credential validity. A certificate signed just before `expired` still works until its own expiry. `released` means that the broker holds a sealed result, not that the requester opened it.

### 8.2 Phone enrollment on the broker

```mermaid
stateDiagram-v2
    [*] --> registered: accepted as the first phone, or in a setup window
    registered --> revoked: operator revokes
    revoked --> [*]
```

A registered phone has no separate active state. It receives requests for the hosts whose configuration entry names its CA, and, when it is the first-paired default, for the hosts that name none. Revoking a phone expires its pending work. Revoking the default leaves its hosts unavailable until the operator changes routing; no later phone inherits them.

The broker's own registration mode has two states and one transition: open on a fresh database, then closed for good at the first successful registration.

### 8.3 Requester enrollment on the broker

```mermaid
stateDiagram-v2
    [*] --> pending: self-signed proposal stored
    pending --> approved: phone uploads the selected host grants
    pending --> denied: phone uploads a denial
    approved --> [*]
    denied --> [*]
```

The decision is single and immutable. An exact retry returns the stored state, across a restart or a lost acknowledgment, and a conflicting one fails. Only an `approved` requester can list hosts or create requests. Rerunning `roger register` with the same identity resumes a pending enrollment.

### 8.4 Main screen on the phone

```mermaid
stateDiagram-v2
    [*] --> AllClear
    AllClear --> SingleReview: one request pending
    AllClear --> List: several pending
    SingleReview --> List: another request arrives
    SingleReview --> AllClear: decided, expired, or withdrawn
    List --> SelectedReview: tap a request
    SelectedReview --> List: back, or completed with several remaining
    SelectedReview --> SingleReview: completed with one remaining
    List --> SingleReview: one remains
    List --> AllClear: none remain
```

The main screen shows the pending queue, with separate History and Settings actions. There is no result screen between a decision and the remaining queue. The review state machine for one request is in [02 section 12](spec/02-ios-app.md).

## 9. Failure behavior

| Failure | Effect |
| --- | --- |
| Push not delivered | The request stays in the queue; the phone finds it on next open |
| Phone offline | The request stays pending, then expires |
| Notification setup fails during pairing, or APNs is not configured | Pairing still completes; the phone reports notifications unavailable and finds work by polling; a failed token upload retries |
| Broker down | No new issuance or release, and no offline path; existing certificates keep working; the independent recovery path covers administration |
| Broker restarted, or its configuration changed | Pending requests, phone registrations, the default route, and requester enrollments survive; the new configuration applies from the restart |
| Default phone revoked | Hosts with no explicit CA fingerprint are unavailable until the operator changes routing; no other phone inherits them |
| Enrollment decision upload fails | The phone has already stored its local trust and retries the identical decision; the broker commits it once |
| Upload response lost | The phone retries with the same stored certificate or sealed result; the broker accepts it idempotently, and the phone neither signs nor reads again |
| Request expires during review | The phone refuses to sign; if it already signed, the broker rejects the upload and the phone reports a signed, undelivered certificate |
| Request decided or expired while its review is open | The phone leaves the review, says why, and returns to the remaining queue; a refresh never swaps the request under an active biometric prompt or denial dialog |
| Denial upload fails | The request stays visible as denied and undelivered, with its note; a retry sends the same decision, and the request cannot be approved afterwards |
| `roger` interrupted while a request is pending | `roger` deletes its key and sends nothing; the request waits until it is decided or expires, and a certificate approved afterwards is unusable, as is a sealed result, which no one can then open |
| 1Password read fails after approval: network, sign-in, timeout, or a trap in the core | Nothing is sealed or uploaded; the request stays pending with an error category. The implemented SDK adapter requires new biometric authorization for another read; authentication failures evict the client without an automatic retry, and an unusable interpreter needs app restart |
| Item renamed between request and approval, or deleted | The phone releases nothing and uploads `name_mismatch` or `item_not_found`; a new request is required |
| Request expires during a read | Nothing is sealed or uploaded; the phone reports the request as expired |
| Sealed result not acknowledged before the request's deadline | The phone deletes the sealed result and records the request as read and not delivered; the requester gets nothing |
| Vault entry removed from phone policy, or its vault ID changed | At the next launch the app removes the encrypted record and token key for the old pair; no client survives app termination |
| Biometric enrollment state changes, or the token key is missing | The adapter blocks even a warm SDK client, evicts it and reports the token invalidated; enroll again. A major iOS update can also change the opaque state hash. SSH issuance is unaffected |
| Token revoked or expired at 1Password | An authentication error evicts the entry client; there is no automatic sign-in/read retry. Another approved attempt needs fresh biometrics and a usable token |
| Token replacement write fails | The previous encrypted record and key stay intact; a staged new key is removed. The previous client may already have been evicted, so its next read can require sign-in |
| SDK client cleanup fails | The interpreter remains resident but refuses further reads until app restart |
| 1Password retires the pinned SDK version | Releases fail until the operator refreshes the pinned core and rebuilds the app |
| Catalog publication fails at the read, the validation, or the upload | The previous snapshot stays in place and is still served; Settings reports the failure |
| Discovery disabled in the broker configuration | Publication and catalog reads are rejected after the restart; retained catalogs are inaccessible, not erased |
| System logger stopped or unavailable | Issuance can continue; log events may be lost and Roger keeps no spool |
| Audit stdout write fails or blocks | Bounded stderr diagnostic; committed state remains valid; bounded waits and buffering prevent indefinite blocking |
| Phone lost or biometrics re-enrolled | The phone CA is unusable; the independent recovery path provides access while a new CA is enrolled. For a lost phone the operator also deletes the 1Password service account, because the wrapped token is still on it |
| CA key deleted on phone | Hosts still trust the old public key until the operator removes it |
| Operator erases all local Roger data | After typed confirmation and fresh biometrics, the app invalidates vault clients; empties its private Keychain group, protected support directory and preferences; clears notifications; and reloads empty local stores with the bundled policy. External AWS, 1Password, broker and SSH-host state never blocks this local action. System notification permission and those external records remain until separately changed, deleted, revoked or expired |

## 10. What the broker stores

| Material | Purpose | Storage |
| --- | --- | --- |
| Phone public keys, registration records, and push tokens | Authenticate phones; verify results; send wake-ups | State database and `phone-ca/` files |
| Closure of initial registration and the default phone | Accept the first phone once; route hosts that name no CA | State database |
| Requester enrollments: proposed keys, state, and phone-approved host grants | Authenticate and authorize requesters | State database |
| Host inventory | Discovery, routing to the phone, and result checks | The `hosts` array of the one configuration file |
| Requests, certificates, sealed results until their deadline, decision state, denial notes | Queue and delivery | State database |
| Published item metadata catalogs, where discovery is enabled | Approval-free discovery by granted requesters | State database |
| APNs provider key | Send wake-ups when push is enabled | Private file from the operator's Apple account |
| Audit events | Correlation and operator investigation | Emitted on stdout; stored only by the system logger |

It does not store the privileged CA private key, requester private keys, TLS keys, a 1Password credential, or secret values in the clear. The 1Password token lives only on the phone, encrypted to a Secure Enclave key. A published catalog is item metadata that the operator chose to disclose to the broker; it holds no values and no notes.

Backups of the state directory hold no signing key, but they still need protection against tampering and disclosure.

A certificate is public and useless without its private key, so authenticated HTTPS is enough to deliver it. Encrypting certificates end to end would add metadata privacy only. A released item is the opposite case: it is the secret, so the phone seals it to the requester's per-request key before it leaves the phone, and the broker stores ciphertext. `roger` does not verify the CA signature: a certificate the phone did not sign for that leaf key fails at `sshd`, which is the verifier that matters.
