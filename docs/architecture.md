# Rogers architecture

This document shows how the parts of Rogers fit together: the components, who trusts whom, where each piece runs, and how each flow proceeds. The diagrams are Mermaid UML. The normative detail is in the [specification](spec/00-overview.md); where a diagram and a requirement disagree, the requirement governs.

## 1. System context

```mermaid
flowchart LR
    subgraph phone ["iPhone"]
        APP["Rogers app"]
        SE["Secure Enclave: CA key, approval key, transport key"]
        APP --- SE
    end
    subgraph agenthost ["Requester machine"]
        AGENT["Agent"]
        MINT["mint CLI"]
        AGENT --> MINT
    end
    subgraph brokerhost ["Broker host"]
        PROXY["HTTPS reverse proxy, e.g. Tailscale Serve"]
        BROKER["rogers-broker"]
        DB[("State database and protected files")]
        AUDITF[["Audit JSONL files"]]
        OP["op CLI (optional)"]
        COLLECTOR["Log collector (operator-managed)"]
        PROXY --> BROKER
        BROKER --- DB
        BROKER --> AUDITF
        BROKER --> OP
        AUDITF --> COLLECTOR
    end
    TARGET["Target host: sshd"]
    APNS["Apple Push Notification service"]
    ONEP["1Password"]
    SIEM["Central logging / SIEM"]
    OPERATOR(["Operator"])

    MINT -->|"signed HTTPS"| PROXY
    APP -->|"signed HTTPS"| PROXY
    BROKER -->|"wake-up hint"| APNS
    APNS -.-> APP
    MINT -->|"ssh with leaf key and certificate"| TARGET
    OP --> ONEP
    COLLECTOR --> SIEM
    OPERATOR -->|"reviews and approves"| APP
    OPERATOR -->|"deploys CA trust and principals"| TARGET
    OPERATOR -->|"pair, grant, edit manifest"| BROKER
```

The phone always initiates its connections. Nothing connects inbound to the phone.

## 2. Trust boundaries

| Component | Holds | If compromised, an attacker can | Cannot |
| --- | --- | --- | --- |
| Phone app and enclave | CA key, approval key, transport key, policy, history | Misrepresent a request to the operator and obtain signatures the operator did not intend | Extract private keys |
| Broker | Queue, public keys, artifacts, APNs key, optional 1Password token | Lie about origin, source, and inventory; drop or delay requests; read configured vaults when secret release is enabled | Sign an SSH certificate; forge a requester's intent; add fields to a certificate the phone builds |
| Requester machine | Identity key, ephemeral leaf keys | Request access as that requester; reuse a valid certificate until expiry | Approve its own request |
| Target host | CA public keys, principals, KRL | Whatever its own accounts allow | Affect other hosts, given host-qualified principals |
| Configuration deployment path | Ability to change `sshd` trust | Bypass the CA entirely | Nothing here limits it; protect this path independently |
| Collector | Read access to audit files | Read audit metadata | Read keys, database, or tokens |
| APNs | Opaque request IDs | Delay or drop wake-ups | Approve anything |

Three consequences shape the design:

- The phone constructs certificates from its own policy, so a compromised broker cannot hide a field or widen a permission.
- Requests carry a requester-signed intent that the phone verifies against keys in its own policy, so a compromised broker cannot attribute a request to a known machine.
- Secret release is weaker by nature. The broker can read the vault without the phone, so approval there is an application control, not a cryptographic one.

## 3. Key inventory

```mermaid
classDiagram
    class CAKey {
        P-256 in Secure Enclave
        biometryCurrentSet
        signs OpenSSH user certificates only
    }
    class ApprovalKey {
        P-256 in Secure Enclave
        biometryCurrentSet
        signs secret-release grants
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
    class RecoveryCAKey {
        independent hardware
        operator break-glass
    }
    class APNsProviderKey {
        P-256 from the operator Apple account
        authenticates to APNs only
    }
    Phone *-- CAKey
    Phone *-- ApprovalKey
    Phone *-- TransportKey
    Requester *-- RequesterIdentityKey
    Requester *-- LeafKey
    Operator *-- RecoveryCAKey
    Broker *-- APNsProviderKey
    CAKey ..> LeafKey : certifies public half
    TargetHost ..> CAKey : trusts public half
    TargetHost ..> RecoveryCAKey : trusts public half
    Broker ..> TransportKey : enrolls public half
    Broker ..> ApprovalKey : operator trusts public half
    Broker ..> RequesterIdentityKey : enrolls public half
    Phone ..> RequesterIdentityKey : enrolls public half in policy
```

The broker holds no key that can sign an SSH certificate.

## 4. Components

### 4.1 iOS app

```mermaid
flowchart TB
    subgraph app ["Rogers executable target (SwiftUI)"]
        VIEWS["Views: Setup, Queue, Review, Result, History, Settings"]
        MODELS["Observable models: AppModel, QueueModel, ReviewModel"]
        CLIENT["BrokerClient actor"]
        KEYS["KeyStore actor and EnclaveSigner"]
        HIST["HistoryStore actor"]
        POL["PolicyStore actor"]
        PUSH["PushRegistrar"]
        VIEWS --> MODELS
        MODELS --> CLIENT
        MODELS --> KEYS
        MODELS --> HIST
        MODELS --> POL
        MODELS --> PUSH
    end
    subgraph core ["RogersCore library (Foundation and CryptoKit)"]
        WIRE["Wire codec"]
        CERT["Certificate encoder and strict decoder"]
        MSG["Canonical messages and digests"]
        POLICY["Policy model and resolver"]
        VALID["Request validation"]
        FSM["Review state machine"]
        SIGNER["P256MessageSigner protocol"]
    end
    MODELS --> FSM
    FSM --> VALID
    VALID --> POLICY
    VALID --> MSG
    FSM --> CERT
    CERT --> WIRE
    MSG --> WIRE
    FSM --> SIGNER
    KEYS -. implements .-> SIGNER
```

### 4.2 Broker and mint

```mermaid
flowchart TB
    subgraph cmds ["cmd"]
        BMAIN["rogers-broker"]
        MMAIN["mint"]
    end
    subgraph internal ["internal"]
        HTTP["httpserver"]
        AUTH["auth"]
        REQ["requests"]
        STORE["store"]
        AUDIT["audit"]
        MAN["manifest"]
        PAIR["pairing"]
        APNSP["apns"]
        ONEPW["onepassword"]
        CFG["config"]
        API["api"]
        WIREG["wire"]
        SSHC["sshcert"]
        MCLI["mintcli"]
    end
    BMAIN --> CFG
    BMAIN --> HTTP
    BMAIN --> PAIR
    HTTP --> AUTH
    HTTP --> REQ
    HTTP --> API
    AUTH --> STORE
    AUTH --> WIREG
    REQ --> STORE
    REQ --> MAN
    REQ --> SSHC
    REQ --> WIREG
    REQ --> APNSP
    REQ --> ONEPW
    REQ --> AUDIT
    AUDIT --> STORE
    PAIR --> STORE
    MMAIN --> MCLI
    MCLI --> API
    MCLI --> WIREG
    MCLI --> SSHC
```

Dependencies point one way. `wire`, `sshcert`, and `api` import nothing else in the module, so `mint` shares them without pulling in the server.

## 5. Deployment

```mermaid
flowchart LR
    subgraph overlay ["Operator network, e.g. a tailnet"]
        subgraph bh ["Broker host, dedicated service account"]
            TS["tailscale serve: HTTPS :443"]
            RB["rogers-broker: HTTP 127.0.0.1:8443"]
            ST[("stateDir 0700")]
            CF["configDir: hosts.json, requesters.json"]
            AU[["audit dir, optional collector group"]]
            TS --> RB
            RB --- ST
            RB --- CF
            RB --> AU
        end
        subgraph ah ["Agent host, agent account"]
            MI["mint and identity key"]
        end
        subgraph th ["Target host"]
            SD["sshd with TrustedUserCAKeys, AuthorizedPrincipalsFile, RevokedKeys"]
        end
        PH["iPhone with Rogers"]
    end
    PH --> TS
    MI --> TS
    MI --> SD
    RB --> EXT["api.push.apple.com"]
```

The broker and the agent run under different OS accounts. On a shared development machine they do not, and the isolation the design assumes is absent.

## 6. Domain model

```mermaid
classDiagram
    class Request {
        requestId
        kind
        requesterId
        createdAt
        expiresAt
        reason
        intentSignature
        requestDigest
        state
    }
    class SSHRequest {
        leafPublicKey
        hostId
        account
        profileId
        requestedValiditySeconds
        routeId
    }
    class SecretRequest {
        sourceId
        vaultId
        itemId
        fieldSelectors
        displaySnapshot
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
    class Grant {
        grantId
        approvedAt
        expiresAt
        approvalKeyFingerprint
        signature
    }
    class Phone {
        transportFingerprint
        caFingerprint
        state
        scopes
    }
    class Requester {
        requesterId
        identityPublicKey
        discoverPermissions
        requestPermissions
    }
    class HostEntry {
        hostId
        address
        port
        caFingerprint
        routes
    }
    class Access {
        account
        profileId
        principal
    }
    class Profile {
        profileId
        validitySeconds
        maxValiditySeconds
        forceCommand
        extensions
        requireSourceAddress
        rootEquivalent
    }
    class AuditEvent {
        eventId
        sequence
        event
        outcome
    }
    Request <|-- SSHRequest
    Request <|-- SecretRequest
    Requester "1" --> "*" Request : creates
    SSHRequest "1" --> "0..1" Certificate : issued as
    SecretRequest "1" --> "0..1" Grant : approved by
    Phone "1" --> "*" Certificate : signs
    Phone "1" --> "*" Grant : signs
    SSHRequest --> HostEntry : targets
    HostEntry "1" *-- "*" Access
    Access --> Profile : uses
    Request "1" --> "*" AuditEvent : produces
```

`HostEntry` and `Access` exist twice on purpose: in the broker's manifest for discovery, and in the phone's policy for authority. The phone's copy decides what gets signed.

## 7. Flows

### 7.1 Pairing

```mermaid
sequenceDiagram
    actor Op as Operator
    participant B as Broker CLI and service
    participant P as Phone app
    participant SE as Secure Enclave
    Op->>B: rogers-broker pair
    B->>B: Record setup window
    B-->>Op: Terminal QR with broker URL, no secret
    Op->>P: Scan QR
    P->>P: Validate payload, show origin
    Op->>P: Confirm broker
    P->>SE: Create CA key and transport key if absent
    P->>B: POST /v1/phones, signed by transport key
    B->>B: Verify signature against key in body
    B->>B: Store phone, save CA public key file, audit
    B-->>P: 201 registered, no scopes
    B-->>Op: Saved path, CA fingerprint, host and manifest instructions
    Op->>Op: Compare fingerprint on phone and terminal
    Op->>B: rogers-broker phone grant PHONE --scope approvals
    P->>B: GET /v1/phones/me
    B-->>P: active, scope approvals
```

Pairing lets the phone use the broker API. It installs no SSH trust.

### 7.2 CA enrollment on hosts

```mermaid
sequenceDiagram
    actor Op as Operator
    participant P as Phone app
    participant W as Operator workstation
    participant T as Target host
    participant B as Broker
    P-->>Op: Show CA fingerprint
    P->>W: Export enrollment bundle by share sheet, QR, or broker saved file
    Op->>W: Recompute fingerprint and compare with phone
    W->>T: Stage CA key, principals file, valid KRL
    W->>T: sshd -t and sshd -T -C
    W->>T: Reload sshd, keep recovery session open
    Op->>T: Test login with a phone-signed certificate
    Op->>T: Test wrong host, wrong account, wrong source all fail
    Op->>B: Edit hosts.json, reload broker
```

Enrollment is an explicit operator change on each host. A key the broker received is never trusted automatically.

### 7.3 Request authentication

```mermaid
sequenceDiagram
    participant C as Caller: mint or phone
    participant B as Broker auth middleware
    participant DB as State database
    C->>C: Build http-auth message: audience, key, method, target, ts, nonce, body hash
    C->>C: Sign with identity or transport key
    C->>B: Request with Authorization Rogers1 header
    B->>B: Parse header strictly
    B->>DB: Look up enrolled, unrevoked key by fingerprint
    B->>B: Check ts within 90 seconds
    B->>B: Rebuild message and verify signature
    B->>DB: Insert nonce, fail if already present
    alt all checks pass
        B->>B: Attach typed caller identity to context
    else any check fails
        B-->>C: 401 unauthenticated, no detail
    end
```

### 7.4 SSH certificate issuance

```mermaid
sequenceDiagram
    actor Op as Operator
    participant M as mint
    participant B as Broker
    participant A as APNs
    participant P as Phone app
    participant SE as Secure Enclave
    M->>M: Generate ephemeral Ed25519 leaf key
    M->>M: Build and sign intent
    M->>B: POST /v1/requests
    B->>B: Verify intent and permissions, resolve target phone
    B->>B: Store request and audit event in one transaction
    B-->>M: 201 pending
    opt APNs enabled
        B->>A: Push with opaque request ID
        A-->>P: Alert
    end
    M->>B: GET /v1/requests/ID?wait=30
    Op->>P: Open app
    P->>B: GET /v1/approvals then GET /v1/approvals/ID
    P->>P: Recompute digest, verify intent with policy key
    P->>P: Resolve principal and options from policy
    P->>P: Encode draft prefix, decode it, render review
    Op->>P: Approve
    P->>P: Re-encode with validity from now, compare with draft
    P->>P: Persist attempt record
    P->>SE: Sign prefix, biometric authorization
    SE-->>P: DER signature
    P->>P: Convert to mpints, assemble, verify, persist certificate
    P->>B: POST /v1/approvals/ID/result
    B->>B: Verify certificate against request and manifest
    B->>B: Store artifact, state issued, audit event
    B-->>P: 200
    B-->>M: 200 issued with certificate
    M->>M: Verify against pinned CA, write certificate file
```

### 7.5 Authentication to the host

```mermaid
sequenceDiagram
    participant M as mint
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
    D-->>S: Session, limited by force-command and extensions
    S-->>M: Exit status
    M->>M: Remove key directory
```

The broker and the phone play no part in authentication. A broker outage stops new issuance, not logins with certificates already issued.

### 7.6 Offline exchange

```mermaid
sequenceDiagram
    actor Op as Operator
    participant M as mint
    participant P as Phone app
    participant SE as Secure Enclave
    M->>M: mint offline request, audience offline
    M-->>Op: Request file
    Op->>P: Share file to Rogers
    P->>P: Same validation, policy, draft, review as online
    Op->>P: Approve
    P->>SE: Sign prefix, biometric authorization
    P->>P: Verify, persist certificate
    P-->>Op: Certificate file by share sheet
    Op->>M: mint offline complete
    M->>M: Verify against pinned CA, run ssh
```

This path needs no broker and no APNs. It is the bootstrap and recovery route.

### 7.7 Secret release

```mermaid
sequenceDiagram
    actor Op as Operator
    participant M as mint
    participant B as Broker
    participant O as op CLI
    participant P as Phone app
    participant SE as Secure Enclave
    M->>B: GET /v1/secrets
    B->>O: op item list
    B-->>M: Names and types only
    M->>B: POST /v1/requests kind secret-release, signed intent
    B->>O: op item get for display metadata
    B->>B: Discard values, freeze names and revision, store request and audit
    B-->>M: 201 pending
    P->>B: GET /v1/approvals/ID
    P->>P: Verify intent and digest, check secretRelease policy
    P-->>Op: Vault and item names, Expires with cert-only note
    Op->>P: Approve
    P->>SE: Sign grant with approval key, biometric authorization
    P->>B: POST /v1/approvals/ID/result with grant
    B->>B: Rebuild grant message, verify against trusted approval key
    B->>B: State approved, audit
    M->>B: POST /v1/requests/ID/redeem
    B->>B: Compare-and-set to releasing, audit intent
    B->>O: op item get, one snapshot
    B->>B: Validate revision and metadata, extract approved fields
    alt snapshot matches
        B-->>M: Values, Cache-Control no-store
        B->>B: State released, audit completion
    else item changed or read failed
        B-->>M: Error
        B->>B: State failed, audit
    end
```

### 7.8 Phone policy import

```mermaid
sequenceDiagram
    actor Op as Operator
    participant W as Operator workstation
    participant P as Phone app
    Op->>W: Edit policy file, raise policyVersion
    W->>W: rogers-broker policy digest FILE
    W->>P: Share policy file
    P->>P: Validate schema and references
    P->>P: Require policyVersion greater than active
    P-->>Op: Digest and summary of changes
    Op->>Op: Compare digest with workstation
    Op->>P: Confirm with biometrics
    P->>P: Activate and persist policy
```

The broker is never a source of phone policy.

## 8. State machines

### 8.1 SSH request on the broker

```mermaid
stateDiagram-v2
    [*] --> pending: request stored
    pending --> issued: valid certificate stored
    pending --> denied: phone denial
    pending --> expired: deadline reached
    pending --> cancelled: requester cancel
    issued --> retrieved: response with certificate completed
    denied --> [*]
    expired --> [*]
    cancelled --> [*]
    retrieved --> [*]
```

Queue state is not credential validity. A certificate signed just before `expired` or `cancelled` still works until its own expiry.

### 8.2 Secret-release request on the broker

```mermaid
stateDiagram-v2
    state "delivery-unknown" as delivery_unknown
    [*] --> pending: request stored
    pending --> approved: valid grant stored
    pending --> denied: phone denial
    pending --> expired: deadline reached
    pending --> cancelled: requester cancel
    approved --> releasing: redeem reserves grant
    approved --> expired: grant or request deadline reached
    approved --> cancelled: requester cancel
    releasing --> released: response completed
    releasing --> failed: provider read or validation failed
    releasing --> delivery_unknown: broker restarted mid-release
    denied --> [*]
    expired --> [*]
    cancelled --> [*]
    released --> [*]
    failed --> [*]
    delivery_unknown --> [*]
```

### 8.3 Phone enrollment on the broker

```mermaid
stateDiagram-v2
    [*] --> registered: registration accepted in setup window
    registered --> active: operator grants a scope
    active --> active: operator trusts approval key
    registered --> revoked: operator revokes
    active --> revoked: operator revokes
    revoked --> [*]
```

### 8.4 Audit health

```mermaid
stateDiagram-v2
    [*] --> healthy
    healthy --> degraded: export failing or capacity threshold crossed
    degraded --> healthy: export recovered
    degraded --> failing_closed: cannot record, backlog or disk limit reached
    failing_closed --> degraded: storage recovered
```

While `failing_closed`, the broker refuses request creation, result upload, certificate retrieval, and secret redemption.

## 9. Failure behavior

| Failure | Effect |
| --- | --- |
| Push not delivered | The request stays in the queue; the phone finds it on next open |
| Phone offline | The request stays pending, then expires |
| Broker down | No new online issuance; existing certificates keep working; the offline path remains |
| Upload response lost | The phone retries with the same stored artifact; the broker accepts it idempotently |
| Request expires during review | The phone refuses to sign; if it already signed, the broker rejects the upload and the phone reports a signed, undelivered certificate |
| Broker restarts during a secret release | The request becomes `delivery-unknown`; a new approval is required |
| Collector or SIEM down | Audit events accumulate locally until capacity limits |
| Audit storage unavailable or full | The broker fails closed for privileged work |
| Phone lost or biometrics re-enrolled | The phone CA is unusable; the recovery CA provides access while a new CA is enrolled |
| CA key deleted on phone | Hosts still trust the old public key until the operator removes it |

## 10. What the broker stores

| Material | Purpose | Storage |
| --- | --- | --- |
| Phone public keys and enrollment records | Authenticate phones; verify results | State database and `phone-ca/` files |
| Requester public keys and permissions | Authenticate and authorize requesters | `requesters.json` |
| Host manifest | Discovery and result checks | `hosts.json` |
| Requests, certificates, grants, decision state | Queue and delivery | State database |
| APNs provider key | Send wake-ups when push is enabled | Private file from the operator's Apple account |
| 1Password service-account token | Optional secret release | Private file or service environment |
| Audit outbox and exported files | Durable audit | State database and audit directory |

It does not store the privileged CA private key, requester private keys, TLS keys, or secret values.

Backups of the state directory hold no signing key, but they still need protection against tampering and disclosure.

A certificate is public and useless without its private key, so authenticated HTTPS is enough to deliver it. Encrypting certificates end to end would add metadata privacy only. It would not replace the signature checks in `mint`.

## 11. Alternatives considered

### 11.1 Who constructs and signs the certificate

| Option | What happens | Attraction | Why not chosen for v1 |
| --- | --- | --- | --- |
| Phone constructs and signs (chosen) | The broker sends a typed request; the phone selects policy and encodes the certificate | Small signing surface; policy owned by the approver | Needs a Swift encoder and interoperability tests |
| Broker constructs; phone parses and signs | The broker builds the prefix with a certificate library | Reuses a library on the broker | The phone still needs a strict parser, byte-for-byte reconstruction, and independent policy; it saves little security-sensitive phone code |
| Phone approves; server CA signs | The phone signs an approval token and the broker mints the leaf | Fits conventional CA products | A server holds the privileged issuance key, which defeats the goal |
| Phone serves a remote signing API | A workstation tool asks the phone for signatures | Could reuse an existing issuer | Risks a general signing oracle |
| Offline QR or files | The phone imports a request and exports a certificate | Needs no broker or push | Awkward for many hosts; kept as the bootstrap and recovery path |
| Phone generates the agent key pair | The phone exports a private key with the certificate | One apparent step | More private-key copies and delivery risk |

Whichever option is used, the phone never signs opaque bytes or an arbitrary digest.

### 11.2 How requests reach the phone

| Transport | Best case | Tradeoff |
| --- | --- | --- |
| Private broker over an overlay network, plus APNs (chosen) | Small fleet on a familiar network | The phone needs the overlay to fetch the request |
| Internet-facing authenticated relay | Approvals away from the private network | A larger exposed service; requester intent signatures reduce trust in the relay |
| Foreground polling and refresh (built first) | Earliest useful prototype | No proactive alert |
| WebSocket or server-sent events while the app is open | Live queue updates | iOS does not keep the connection alive when the app is suspended |
| An existing notification app with a deep link | Fast experiment | The notification may leak metadata; the link must only open review, never approve |
| QR or file exchange (kept) | Offline or broken broker | Two manual transfers |

Time-sensitive notifications are an optional later experiment, not a delivery guarantee. Critical alerts are unnecessary.
