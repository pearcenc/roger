# Rogers architecture

This document shows how the parts of Rogers fit together: the components, who trusts whom, where each piece runs, and how each flow proceeds. The diagrams are Mermaid UML. The normative detail is in the [specification](spec/00-overview.md); where a diagram and a requirement disagree, the requirement governs.

## 1. System context

```mermaid
flowchart LR
    subgraph phone ["iPhone"]
        APP["Roger app"]
        SE["Secure Enclave: CA key, transport key"]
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
        DB[("State database")]
        STREAM["Service stdout: JSON Lines"]
        CONSUMER["System logger and operator processing"]
        PROXY --> BROKER
        BROKER --- DB
        BROKER --> STREAM
        STREAM -->|"JSON Lines on stdout"| CONSUMER
    end
    subgraph vaulthost ["Vault host (optional)"]
        VSSHD["sshd: release account"]
        VGATE["rogers-vault"]
        OP["op CLI"]
        VSSHD -->|"forced command"| VGATE
        VGATE --> OP
    end
    TARGET["Target host: sshd"]
    APNS["Apple Push Notification service"]
    ONEP["1Password"]
    OPERATOR(["Operator"])

    MINT -->|"signed HTTPS"| PROXY
    APP -->|"signed HTTPS"| PROXY
    BROKER -->|"wake-up hint"| APNS
    APNS -.-> APP
    MINT -->|"ssh with leaf key and certificate"| TARGET
    MINT -->|"ssh with a certificate for one item or for the list"| VSSHD
    OP --> ONEP
    OPERATOR -->|"reviews and approves"| APP
    OPERATOR -->|"deploys CA trust and principals"| TARGET
    OPERATOR -->|"pair, edit manifest"| BROKER
```

The phone always initiates its connections, and only to the broker. Nothing connects inbound to the phone, and the phone never contacts the vault host. The vault gate has no network listener; requesters reach it only through `sshd`. The vault host may be the broker host, a requester machine, or a machine of its own.

## 2. Trust boundaries

| Component | Holds | If compromised, an attacker can | Cannot |
| --- | --- | --- | --- |
| Phone app and enclave | CA key, transport key, policy, history | Misrepresent a request to the operator and obtain signatures the operator did not intend | Extract private keys |
| Broker | Queue, public keys, artifacts, denial notes, APNs key | Lie about inventory; drop or delay requests; point `mint` at another address; host-key checking rejects unknown or mismatched keys but does not bind an already-known destination to the requested host ID | Sign an SSH certificate; forge or alter a requester's intent, including the account and source addresses it names; add fields to a certificate the phone builds; read the vault; change the item name the operator sees |
| Requester machine | Identity key, ephemeral leaf keys | Request access as that requester, for any account and source addresses that the phone's guardrails do not refuse; reuse a valid certificate until expiry; ask for an item under a false name | Approve its own request; hide the account or source addresses from the review; obtain an item whose real name the operator did not approve |
| Vault host | 1Password service-account token for one vault | Read every item in that vault without approval | Sign an SSH certificate; read vaults the token cannot reach |
| Target host | CA public keys, principals, KRL | Whatever its own accounts allow | Affect other hosts, given host-qualified principals |
| Configuration deployment path | Ability to change `sshd` trust | Bypass the CA entirely | Nothing here limits it; protect this path independently |
| Audit consumer | JSON Lines emitted on service stdout | Read audit metadata | Read keys, database, or tokens |
| APNs | Opaque request IDs | Delay or drop wake-ups | Approve anything |

Three consequences shape the design:

- The phone constructs certificates from the verified request, its own policy, and three fixed shapes, so a compromised broker cannot hide a field or widen a permission.
- Requests carry a requester-signed intent that the phone verifies against keys in its own policy, so a compromised broker cannot attribute a request to a known machine or change what it asks for. The account and the source addresses are inside that intent and in full view on the review. The broker adds nothing to what the phone reviews.
- Secret release reuses the same certificate path, so the broker cannot release an item or relabel one. Its weak point is the vault host: the vault gate can read the vault without the phone, so approval is only as strong as that host's `sshd` configuration and the secrecy of its token.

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
    class RecoveryAccess {
        protected operator key or console
        independent of Rogers approvals
    }
    class APNsProviderKey {
        P-256 from the operator Apple account
        authenticates to APNs only
    }
    Phone *-- CAKey
    Phone *-- TransportKey
    Requester *-- RequesterIdentityKey
    Requester *-- LeafKey
    Operator *-- RecoveryAccess
    Broker *-- APNsProviderKey
    CAKey ..> LeafKey : certifies public half
    TargetHost ..> CAKey : trusts public half
    TargetHost ..> RecoveryAccess : independent administrative access
    VaultHost ..> CAKey : release account trusts public half
    Broker ..> TransportKey : enrolls public half
    Broker ..> RequesterIdentityKey : enrolls public half
    Phone ..> RequesterIdentityKey : enrolls public half in policy
```

The broker holds no key that can sign an SSH certificate. One CA key signs both ordinary certificates and release certificates; there is no separate key for secrets.

## 4. Components

### 4.1 iOS app

```mermaid
flowchart TB
    subgraph app ["Rogers executable target (SwiftUI)"]
        VIEWS["Views: Setup, Main (empty state, single review, or list), Shell Review, Vault Review, Denial dialog, History, Settings"]
        MODELS["Observable models: AppModel, QueueModel, ReviewModel, SettingsModel"]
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
        MSG["Canonical messages"]
        POLICY["Policy model, guardrails, principal derivation, and certificate shapes"]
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

### 4.2 Broker, mint, and vault gate

```mermaid
flowchart TB
    subgraph cmds ["cmd"]
        BMAIN["rogers-broker"]
        MMAIN["mint"]
        VMAIN["rogers-vault"]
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
        VG["vaultgate"]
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
    REQ --> AUDIT
    AUDIT --> STORE
    PAIR --> STORE
    MMAIN --> MCLI
    MCLI --> API
    MCLI --> WIREG
    MCLI --> SSHC
    VMAIN --> VG
    VG --> ONEPW
    VG --> API
```

Dependencies point one way. `wire`, `sshcert`, and `api` import nothing else in the module, so `mint` shares them without pulling in the server. Only `rogers-vault` reaches `onepassword`; the broker and `mint` never import it.

## 5. Deployment

```mermaid
flowchart LR
    subgraph overlay ["Operator network, e.g. a tailnet"]
        subgraph bh ["Broker host, dedicated service account"]
            TS["tailscale serve: HTTPS :443"]
            RB["rogers-broker: HTTP 127.0.0.1:8443"]
            ST[("stateDir 0700")]
            CF["configDir: hosts.json, requesters.json"]
            AS["JSON Lines on stdout to system logger"]
            TS --> RB
            RB --- ST
            RB --- CF
            RB --> AS
        end
        subgraph ah ["Agent host, agent account"]
            MI["mint and identity key"]
        end
        subgraph th ["Target host"]
            SD["sshd with TrustedUserCAKeys, AuthorizedPrincipalsFile, RevokedKeys"]
        end
        subgraph vh ["Vault host (optional): gate account and release account"]
            VS["sshd: release account trusts the phone CA"]
            VR["rogers-vault serve: release socket only"]
            VS --> VR
        end
        PH["iPhone with Rogers"]
    end
    PH --> TS
    MI --> TS
    MI --> SD
    MI --> VS
    RB --> EXT["api.push.apple.com"]
    VR --> OPX["1Password"]
```

The broker and the agent run under different OS accounts. On a shared development machine they do not, and the isolation the design assumes is absent.

The vault host is drawn separately, but it need not be a separate machine. The baseline is the vault gate on the same host as the broker or a requester, under its own OS account, reached by SSH over loopback. A virtual machine or a container is the operator's choice and not a requirement. What the design relies on is account separation: the gate account holds the token, the release account can only ask the gate for what its certificate names, one item or the list, and agents are neither. Account separation fails against root, so the vault gate never shares a host with an account where agents can obtain root-equivalent access (SEC-002).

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
    class Phone {
        transportFingerprint
        caFingerprint
        revoked
    }
    class Requester {
        requesterId
        identityPublicKey
        access
    }
    class HostEntry {
        hostId
        kind
        address
        port
        caFingerprint
        accounts
    }
    class PolicyHost {
        hostId
        kind
        principalPrefix
        gateCommand
    }
    class PolicyRequester {
        requesterId
        allowedAccounts
        allowedSourceCIDRs
    }
    class AuditEvent {
        sequence
        event
        outcome
    }
    Requester "1" --> "*" Request : creates
    Request "1" --> "0..1" Certificate : issued as
    Phone "1" --> "*" Certificate : signs
    Request --> HostEntry : targets
    PolicyHost "1" *-- "*" PolicyRequester
    Request "1" --> "*" AuditEvent : produces
```

A host appears twice on purpose, and the two copies hold different things. `HostEntry` in the broker's manifest holds what discovery and routing need: the address, the phone CA, and the accounts when the operator restricts them. `PolicyHost` in the phone's policy holds what authority needs: the principal prefix, the requesters that may ask for the host, and their optional guardrails. Only the phone's copy decides what gets signed. The account and the source addresses of a certificate come from the request, inside its signed intent. The options and validity are in neither copy; they are fixed by the host's `kind`.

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
    B-->>P: 201 registered
    B-->>Op: Saved path, CA fingerprint, host and manifest instructions
    Op->>Op: Compare fingerprint on phone and terminal
    Op->>B: Name the CA fingerprint for a host in hosts.json, restart
    P->>B: GET /v1/approvals
    B-->>P: Requests for hosts that name this CA
```

Pairing lets the phone authenticate to the broker. It delivers no request until the operator names the phone's CA in the manifest, and it installs no SSH trust.

### 7.2 CA enrollment on hosts

```mermaid
sequenceDiagram
    actor Op as Operator
    participant P as Phone app
    participant W as Operator workstation
    participant T as Target host
    participant B as Broker
    P-->>Op: Show CA fingerprint
    P->>W: Export CA public key by share sheet, QR, or broker saved file
    Op->>W: ssh-keygen -lf, compare fingerprint with phone
    W->>T: Stage CA key, principals file, valid KRL
    W->>T: sshd -t and sshd -T -C
    W->>T: Reload sshd, keep recovery session open
    Op->>T: Test login with a phone-signed certificate
    Op->>T: Test wrong host, wrong account, wrong source all fail
    Op->>B: Edit hosts.json, restart broker
```

Enrollment is an explicit operator change on each host. A key the broker received is never trusted automatically.

### 7.3 Request authentication

```mermaid
sequenceDiagram
    participant C as Caller: mint or phone
    participant B as Broker auth middleware
    participant DB as State database
    C->>C: Build http-auth message: audience, key, method, target, ts, body hash
    C->>C: Sign with identity or transport key
    C->>B: Request with Authorization Rogers1 header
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

There is no nonce and no replay cache. Every route is read-only or idempotent, so a request replayed inside the 90-second window changes nothing.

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
    B->>B: Commit request, then emit audit event on stdout
    B-->>M: 201 pending
    opt APNs enabled
        B->>A: Push with opaque request ID
        A-->>P: Alert
    end
    M->>B: GET /v1/requests/ID?wait=30
    Op->>P: Open app
    P->>B: GET /v1/approvals then GET /v1/approvals/ID
    P->>P: Verify intent with policy key
    P->>P: Check host, requester, and guardrails in policy, derive the principal, take options from the shape
    P->>P: Render review from the resolved values
    Op->>P: Approve
    P->>P: Encode prefix with validity from now, decode it, compare with the review
    P->>SE: Sign prefix, biometric authorization
    SE-->>P: DER signature
    P->>P: Convert to mpints, assemble, verify, persist certificate
    P->>B: POST /v1/approvals/ID/result
    B->>B: Verify signature, leaf key, key ID, and CA against request and manifest
    B->>B: Commit artifact and issued state, then emit audit event
    B-->>P: 200
    B-->>M: 200 issued with certificate
    M->>M: Check leaf key and validity window, write certificate file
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
    P->>P: Same validation, policy, and review as online
    Op->>P: Approve
    P->>SE: Sign prefix, biometric authorization
    P->>P: Verify, persist certificate
    P-->>Op: Certificate file by share sheet
    Op->>M: mint offline complete
    M->>M: Check leaf key and validity window, run ssh
```

This path needs no broker and no APNs. It is the bootstrap and recovery route.

### 7.7 Secret release

```mermaid
sequenceDiagram
    actor Op as Operator
    participant M as mint
    participant B as Broker
    participant P as Phone app
    participant SE as Secure Enclave
    participant S as sshd on vault host
    participant G as Vault gate
    participant O as op CLI
    M->>B: POST /v1/requests for the vault host with item ID and name, signed intent
    B->>B: Verify intent and permissions, commit request, then emit audit event
    B-->>M: 201 pending
    P->>B: GET /v1/approvals/ID
    P->>P: Verify intent, resolve the vault host in policy
    P-->>Op: Item name, item ID, requester, login user, source addresses, reason, Expires with cert-only note
    Op->>P: Approve
    P->>P: Encode with forced command: release, item ID, encoded name; compare with the review
    P->>SE: Sign certificate with CA key, biometric authorization
    P->>B: POST /v1/approvals/ID/result with certificate
    B->>B: Verify signature, leaf key, key ID, and CA; commit issued state, then emit audit event
    B-->>M: 200 issued with certificate
    M->>S: ssh with certificate, no command
    S->>S: Check CA, principal, validity, source, revocation
    S->>G: Run forced command: rogers-vault release ITEM NAME
    G->>O: op item get, one read
    G->>G: Compare item name with approved name
    alt name matches
        G-->>M: Item JSON over the SSH channel
    else name differs or read failed
        G-->>M: Error category, no value
    end
```

The phone talks only to the broker. The broker takes no part in the read and never sees a value. The certificate is an ordinary one from section 7.4; only its forced command is specific to the item.

Listing the vault's item names follows the same sequence. The request names no item, the review is titled **List 1Password item names**, the forced command is the gate's `list` command, and the gate answers from `op item list` with IDs, names, and categories only.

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

The app has no policy import and no policy editor. The broker is never a source of phone policy, and neither is a file, the share sheet, a QR code, or a settings screen. Guardrails change the same way as the rest of the policy. Reinstalling the app keeps the enclave keys and the history.

### 7.9 Denial

```mermaid
sequenceDiagram
    actor Op as Operator
    participant M as mint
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

A denial issues nothing. The note travels only from the phone to the broker's stored decision to the owning requester; it enters no push, log, or audit event.

## 8. State machines

### 8.1 Request on the broker

```mermaid
stateDiagram-v2
    [*] --> pending: request stored
    pending --> issued: valid certificate stored
    pending --> denied: phone denial
    pending --> expired: deadline reached
    issued --> [*]
    denied --> [*]
    expired --> [*]
```

Queue state is not credential validity. A certificate signed just before `expired` still works until its own expiry.

### 8.2 Phone enrollment on the broker

```mermaid
stateDiagram-v2
    [*] --> registered: registration accepted in setup window
    registered --> revoked: operator revokes
    revoked --> [*]
```

A registered phone has no separate active state. It receives requests for exactly the hosts whose manifest entry names its CA.

### 8.3 Main screen on the phone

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

The main screen is the pending queue and nothing else. It shows no history, and there is no result screen between a decision and the remaining queue. The review state machine for one request is in [02 section 12](spec/02-ios-app.md).

## 9. Failure behavior

| Failure | Effect |
| --- | --- |
| Push not delivered | The request stays in the queue; the phone finds it on next open |
| Phone offline | The request stays pending, then expires |
| Broker down | No new online issuance; existing certificates keep working; the offline path remains |
| Upload response lost | The phone retries with the same stored artifact; the broker accepts it idempotently |
| Request expires during review | The phone refuses to sign; if it already signed, the broker rejects the upload and the phone reports a signed, undelivered certificate |
| Request decided or expired while its review is open | The phone leaves the review, says why, and returns to the remaining queue; a refresh never swaps the request under an active biometric prompt or denial dialog |
| Denial upload fails | The request stays visible as denied and undelivered, with its note; a retry sends the same decision, and the request cannot be approved afterwards |
| `mint` interrupted while a request is pending | `mint` deletes its key and sends nothing; the request waits until it is decided or expires, and a certificate approved afterwards is unusable |
| Vault gate or `op` fails during a release | The requester gets an error category and no value; it may retry with the same certificate until it expires |
| Item renamed between request and release | The vault gate refuses with `name-mismatch`; a new request with the new name is required |
| System logger stopped or unavailable | Issuance can continue; log events may be lost and Rogers keeps no spool |
| Audit stdout write fails or blocks | Bounded stderr diagnostic; committed state remains valid; bounded waits and buffering prevent indefinite blocking |
| Phone lost or biometrics re-enrolled | The phone CA is unusable; the independent recovery path provides access while a new CA is enrolled |
| CA key deleted on phone | Hosts still trust the old public key until the operator removes it |

## 10. What the broker stores

| Material | Purpose | Storage |
| --- | --- | --- |
| Phone public keys and enrollment records | Authenticate phones; verify results | State database and `phone-ca/` files |
| Requester public keys and permissions | Authenticate and authorize requesters | `requesters.json` |
| Host manifest | Discovery, routing to the phone, and result checks | `hosts.json` |
| Requests, certificates, decision state, denial notes | Queue and delivery | State database |
| APNs provider key | Send wake-ups when push is enabled | Private file from the operator's Apple account |
| Audit events | Correlation and operator investigation | Emitted on stdout; stored only by the system logger |

It does not store the privileged CA private key, requester private keys, TLS keys, a 1Password credential, or secret values. The 1Password token lives only on the vault host, in a file that only the gate account can read.

Backups of the state directory hold no signing key, but they still need protection against tampering and disclosure.

A certificate is public and useless without its private key, so authenticated HTTPS is enough to deliver it. Encrypting certificates end to end would add metadata privacy only. `mint` does not verify the CA signature: a certificate the phone did not sign for that leaf key fails at `sshd`, which is the verifier that matters.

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

### 11.3 How secrets are released

| Option | What happens | Attraction | Why not chosen for v1 |
| --- | --- | --- | --- |
| SSH certificate with a forced command, to a separate vault gate (chosen) | The phone signs an ordinary certificate whose forced command prints one item | No second protocol, key, or state machine; the broker holds no 1Password credential | The vault host becomes the thing to protect |
| Broker reads the vault after a phone-signed grant | The broker holds the token, verifies a grant, and returns values over its API | One fewer process | The broker can read the vault without the phone; needs an approval key, a grant format, and a redemption state machine |
| Each item listed in phone policy | Each releasable item is listed in advance with a fixed command | Names come from trusted policy | Every new secret needs a policy change; too inflexible |
| One generic certificate; the requester passes the item at login | The certificate allows any item for its lifetime | Simplest policy | The operator cannot see which item is released, and one approval covers the whole vault |
| Item names served over HTTP by the vault gate | Requesters list names without an approval | No phone prompt for a list | An unauthenticated listener on the host that holds the token, plus a TLS proxy and network rules to contain it |
| Phone looks the item name up at the vault gate | The phone fetches the name before review | The name is verified before approval | A second network peer and a reachability dependency for the phone; the gate-side name check gives the same guarantee at release |
| Field-level or multi-vault selection | The request names fields or a vault | Finer least privilege | More protocol surface; organizing the vault into single-purpose items achieves the same |
