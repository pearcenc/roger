# Roger specification: overview

Roger lets one operator approve short-lived SSH access and 1Password secret releases from an iPhone. It is built for a single homelab: one operator, one phone, a handful of hosts and agents. The phone is the SSH certificate authority: its Secure Enclave key signs OpenSSH user certificates for keys that agents generate and keep. A self-hosted broker queues requests and relays results; it never holds the privileged CA key. A secret release needs no host: after an approval the phone itself reads the named item from 1Password and sends it to the requester sealed, so that the broker relays it without being able to read it.

This specification describes Roger 0.1's current behavior. Software release
version 0.1.0 is independent of the version-1 wire protocol. The
[issue tracker](../../issues/README.md) lists open work in priority order.
Validation procedures are in [the testing guide](../testing/README.md).

## Documents

| Document | Contents |
| --- | --- |
| [Architecture](../architecture.md) | Components, trust boundaries, deployment, UML sequence, state, and class diagrams |
| [01 Protocol](01-protocol.md) | Byte formats, signatures, HTTP API, state machines, file formats |
| [02 iOS app](02-ios-app.md) | SwiftUI app, shown to the operator as Roger, and `RogerCore` library |
| [03 Broker and roger](03-broker.md) | Go broker service and `roger` requester CLI |
| [04 SSH policy and hosts](04-ssh-policy-and-hosts.md) | Certificate shape, real enforcement limits, host enrollment, rotation |
| [05 Secret release](05-secret-release.md) | Optional: the phone holds a 1Password token, reads an approved item itself, and returns it sealed to the requester |
| [AWS phone SSO check](08-aws-sso-check.md) | Explicit runtime OIDC compatibility check; physical callback/MFA observation remains open |
| [AWS local keys](09-aws-local-keys.md) | Local-only isolated enclave key staging and X.509 certificates; no usable AWS enrollment |
| [AWS intent codec](07-aws-intent.md) | AWS profile proposals, library contracts and local profile/grant Settings; no AWS credential release yet |
| [06 Audit and logging](06-audit-logging.md) | Audit events, service JSONL output, system logger collection |
| [Go best practices](../go-best-practices.md) | Engineering standard for all Go code |
| [Testing](../testing/README.md) | Automated suites, public fixtures and reusable harnesses |
| [Device validation](../testing/device.md) | Reusable phone, broker and requester verification |

## Proposed extensions

The [AWS Roles Anywhere design draft](proposed/aws-roles-anywhere.md) records
proposed contracts for runtime phone enrollment and temporary credential release.
It is not part of the implemented 0.1 specification; implementation and validation
are tracked in [#0012](../../issues/0012-feature-med-paused-aws-roles-anywhere.md).

## Conventions

The words MUST, MUST NOT, SHOULD, SHOULD NOT, and MAY carry their RFC 2119 meanings. Each normative requirement has an ID: three letters, a hyphen, three digits. The prefix names the owning document:

| Prefix | Document |
| --- | --- |
| `PRO` | 01 Protocol |
| `IOS` | 02 iOS app |
| `BRK`, `MNT` | 03 Broker and roger |
| `SSH` | 04 SSH policy and hosts |
| `SEC` | 05 Secret release |
| `AUD` | 06 Audit and logging |

Requirement IDs anchor the implementation contracts and regression tests. A change to a requirement updates the affected code, tests and specifications together. IDs are never reused: when a requirement is removed its ID is retired, so the numbering has gaps.

The project and iPhone app are named **Roger**. The repository and Go module use `roger`, the SwiftPM app target is `Roger`, the shared Swift library is `RogerCore`, and the broker binary is `roger-broker`. Bundle IDs use `<prefix>.roger`; protocol domain tags and certificate key IDs begin with `roger`. This naming applies to source, build artifacts, configuration examples and shared fixtures.

Examples use placeholder identities (`broker.example`, `storage-01`, `agent-host-03`). No requirement depends on the author's infrastructure, Apple account, or other repositories. Bundle identifiers, Apple teams, APNs credentials, broker addresses, requester identities, and inventory are deployment configuration.

## Scope

In scope for 0.1:

- An iPhone app, shown to the operator as Roger, that holds a Secure Enclave P-256 SSH user CA, presents pending requests as its main screen, reviews typed requests, and constructs and signs OpenSSH user certificates for Ed25519 leaf keys.
- Optional secret release by the same app: it holds a 1Password service-account token for one vault under a Secure Enclave key, and after an approval it reads one whole item, or the list of item names, with 1Password's own SDK core and seals the result to the requester.
- A Go broker that authenticates phones and requesters, stores a durable request queue, relays results, sends optional APNs wake-ups, and emits audit events as JSON Lines on stdout for the system logger.
- A Go CLI, `roger`, that generates an ephemeral key, requests a certificate, and runs `ssh`, or requests a secret and opens the sealed result.
- Online certificate approvals over a tailnet HTTPS broker, with foreground polling and automatic result return. Approval files are not supported.
- One fixed certificate shape: an interactive shell on an SSH host.

Out of scope for 0.1:

- Server-side enforcement of single-use certificates, per-command approval, or hard session deadlines.
- Host certificates and host CA management.
- Command or session recording.
- A 1Password credential anywhere but the phone: no vault gate, no `op` on a host, and no token on the broker or a requester.
- A person's 1Password account on the phone, writing to 1Password, and unattended 1Password reads. The phone uses a read-only service-account token and may retain its authenticated client until app close, with fresh biometric key authorization for every read.
- Release of individual fields within an item, more than one vault per vault entry, and any limit on how long or how often a released value is used.
- Authenticating a sealed result to the requester.
- Offline approvals and file exchange for any approval kind.
- YubiKey PIV signing over NFC.
- Profiles, and any certificate limited to one named command on an ordinary host. That needs a dispatcher on every host, which v1 does not define.
- Forced commands, and port, agent, and X11 forwarding. The codec cannot encode those options.
- Importing broker/file policies or editing bundled host inventory and bootstrap guardrails at run time. New requester identities and host grants can be approved on the phone without rebuilding.
- Automatic and bulk approval. A policy that restricts nothing means the operator decides each request, never that a request is approved without review.
- Any CA held by the broker, including an automatic read-only diagnostics issuer.
- Cancelling a pending request. A request ends when it is decided or expires.
- Audit files, rotation, retention, and direct export to a logging service. The operator pipes the JSON Lines stream wherever it should go.
- The phone as an SSH client. A leaf key generated and kept on the phone for the phone's own logins is a separate use case.
- TLS termination, certificate issuance, and renewal. The operator supplies an HTTPS endpoint; the reference deployment uses Tailscale Serve.

## The four flows

Roger has four independent flows. Each changes a different kind of trust, and none implies another.

1. **Pairing.** A fresh broker accepts its first phone automatically. The operator types its HTTPS URL into the phone, which registers its public keys and sets up notifications. The first phone becomes the default route for configured hosts; pairing installs no SSH trust.
2. **CA enrollment.** The operator verifies the phone CA fingerprint and deploys trust and host-qualified principals to SSH hosts.
3. **Issuance.** An agent submits an ephemeral public key; the phone reviews and signs; the agent receives a certificate.
4. **Authentication.** The agent proves possession of its private key to `sshd`, which checks the certificate against local policy.

Secret release stands beside these four and shares only the request queue with them. A requester asks for an item; the phone reviews the request; after an approval the phone reads the item from 1Password and returns it sealed. It issues no certificate and involves no host. It adds a trust change of its own, token enrollment: the operator enters a 1Password service-account token on the phone, and from then on the phone can read that vault.

## Glossary

| Term | Meaning |
| --- | --- |
| Operator | The person who runs the broker, owns the phone, and configures hosts |
| Phone | The iPhone running the app, which the operator sees as Roger |
| Broker | The `roger-broker` service |
| Requester | An enrolled machine identity that submits requests, usually an agent running `roger` |
| Account | The SSH login user that a certificate request names; one per request |
| Leaf key | The ephemeral Ed25519 key pair `roger` generates for one certificate request |
| CA key | The phone's Secure Enclave P-256 key that signs SSH user certificates |
| Transport key | The phone's Secure Enclave P-256 key that authenticates HTTP requests |
| Requester identity key | A requester's long-lived Ed25519 key for HTTP authentication and intent signatures |
| Intent | The requester-signed canonical statement of what is requested |
| Certificate shape | The one set of certificate options Roger issues for shell access, with a source restriction and a signed, bounded login window |
| Host manifest | The broker's operator-edited list of hosts and vault entries, the accounts that may be requested on each host where it restricts them, and the phone CA that serves each, used for discovery and routing |
| Phone policy | The phone's own trusted list of requester keys, the requesters that may ask for each host or vault entry, each host's unique ID, optional guardrails, and each vault entry's 1Password vault ID; bootstrapped at build time and extended by explicit local requester enrollment. It never holds a token |
| Guardrail | An optional phone-policy list, `allowedAccounts` or `allowedSourceCIDRs`, that bounds what a requester may ask for on a host. Absent, it restricts nothing and the operator decides; empty, it permits nothing |
| Denial note | Optional text the operator types when denying, returned to the requester as `denialReason` |
| Vault entry | The manifest and policy entry of kind `vault`. It stands for one 1Password vault that the phone can read; it is not a machine |
| Item | One 1Password vault item, the unit of release; identified by ID and shown to the operator by name |
| Service-account token | The 1Password credential that reads one vault. The operator enrolls it on the phone at run time; it exists nowhere else in Roger |
| Token key | A Secure Enclave P-256 key on the phone, one per vault entry, that decrypts that entry's token and needs biometrics for every use |
| 1Password core | 1Password's own SDK core, a WebAssembly module, which the app runs in an interpreter to sign in and read items |
| Secret request | A request for a vault entry: one item, or the list of item names |
| Recipient key | The ephemeral X25519 key pair `roger` generates for one secret request |
| Sealed result | The phone's answer to a secret request, encrypted with HPKE to the recipient key; the broker relays it and cannot open it |
| Audience | The broker's advertised HTTPS origin, bound into every signature |

## Decisions resolved by this specification

These decisions constrain the current implementation. A behavior change updates its contract and tests together.

| # | Question | Decision | Reason |
| --- | --- | --- | --- |
| D1 | Who constructs the certificate? | The phone | Policy authority stays with the approver; the phone never signs opaque bytes |
| D2 | Broker and CLI language | Go | Mature SSH certificate library, simple static deployment |
| D3 | Go code location | One Go module at the repository root with `cmd/roger-broker` and `cmd/roger` | Broker and `roger` share wire and verification packages |
| D4 | API authentication | Per-request signatures: Ed25519 for requesters, P-256 for the phone transport key | No bearer secrets stored on the broker; requesters already need a signing key for intents |
| D5 | Canonical encoding for signatures | SSH wire primitives with a leading domain tag | One codec on both sides; no signature ever covers JSON |
| D6 | Application signature format | Raw 64-byte Ed25519, or raw 64-byte `r‖s` for P-256 | Fixed width, trivial to verify in Go and CryptoKit |
| D7 | Phone authority after registration | First paired phone is the durable default for configured hosts without an explicit CA fingerprint | Explicit host routing overrides the default; phone policy, requester enrollment and deployed SSH trust still govern access |
| D8 | Broker identity authentication | Normal HTTPS validation of the typed broker origin; no pairing QR code or mTLS | The operator supplies a stable HTTPS endpoint |
| D9 | Phone policy source | Bundled host inventory and bootstrap guardrails, plus phone-approved requester identities and host grants | The broker can propose an identity but cannot create local trust; enrollment is durable and scoped to the broker origin |
| D10 | Broker storage | SQLite in WAL mode through a pure-Go driver, plus protected files | Portable across macOS and Linux service accounts without cgo |
| D11 | Idempotency key | The requester-chosen request ID | It is already random and bound into the intent |
| D12 | Requester provenance | An enrolled intent signature is mandatory; unsigned requests cannot be approved | A compromised broker cannot relabel a request as a known machine |
| D13 | Certificate validity | 300 to 21,600 signed seconds from approval, with 60 seconds backdating. The CLI defaults to 1,200 seconds | The operator reviews the bounded login window |
| D14 | `RogerCore` dependencies | Foundation and CryptoKit only; the one third-party package, WasmKit, is confined to `OnePasswordCore` | CryptoKit supplies hashing, signature verification, and HPKE sealing on macOS and iOS; key use and vault reads stay injected |
| D15 | Minimum iOS | iOS 18.0 | Observation and current SwiftUI; earlier versions are untested |
| D16 | Diagram notation | Mermaid UML in Markdown | Renders in common repository viewers without a build step |
| D17 | Secret release mechanism | The phone holds the 1Password token and, after an approval, reads the item itself and returns it sealed through the broker | No vault host to build, isolate, and protect; every read needs the operator present; the broker holds no 1Password credential |
| D18 | Unit of release | A whole item from the vault entry's single vault | No field selectors and no vault identifiers in the protocol |
| D19 | Which items can be requested | Any item in the vault; the request names it and the operator decides | Listing items in phone policy in advance is too inflexible |
| D20 | Item name on the review screen | Carried in the signed request and shown by the phone, which contacts no one before the decision; after approval the phone refuses to release an item whose name does not match | Looking the name up first would spend the token, and so an approval, before the operator has seen the request |
| D21 | How the phone runs 1Password's client | 1Password's SDK core, the WebAssembly module from its Go SDK, pinned by digest and run in an interpreter inside the app | 1Password publishes no iOS library; the core is the code its own SDKs run, so Roger implements none of 1Password's cryptography |
| D22 | What a certificate permits | One fixed shape, an interactive shell; no profiles | One operator and one homelab need no permission language, and a fixed shape cannot be widened by a policy mistake |
| D23 | How item names are listed | By the phone, after an approval, sealed to the requester like an item | Item names can be sensitive, and nothing but the phone holds a credential that can read them |
| D24 | Who verifies a certificate before use | The phone after signing, the broker on upload, and `sshd` at login; `roger` pins no CA | Only `sshd` is a security boundary. The broker's check feeds the audit record; a pinned CA in `roger` would be a second copy of trust to rotate |
| D25 | Replay protection for HTTP requests | A 90-second timestamp window and no nonce cache | Approval decisions are immutable and idempotent; catalog mutations are last-write-wins within the authentication window |
| D26 | Audit delivery | Running services emit JSON Lines directly on stdout for the system logger; diagnostics go to stderr | Collection, rotation, retention, and processing belong to the system logger; Roger has no audit spool or replay cursor and does not promise crash-atomic log delivery |
| D27 | Source addresses | Named by the requester in the signed request, shown in full on the review, and always encoded as `source-address`; phone policy may bound them with an optional guardrail | The operator reviews the actual values instead of trusting a list written in advance, and a guardrail remains where a fixed bound is wanted |
| D28 | Account and source guardrails | Optional `allowedAccounts` and `allowedSourceCIDRs` per host and requester in phone policy; absent means unrestricted and operator-decided, empty means nothing | A restriction is a guardrail, not a prerequisite for every approval; requester enrollment and intent verification stay mandatory |
| D29 | Principal | Derived by the phone as the host's unique `id`, a colon, and the reviewed account; never taken from the request | A certificate carries principals, not login names; derivation keeps principals host-qualified when accounts are not listed in advance |
| D30 | Denial | Deny opens a dialog with an optional note of up to 4096 bytes, returned to the owning requester as `denialReason` beside the denial code | The agent learns why and can change course, through the one existing decision lifecycle. The note guides; it grants nothing (PRO-048) |
| D31 | Main screen | The pending queue: an empty state for none, the review itself for one, a list for several; no result screen and no history there | The app is an approval surface, and one pending request should cost no extra tap |
| D32 | App name | The app's visible name is Roger; identifiers, targets, binaries, and domain tags stay Roger | A display name must never replace the CA or invalidate pairing |
| D33 | Where the 1Password token lives | On the phone only, encrypted to a Secure Enclave key that needs current biometrics for every use; entered at run time by paste or QR code, never built in | Decompiling the app yields no token, each install has its own revocable service account, and a read cannot happen without the operator. The cost is accepted: the token is in app memory during a read, and an extracted token works without the phone |
| D34 | How a released item reaches the requester | Sealed by the phone with HPKE to an X25519 key that the requester made for that one request and bound into its signed intent; relayed by the broker | The broker and the network see ciphertext only; no second channel between phone and requester is needed |
| D35 | Proof of who sealed a result or made a denial | None in v1: the phone signs neither a sealed result nor a denial decision, and `roger` holds no phone key | A phone key enrolled on every requester would be a second copy of trust to rotate, as with D24. A compromised broker can therefore fabricate a result, a denial code, or a denial note, and can never read a real result |
| D36 | 1Password session lifetime | Lazily load one interpreter and retain authenticated clients per vault entry/token generation until app close; every read still needs fresh biometric key authorization. Evict clients on token changes, forgetting, policy/key invalidation or authentication failure | Avoid repeated sign-in cost while retaining per-read operator approval. Live session keys remain in app memory between approvals |
| D37 | How released values reach the requester's work | Only into the environment or private files of the one command that `roger secrets exec` runs; `roger` never prints a value of its own accord, and it redacts bound values of 8 bytes or more from the command's output, warning when a shorter value cannot be redacted | Requesters are LLM agents whose tool runners capture output into a model's context and the provider's logs. Nothing a person needs is lost: the operator reads items in 1Password itself |
| D38 | How `roger` checks a host key | Against its own known-hosts file, keyed by Roger host ID through `HostKeyAlias`, never by the broker-supplied address | Binds the key to the host the operator approved, so a broker cannot redirect a login to another known host; the cost is one line per host ID on each requester |
| D39 | Authorization for Replace token and Forget token | Face ID, with no passcode fallback | Anyone holding the unlocked phone could otherwise remove the token, or swap in one of their own, without the operator |
| D40 | Address family | IPv4 only in v1: CIDRs are IPv4, and `roger` connects to hosts over IPv4 | A homelab tailnet gives every node an IPv4 address; one canonical form keeps source addresses, intents and certificates byte-identical across Swift and Go. IPv6 would need its own canonical text form and test vectors |
| D41 | App signing and distribution | Source only. Each operator builds with development signing under their own paid Apple Developer account and installs with `devicectl`; `signing/setup.sh` configures a fresh clone, and the app's keys live in one keychain access group, `<TEAM_ID>.<BUNDLE_ID>` | One operator and one phone need no distribution channel, and no binary is shared that someone else's account signed. The keys are bound to the team and bundle IDs, so those are fixed per installation and `build.sh` refuses an accidental change |

## What approval does and does not mean

These boundaries shape every screen and document. Implementations MUST NOT claim more.

- The Secure Enclave protects key extraction. App code still decides what bytes to sign. The design trusts the installed app and its build path.
- The Secure Enclave protects the 1Password token only at rest. During every approved read the plaintext token, and then the item, are in the app's memory. An extracted token reads the vault from anywhere until the service account is deleted.
- A compromised broker can lie about inventory and can drop, delay, or withhold requests. It cannot alter a request, because the requester's signature covers every field the phone shows, and phone-side construction prevents hidden certificate fields. Neither makes a requester's own claims true.
- An intent signature authenticates a machine identity. It does not prove an uncompromised agent or a truthful reason.
- The login user and the source addresses on the review are what the requester asked for, covered by its signature. The phone shows them and can bound them with guardrails; it does not choose them. A broad source range restricts little, and `0.0.0.0/0` restricts nothing.
- A certificate names a principal, not a login user. Approval creates no account and overrides neither `sshd` nor operating-system permissions: the target host decides which accounts accept which principals.
- A policy dimension with no guardrail is not automatic approval. Every request needs the operator's decision and a biometric authorization.
- The broker's acknowledgment of a decision is not evidence of a login or of a secret received. The app never claims that a host accepted a certificate or that a requester opened a result.
- A denial note is the approver's guidance to the requester, and an agent may act on it (D30). It carries no authority: it grants nothing, no tool executes or evaluates it, and it is not signed by the phone, so it is only as trustworthy as the broker that relays it.
- A certificate approval is not a per-command or single-login approval. A valid certificate can authenticate repeatedly until it expires.
- A shell certificate grants whatever its account can do, including any `sudo` the account has. Roger restricts where and when the login can happen, not what it does.
- Certificate expiry does not end sessions or running jobs.
- A service that can deploy arbitrary SSH trust changes can bypass this CA. The configuration deployment path needs its own protection.
- Secret release trusts the phone with a token that can read the whole vault. Approval does not survive compromise of the app, of its build path, or of the phone at the moment of a read, and it does not survive extraction of the token. It does survive broker compromise, in that the broker can never read an item.
- A sealed result is confidential, not authenticated. A compromised broker cannot read a released item, but it can hand a requester values of its own making.
- One approval is one read of one item. The released values stay usable for as long as the upstream credential lives; Roger does not expire them.
- The item name on the review screen is the requester's claim. The phone does not verify it before the decision. It does afterwards, by refusing to release an item whose name does not match.

## Accepted known limitations

In addition to the approval limits above, 0.1 accepts shell-created persistent access, requester-chosen source addresses bounded only by review and optional guardrails, mistakes in host principals files, and sealed results and denials that do not prove their sender. Roger does not prevent an approved account from installing alternate access, does not pin a requester to a source address, cannot check that each host admits only its own principals, and does not authenticate the phone to a requester. A compromised broker can fabricate a secret or a denial note; it cannot read a real secret. See [04, Known limitations](04-ssh-policy-and-hosts.md#3-known-limitations). These are documented boundaries, not planned additions to 0.1 enforcement.
