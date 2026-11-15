# Roger specification: overview

Roger lets one operator approve short-lived SSH access and 1Password secret releases from an iPhone. It is built for a single homelab: one operator, one phone, a handful of hosts and agents. The phone is the SSH certificate authority: its Secure Enclave key signs OpenSSH user certificates for keys that agents generate and keep. A self-hosted broker queues requests and relays results; it never holds the privileged CA key. A secret release needs no host: after an approval the phone itself reads the named item from 1Password and sends it to the requester sealed, so that the broker relays it without being able to read it.

This specification replaces the design notebook of 2026-11-10 to 2026-11-12 and incorporates the findings of the iPhone spike that closed on 2026-11-12 and of the 1Password spike of 2026-11-13. These documents define the target system. M1 completed the canonical wire formats, signed messages, certificate encoding and verification, and real Linux OpenSSH interoperability. M2 now implements enclave signing, a durable authenticated broker, online `roger`, and foreground phone polling on branch `m2`; its revised physical-phone exit remains pending. The operator removed file-based approvals in favor of the tailnet HTTPS flow ([scope change](../testing/m2-scope.md)). The spikes' throwaway code is kept under [`scratch/`](../../scratch/README.md) for reference; it is not the implementation and not a starting point for one (see [Spike findings](#spike-findings)).

## Documents

| Document | Contents |
| --- | --- |
| [Architecture](../architecture.md) | Components, trust boundaries, deployment, UML sequence, state, and class diagrams |
| [01 Protocol](01-protocol.md) | Byte formats, signatures, HTTP API, state machines, file formats |
| [02 iOS app](02-ios-app.md) | SwiftUI app, shown to the operator as Roger, and `RogerCore` library |
| [03 Broker and roger](03-broker.md) | Go broker service and `roger` requester CLI |
| [04 SSH policy and hosts](04-ssh-policy-and-hosts.md) | Certificate shape, real enforcement limits, host enrollment, rotation |
| [05 Secret release](05-secret-release.md) | Optional: the phone holds a 1Password token, reads an approved item itself, and returns it sealed to the requester |
| [06 Audit and logging](06-audit-logging.md) | Audit events, service JSONL output, system logger collection |
| [Go best practices](../go-best-practices.md) | Engineering standard for all Go code |
| [Test specification](../testing/test-spec.md) | Test levels, fixtures, case catalog, traceability |
| [Device E2E scenario](../testing/e2e-device.md) | End-to-end runbook using the developer's iPhone |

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

Every requirement is covered by at least one test case in the [test specification](../testing/test-spec.md). A change to a requirement MUST update the covering tests in the same change. IDs are never reused: when a requirement is removed its ID is retired, so the numbering has gaps.

The project and iPhone app are named **Roger**. The repository and Go module use `roger`, the SwiftPM app target is `Roger`, the shared Swift library is `RogerCore`, and the broker binary is `roger-broker`. Bundle IDs use `<prefix>.roger`; protocol domain tags and certificate key IDs begin with `roger`. This naming applies to source, build artifacts, configuration examples and shared fixtures.

Examples use placeholder identities (`broker.example`, `storage-01`, `agent-host-03`). No requirement depends on the author's infrastructure, Apple account, or other repositories. Bundle identifiers, Apple teams, APNs credentials, broker addresses, requester identities, and inventory are deployment configuration.

## Scope

In scope for v1:

- An iPhone app, shown to the operator as Roger, that holds a Secure Enclave P-256 SSH user CA, presents pending requests as its main screen, reviews typed requests, and constructs and signs OpenSSH user certificates for Ed25519 leaf keys.
- Optional secret release by the same app: it holds a 1Password service-account token for one vault under a Secure Enclave key, and after an approval it reads one whole item, or the list of item names, with 1Password's own SDK core and seals the result to the requester.
- A Go broker that authenticates phones and requesters, stores a durable request queue, relays results, sends optional APNs wake-ups, and emits audit events as JSON Lines on stdout for the system logger.
- A Go CLI, `roger`, that generates an ephemeral key, requests a certificate, and runs `ssh`, or requests a secret and opens the sealed result.
- Online certificate approvals over a tailnet HTTPS broker, with foreground polling and automatic result return. Approval files are not supported.
- One fixed certificate shape: an interactive shell on an SSH host.

Out of scope for v1:

- Server-side enforcement of single-use certificates, per-command approval, or hard session deadlines.
- Host certificates and host CA management.
- Command or session recording.
- A 1Password credential anywhere but the phone: no vault gate, no `op` on a host, and no token on the broker or a requester.
- A person's 1Password account on the phone, writing to 1Password, and unattended 1Password reads. The phone uses a read-only service-account token and may retain its authenticated client until app close, with fresh biometric key authorization for every read.
- Release of individual fields within an item, more than one vault per vault entry, and any limit on how long or how often a released value is used.
- Authenticating a sealed result to the requester.
- Offline approvals and file exchange for any approval kind.
- YubiKey PIV signing over NFC. It remains an unverified future track and blocks nothing.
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
| Certificate shape | The one fixed set of certificate options and validity that Roger issues: an interactive shell, with a source restriction, for 300 seconds |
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

The notebook left several choices open. This specification fixes them so implementation can begin. Each is a default to validate, and the experiments in the test specification can overturn it.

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
| D13 | Certificate validity | 300 seconds from approval, with 60 seconds backdating; fixed constants | Measure usability before relaxing |
| D14 | `RogerCore` dependencies | Foundation and CryptoKit only; the one third-party package, WasmKit, is confined to `OnePasswordCore` | CryptoKit supplies hashing, signature verification, and HPKE sealing on macOS and iOS; key use and vault reads stay injected |
| D15 | Minimum iOS | iOS 18.0 | Observation and current SwiftUI; earlier versions are untested |
| D16 | Diagram notation | Mermaid UML in Markdown | Renders in common repository viewers without a build step |
| D17 | Secret release mechanism | The phone holds the 1Password token and, after an approval, reads the item itself and returns it sealed through the broker | No vault host to build, isolate, and protect; every read needs the operator present; the broker holds no 1Password credential. The spike of 2026-11-13 showed that the phone can do it |
| D18 | Unit of release | A whole item from the vault entry's single vault | No field selectors and no vault identifiers in the protocol |
| D19 | Which items can be requested | Any item in the vault; the request names it and the operator decides | Listing items in phone policy in advance is too inflexible |
| D20 | Item name on the review screen | Carried in the signed request and shown by the phone, which contacts no one before the decision; after approval the phone refuses to release an item whose name does not match | Looking the name up first would spend the token, and so an approval, before the operator has seen the request |
| D21 | How the phone runs 1Password's client | 1Password's SDK core, the WebAssembly module from its Go SDK, pinned by digest and run in an interpreter inside the app | 1Password publishes no iOS library; the core is the code its own SDKs run, so Roger implements none of 1Password's cryptography |
| D22 | What a certificate permits | One fixed shape, an interactive shell; no profiles | One operator and one homelab need no permission language, and a fixed shape cannot be widened by a policy mistake |
| D23 | How item names are listed | By the phone, after an approval, sealed to the requester like an item | Item names can be sensitive, and nothing but the phone holds a credential that can read them |
| D24 | Who verifies a certificate before use | The phone after signing, the broker on upload, and `sshd` at login; `roger` pins no CA | Only `sshd` is a security boundary. The broker's check feeds the audit record; a pinned CA in `roger` would be a second copy of trust to rotate |
| D25 | Replay protection for HTTP requests | A 90-second timestamp window and no nonce cache | Every route is read-only or idempotent, so a replay changes nothing |
| D26 | Audit delivery | Running services emit JSON Lines directly on stdout for the system logger; diagnostics go to stderr | Collection, rotation, retention, and processing belong to the system logger; Roger has no audit spool or replay cursor and does not promise crash-atomic log delivery |
| D27 | Source addresses | Named by the requester in the signed request, shown in full on the review, and always encoded as `source-address`; phone policy may bound them with an optional guardrail | The operator reviews the actual values instead of trusting a list written in advance, and a guardrail remains where a fixed bound is wanted |
| D28 | Account and source guardrails | Optional `allowedAccounts` and `allowedSourceCIDRs` per host and requester in phone policy; absent means unrestricted and operator-decided, empty means nothing | A restriction is a guardrail, not a prerequisite for every approval; requester enrollment and intent verification stay mandatory |
| D29 | Principal | Derived by the phone as the host's unique `id`, a colon, and the reviewed account; never taken from the request | A certificate carries principals, not login names; derivation keeps principals host-qualified when accounts are not listed in advance |
| D30 | Denial | Deny opens a dialog with an optional note of up to 4096 bytes, returned to the owning requester as `denialReason` beside the denial code | The agent learns why and can change course, through the one existing decision lifecycle. The note guides; it grants nothing (PRO-048) |
| D31 | Main screen | The pending queue: an empty state for none, the review itself for one, a list for several; no result screen and no history there | The app is an approval surface, and one pending request should cost no extra tap |
| D32 | App name | The app's visible name is Roger; identifiers, targets, binaries, and domain tags stay Roger | A display name must never replace the CA or invalidate pairing |
| D33 | Where the 1Password token lives | On the phone only, encrypted to a Secure Enclave key that needs current biometrics for every use; entered at run time by paste or QR code, never built in | Decompiling the app yields no token, each install has its own revocable service account, and a read cannot happen without the operator. The cost is accepted: the token is in app memory during a read, and an extracted token works without the phone |
| D34 | How a released item reaches the requester | Sealed by the phone with HPKE to an X25519 key that the requester made for that one request and bound into its signed intent; relayed by the broker | The broker and the network see ciphertext only; no second channel between phone and requester is needed |
| D35 | Proof of who sealed a result or made a denial | None in v1: the phone signs neither a sealed result nor a denial decision, and `roger` holds no phone key. Reconsidered and kept on 2026-11-13 | A phone key enrolled on every requester would be a second copy of trust to rotate, as with D24. A compromised broker can therefore fabricate a result, a denial code, or a denial note, and can never read a real result |
| D36 | 1Password session lifetime | Revised operator decision, 2026-11-14: lazily load one interpreter and retain authenticated clients per vault entry/token generation until app close; every read still needs fresh biometric key authorization. Evict clients on token changes, forgetting, policy/key invalidation or authentication failure | Avoid repeated sign-in cost while retaining per-read operator approval. Live session keys remain in app memory between approvals |
| D37 | How released values reach the requester's work | Only into the environment or private files of the one command that `roger secrets exec` runs; `roger` never prints a value of its own accord, and it redacts bound values of 8 bytes or more from the command's output, warning when a shorter value cannot be redacted | Requesters are LLM agents whose tool runners capture output into a model's context and the provider's logs. Nothing a person needs is lost: the operator reads items in 1Password itself |
| D38 | How `roger` checks a host key | Against its own known-hosts file, keyed by Roger host ID through `HostKeyAlias`, never by the broker-supplied address | Binds the key to the host the operator approved, so a broker cannot redirect a login to another known host; the cost is one line per host ID on each requester |
| D39 | Authorization for Replace token and Forget token | Face ID, with no passcode fallback | Anyone holding the unlocked phone could otherwise remove the token, or swap in one of their own, without the operator |
| D40 | Address family | IPv4 only in v1: CIDRs are IPv4, and `roger` connects to hosts over IPv4 | A homelab tailnet gives every node an IPv4 address; one canonical form keeps source addresses, intents and certificates byte-identical across Swift and Go. IPv6 would need its own canonical text form and test vectors |
| D41 | App signing and distribution | Source only. Each operator builds with development signing under their own paid Apple Developer account and installs with `devicectl`; `signing/setup.sh` configures a fresh clone, and the app's keys live in one keychain access group, `<TEAM_ID>.<BUNDLE_ID>` | One operator and one phone need no distribution channel, and no binary is shared that someone else's account signed. The keys are bound to the team and bundle IDs, so those are fixed per installation and `build.sh` refuses an accidental change |

D27 through D29 came from the first spike as agreed behavior. D17, D21, and D33 follow from the second. Their exact schemas were defaults until the operator agreed them on 2026-11-13; see [Agreed specification choices](#agreed-specification-choices).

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

In addition to the approval limits above, v1 accepts shell-created persistent access, requester-chosen source addresses bounded only by review and optional guardrails, mistakes in host principals files, and sealed results and denials that do not prove their sender. Roger does not prevent an approved account from installing alternate access, does not pin a requester to a source address, cannot check that each host admits only its own principals, and does not authenticate the phone to a requester. A compromised broker can fabricate a secret or a denial note; it cannot read a real secret. See [04, Known limitations](04-ssh-policy-and-hosts.md#3-known-limitations). These are documented boundaries, not planned additions to v1 enforcement.

## Milestones

Build in this order. Each milestone ends with the listed exit tests passing.

| Milestone | Deliverable | Exit criteria |
| --- | --- | --- |
| M0 | Repository scaffold: `Package.swift`, `go.mod`, `build.sh`, `signing/setup.sh`, CI commands, fixture generator | `swift build`, `go build ./...`, and fixture generation succeed |
| M1 | Wire-format spike: `RogerCore` codec, software P-256 CA, OpenSSH interoperability | Test-spec groups SWT and IOP pass on macOS; a Swift-built certificate authenticates to a disposable `sshd` |
| M2 | Physical phone signing through an authenticated durable tailnet queue: enclave CA, foreground polling, `roger ssh`, automatic result return | [Revised online M2 exit](../testing/m2-online.md#validation-and-remaining-gate) passes |
| M3 | Remaining broker hardening and fault catalog, automatic first-phone pairing by typed URL, default routing, administration, and APNs setup/delivery | M3 portions of GOT, INT and FLT pass. Recorded physical walkthrough accepted; remaining stage 2/3 device checks are optional follow-ups under the operator decision below. |
| M4 | APNs scope absorbed into M3 | No separate gate; M3 device acceptance follows the operator decision below. |
| M5 | Optional 1Password secret release: the `OnePasswordCore` host, token enrollment, the release pipeline and sealed results, optional operator-published broker metadata discovery, `roger secrets` | Secret cases in SWT, GOT, IOP, INT, and FLT pass; required E2E stage 4 cases pass, with the operator-designated token lifecycle follow-ups below nonblocking |
| M6 | Hardening: rotation and revocation drills, independent recovery path | E2E stage 5 passes; open validation items below are closed or documented |

On 2026-11-14 the operator simplified M3 pairing: typed HTTPS URL, automatic first-phone registration, durable default routing, and APNs setup during pairing. M4 is folded into M3; later milestone numbers stay unchanged. Broker settings and host inventory also move into one JSON configuration, and requester identities come only from phone-approved database enrollment. These are implementation requirements, not evidence of completed pairing or push delivery.

On 2026-11-14, after the [physical walkthrough](../testing/m3-device-evidence-2026-11-14.md),
the operator accepted the observed M3 device behavior and designated all remaining
M3 stage 2/3 device tests as **nice to have, nonblocking**. This includes the
ten-request delivery/latency run (E2E-301), screenshot capture (E2E-307), remaining
fresh-pairing variants (E2E-201), and uncompleted stage-2 checks. Retain them as
optional follow-ups, not as passed tests. The [software hardening gaps](../testing/m3-hardening-audit-2026-11-14.md)
and M3 GOT/INT/FLT requirements remain required; this decision does not close M3
or waive later milestones' device gates.

M3 software hardening completed on 2026-11-14. The [software exit report and
case map](../testing/m3-evidence-2026-11-14.md) record the Go gates, process fault
evidence, both-language fixtures and real software-phone SSH interoperability.
Together with the accepted device walkthrough, this closes M3; the optional
device follow-ups above remain unrun, and M5/M6 retain their own gates.

On 2026-11-15 the operator designated these M5 physical-phone checks as
**nice to have, nonblocking**:

- Relaunch Roger and verify the enrolled token still works: the app-relaunch
  portion of E2E-406(c).
- Cancel Replace token / Forget token and verify the current token is unchanged:
  the cancellation portions of E2E-406(d) and E2E-407(b).
- Token revocation and replacement recovery: E2E-404(e) and the corresponding
  replacement/revoked-token variants of E2E-406(d) and E2E-408.

Keep these as optional, unrun follow-ups rather than passed tests. The token
custody/security behavior and automated software checks remain required. Other
stage-4 checks, SDK hardening, metadata discovery and M6 gates are unchanged.
This decision does not itself complete M5.

The operator moved the certificate queue into M2 and removed file exchange on 2026-11-13; see [scope change](../testing/m2-scope.md). A phone-issued certificate must authenticate to a real `sshd` before the milestone is complete. Inspection with `ssh-keygen -L` is not verification.

M1 completed on 2026-11-13. The [exit report](../testing/m1-evidence-2026-11-13.md)
and [coverage table](../testing/m1-interop.md#coverage-boundaries) record the
wire-format/software-CA cases and distinguish later phone, broker and HPKE cases
in the full SWT/IOP catalogs. M2 implementation and its automated software-exchange
checks are recorded in the [online-approval guide](../testing/m2-online.md);
its physical-device exit gate remains pending.

Within M1, the request and intent fields for the account and the source addresses come first, with their shared vectors, as fixed by the [agreed specification choices](#agreed-specification-choices). The denial schema, the main screen, and Settings all build on them.

The two spikes ran ahead of this order, the first to try the app's design on a real phone and the second to find out whether a phone can read 1Password at all. Neither satisfies a milestone exit: the first spike's requests carried no signed intent and its helper was not the broker, and the second read a secret that nobody had requested and sealed nothing. What it did show is recorded under [Spike findings](#spike-findings).

The first host is a disposable Linux `sshd`. Move to an operator-selected host, and migrate any access-path infrastructure, only after the recovery drill (E2E-503) has passed.

## Open validation items

The specification cannot settle these on paper. Each has a test that settles it.

| Item | Settled by |
| --- | --- |
| `SecKeyCreateSignature` output converts to SSH mpints that OpenSSH accepts | IOP-003, E2E-104 |
| Two approvals cause two biometric prompts; cancellation cannot issue | E2E-110, E2E-111 |
| Enclave key and history persist across app updates, including a rebuild with a changed policy, and across restarts | E2E-112 |
| SwiftPM cross-compilation and command-line signing produce an installable app | E2E-101 |
| APNs delivery latency under Focus, force quit, and stale tokens | E2E-301 to E2E-305 |
| The 1Password core answers `ItemsGet` and `ItemsList` on a physical phone as it answered a secret-reference lookup in the spike | E2E-401, E2E-402 |
| A 1Password read finishes well inside a request's lifetime on the phone, in a release build | E2E-402 |
| A result sealed with CryptoKit opens with Go's `crypto/hpke`, and the reverse | IOP-011 |
| An enrolled token survives app updates and policy rebuilds, and is unrecoverable after a biometric change | E2E-406, E2E-114 |
| During a release the phone contacts the broker and 1Password and nothing else | E2E-405 |
| How releases fail when 1Password retires the pinned SDK version, and what the operator sees | Not covered in v1; found in operation and answered by refreshing the pin (SEC-024) |
| Behavior on macOS and Windows `sshd` | Not covered in v1; Linux only |
| Notification banners show the Roger icon on a delivered notification | E2E-307 |
| The CA fingerprint and the policy digest survive display-name, icon, and provisioning-profile changes | E2E-112 |

The first spike gave one observation each for the first and fourth items, and for the CA fingerprint surviving a provisioning change. The second gave one observation that the 1Password core signs in and reads on a phone ([Spike findings](#spike-findings)). One observation with throwaway code settles nothing; the listed cases still do.

## Agreed specification choices

The spikes settled behavior, not every schema. The specification wrote a default for each choice below so that the documents were complete and consistent, and the operator agreed every one of them on 2026-11-13, before the M1 vectors are generated. They are now part of the specification. Changing one means changing the listed requirements and their tests, and regenerating any affected vectors, in the same change.

| Choice | Agreed | Requirements |
| --- | --- | --- |
| Schema and scope of the guardrails | `allowedAccounts` and `allowedSourceCIDRs` on each host's requester entry in phone policy | PRO-040, SSH-016 |
| How the principal is derived | The unique host ID from phone policy, then a colon and the account | PRO-040, SSH-017 |
| Where the broker restricts accounts | Optional `accounts` lists in the manifest and in each registry access entry | PRO-038, PRO-039, BRK-009 |
| Cap on source CIDRs | 32 per request, as in the spike, with no size cap beyond the certificate limit | PRO-047 |
| Where history is viewed | A History view reached from Settings | IOS-031 |
| Machine-readable `roger` status | None in v1; a denial note goes to standard error | MNT-013 |
| What the phone reads through the core | A whole item by ID, with `ItemsGet`, and the names with `ItemsList`. The spike proved a secret-reference lookup of one field, not these calls | SEC-005, PRO-045, PRO-046 |
| How a result is sealed | HPKE base mode with X25519, HKDF-SHA256, and ChaCha20-Poly1305, to a per-request key | PRO-049, PRO-050 |
| Tokens on one phone | One per vault entry, each under its own key, deleted when the entry leaves policy or its vault ID changes | SEC-003, IOS-045 |
| A secret request with no token enrolled | Waits for the operator, who may enroll a token and approve, or deny; the phone does not deny it automatically | IOS-046 |
| Checking a token at enrollment | Not checked; a bad token shows at the first read | SEC-020 |
| A failed read after approval | A wrong name and a missing item are denied automatically; anything else waits for the operator to retry or deny | SEC-017, IOS-048 |
| Size of a released item | 32 KiB of plaintext, so that a sealed result fits one API body | PRO-046, PRO-051 |
| Secret release from an offline file | None | PRO-041 |
| How a binding names a field | By the field's `id`, or else by a label that exactly one field carries | MNT-015 |
| Redaction of a command's output | Every bound value of at least 8 bytes, replaced with `[roger:redacted]`, with no option to turn it off | MNT-015 |

## Spike findings

The first spike, on 2026-11-12, built a throwaway iPhone app, a Python push helper, and a disposable Docker `sshd` to try the app's design on a physical phone. Its code and notes are under [`scratch/`](../../scratch/README.md). The behavior the operator settled on there is now in these documents as requirements. The observations:

- SwiftPM cross-compilation and command-line signing produced an app that installed and ran on the phone.
- A Secure Enclave P-256 key on a physical iPhone signed OpenSSH user certificates that the Docker `sshd` accepted, including one run from push to approval to certificate to login. A repeat login succeeded. A missing certificate, a wrong leaf key, and a tampered signature were rejected.
- The CA fingerprint stayed the same across an app update that changed the provisioning profile and added push.
- Approvals and denial notes for simulated 1Password requests reached the helper. The simulation contacted no vault and shows nothing about secret release.
- Notification banners showed a generic placeholder icon although icon lookups returned the right image. A phone restart was tried, and no correct banner has been observed since. The issue is open until E2E-307 passes.
- Not exercised: biometric cancellation, lockout, rejection of an expired certificate, and everything that depends on signed intents, the broker, or `roger`.

The second spike, on 2026-11-13, asked one question: can the phone itself read a secret from 1Password, with no Mac and no server behind it? It can. That finding moved the 1Password credential from a separate vault host to the phone (D17). The observations:

- 1Password publishes no native iOS library and no Swift SDK. Its SDKs share a core compiled to WebAssembly. The module in the Go SDK is an Extism plugin with 20 imports, 16 of them Extism kernel functions and 4 small ones of 1Password's own for random bytes, the time, and the UTC offset, and no WASI. The module in the JavaScript SDK needs 93 generated JavaScript bindings. The Go SDK's module is the one a Swift host can serve.
- A Swift host for that module, run in the WasmKit interpreter in a release build on an iPhone 16e, signed in with a service-account token and resolved one field of one item in 3.77 seconds after Face ID. About 2.4 seconds of that was 1Password's sign-in cryptography running interpreted, which recurs at every sign-in. Each HTTP request took 0.03 to 0.16 seconds.
- In a debug build the interpreter had not finished signing in after six minutes.
- The core refused `ios` as the client's operating system and accepted `darwin`.
- The token was pasted on the phone, encrypted to a Secure Enclave key that needs Face ID, and decrypted for the one read. The service account had read access to one test vault and a seven-day expiry.
- Not exercised: reading a whole item or a list of items, QR-code enrollment, sealing a result, any request, the broker, `roger`, a biometric change with a token enrolled, and what happens when 1Password retires the pinned SDK version.
- Risks it leaves open: the core's host interface is not a public 1Password API and may change between SDK versions; 1Password retires old SDK versions, so the pinned core needs refreshing; and the token is plaintext in the app's memory during each sign-in.

The spikes took shortcuts that are not part of this specification and MUST NOT be carried into the implementation:

- a Python helper in place of the broker, with its `/responses` routes, CLI strings, and file layouts;
- a bearer token baked into the app, and hard-coded Docker hosts, identities, and addresses;
- requests with no requester intent signature, and uploads with no phone transport signature;
- a default account when a request named none;
- a principal taken from the request or built as the account plus `@test`;
- the response member name `reason` for what this specification calls `denialReason`;
- a success message or a broker response treated as proof that a host accepted a certificate;
- a simulated secret approval standing in for a real read;
- a secret reference typed on the phone, in place of an item named by a requester's signed request;
- a resolved value shown on the phone's screen;
- a trace of the core's HTTP exchanges written to a file in the app's documents;
- a read that no request asked for and no approval covered.
