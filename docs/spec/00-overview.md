# Rogers specification: overview

Rogers lets one operator approve short-lived SSH access and 1Password secret releases from an iPhone. It is built for a single homelab: one operator, one phone, a handful of hosts and agents. The phone is the SSH certificate authority: its Secure Enclave key signs OpenSSH user certificates for keys that agents generate and keep. A self-hosted broker queues requests and relays results; it never holds the privileged CA key. A secret release is one more certificate: it lets the requester log in to a vault gate and run a single command that prints one named 1Password item.

This specification replaces the design notebook of 2026-11-10 to 2026-11-12 and incorporates the findings of the iPhone spike that closed on 2026-11-12. These documents define the target system. Nothing in the repository implements it yet. The spike's throwaway code is kept under [`scratch/`](../../scratch/README.md) for reference; it is not the implementation and not a starting point for one (see [Spike findings](#spike-findings)).

## Documents

| Document | Contents |
| --- | --- |
| [Architecture](../architecture.md) | Components, trust boundaries, deployment, UML sequence, state, and class diagrams |
| [01 Protocol](01-protocol.md) | Byte formats, signatures, HTTP API, state machines, file formats |
| [02 iOS app](02-ios-app.md) | SwiftUI app, shown to the operator as Roger, and `RogersCore` library |
| [03 Broker and mint](03-broker.md) | Go broker service and `mint` requester CLI |
| [04 SSH policy and hosts](04-ssh-policy-and-hosts.md) | Certificate shapes, real enforcement limits, host enrollment, rotation |
| [05 Secret release](05-secret-release.md) | Optional vault gate: phone-approved release of 1Password items over SSH |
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
| `BRK`, `MNT` | 03 Broker and mint |
| `SSH` | 04 SSH policy and hosts |
| `SEC` | 05 Secret release |
| `AUD` | 06 Audit and logging |

Every requirement is covered by at least one test case in the [test specification](../testing/test-spec.md). A change to a requirement MUST update the covering tests in the same change. IDs are never reused: when a requirement is removed its ID is retired, so the numbering has gaps.

The project, its repository, its SwiftPM targets, its binaries, its bundle and keychain identifiers, and its protocol domain tags are named Rogers. The iPhone app's visible name is **Roger**. These documents say “the app” or “Roger” for what the operator sees and keep `Rogers` for identifiers. Nothing here renames a target, a binary, or an identifier.

Examples use placeholder identities (`broker.example`, `storage-01`, `agent-host-03`). No requirement depends on the author's infrastructure, Apple account, or other repositories. Bundle identifiers, Apple teams, APNs credentials, broker addresses, requester identities, and inventory are deployment configuration.

## Scope

In scope for v1:

- An iPhone app, shown to the operator as Roger, that holds a Secure Enclave P-256 SSH user CA, presents pending requests as its main screen, reviews typed requests, and constructs and signs OpenSSH user certificates for Ed25519 leaf keys.
- A Go broker that authenticates phones and requesters, stores a durable request queue, relays results, sends optional APNs wake-ups, and emits audit events as JSON Lines on stdout for the system logger.
- A Go CLI, `mint`, that generates an ephemeral key, requests a certificate, and runs `ssh`.
- An offline path: request and certificate exchanged as files, with no broker.
- Three fixed certificate shapes: an interactive shell on an SSH host, the release of one vault item, and a list of a vault's item names.
- An optional vault gate, `rogers-vault`: a separate process that holds a 1Password service-account token for one vault and releases a whole item, or the list of item names, to a requester who logs in over SSH with a phone-signed certificate for that action. It has no network listener.

Out of scope for v1:

- Server-side enforcement of single-use certificates, per-command approval, or hard session deadlines.
- Host certificates and host CA management.
- Command or session recording.
- Phone-held decryption of vault secrets.
- Release of individual fields within an item, more than one vault per vault gate, and single-use release.
- YubiKey PIV signing over NFC. It remains an unverified future track and blocks nothing.
- Profiles, and any certificate limited to one named command on an ordinary host. That needs a dispatcher on every host, which v1 does not define.
- Port, agent, and X11 forwarding. The codec cannot encode those permissions.
- Importing or editing phone policy at run time. Policy, guardrails included, changes by rebuilding the app.
- Automatic and bulk approval. A policy that restricts nothing means the operator decides each request, never that a request is approved without review.
- Any CA held by the broker, including an automatic read-only diagnostics issuer.
- Cancelling a pending request. A request ends when it is decided or expires.
- Audit files, rotation, retention, and direct export to a logging service. The operator pipes the JSON Lines stream wherever it should go.
- The phone as an SSH client. A leaf key generated and kept on the phone for the phone's own logins is a separate use case.
- TLS termination, certificate issuance, and renewal. The operator supplies an HTTPS endpoint; the reference deployment uses Tailscale Serve.

## The four flows

Rogers has four independent flows. Each changes a different kind of trust, and none implies another.

1. **Pairing.** The phone scans a terminal QR code to learn the broker URL, then uploads its public keys. The QR code holds no secret.
2. **CA enrollment.** The operator verifies the phone CA fingerprint and deploys trust and host-qualified principals to SSH hosts.
3. **Issuance.** An agent submits an ephemeral public key; the phone reviews and signs; the agent receives a certificate.
4. **Authentication.** The agent proves possession of its private key to `sshd`, which checks the certificate against local policy.

Secret release is not a fifth flow. It is issuance and authentication against one kind of host, the vault gate, whose only permitted sessions print one item or the list of item names. Its trust boundary differs: the vault gate can read the vault without the phone.

## Glossary

| Term | Meaning |
| --- | --- |
| Operator | The person who runs the broker, owns the phone, and configures hosts |
| Phone | The iPhone running the app, which the operator sees as Roger |
| Broker | The `rogers-broker` service |
| Requester | An enrolled machine identity that submits requests, usually an agent running `mint` |
| Account | The SSH login user that a request names; one per request |
| Leaf key | The ephemeral Ed25519 key pair `mint` generates for one request |
| CA key | The phone's Secure Enclave P-256 key that signs SSH user certificates |
| Transport key | The phone's Secure Enclave P-256 key that authenticates HTTP requests |
| Requester identity key | A requester's long-lived Ed25519 key for HTTP authentication and intent signatures |
| Intent | The requester-signed canonical statement of what is requested |
| Certificate shape | One of three fixed sets of certificate options and validity, chosen by the kind of host and by whether the request names an item |
| Host manifest | The broker's operator-edited list of hosts, the accounts that may be requested on each where it restricts them, and the phone CA that serves each, used for discovery and routing |
| Phone policy | The phone's own trusted list of requester keys, the requesters that may ask for each host, each host's principal prefix, and optional guardrails; bundled into the app at build time |
| Principal prefix | The operator-chosen string in phone policy, unique to one host, from which the phone derives a certificate's principal: the prefix, a colon, and the account |
| Guardrail | An optional phone-policy list, `allowedAccounts` or `allowedSourceCIDRs`, that bounds what a requester may ask for on a host. Absent, it restricts nothing and the operator decides; empty, it permits nothing |
| Denial note | Optional text the operator types when denying, returned to the requester as `denialReason` |
| Vault gate | The `rogers-vault` process, with the `sshd` in front of it, that holds a 1Password token for one vault and releases items |
| Vault host | The manifest and policy entry for a vault gate |
| Item | One 1Password vault item, the unit of release; identified by ID and shown to the operator by name |
| Release account | The login account on the vault host that a vault gate certificate authenticates to |
| Audience | The broker's advertised HTTPS origin, bound into every signature |

## Decisions resolved by this specification

The notebook left several choices open. This specification fixes them so implementation can begin. Each is a default to validate, and the experiments in the test specification can overturn it.

| # | Question | Decision | Reason |
| --- | --- | --- | --- |
| D1 | Who constructs the certificate? | The phone | Policy authority stays with the approver; the phone never signs opaque bytes |
| D2 | Broker and CLI language | Go | Mature SSH certificate library, simple static deployment |
| D3 | Go code location | One Go module at the repository root with `cmd/rogers-broker` and `cmd/mint` | Broker and `mint` share wire and verification packages |
| D4 | API authentication | Per-request signatures: Ed25519 for requesters, P-256 for the phone transport key | No bearer secrets stored on the broker; requesters already need a signing key for intents |
| D5 | Canonical encoding for signatures | SSH wire primitives with a leading domain tag | One codec on both sides; no signature ever covers JSON |
| D6 | Application signature format | Raw 64-byte Ed25519, or raw 64-byte `r‖s` for P-256 | Fixed width, trivial to verify in Go and CryptoKit |
| D7 | Phone authority after registration | None until the operator names the phone's CA fingerprint for a host in the manifest | Registration alone must not open the queue, and the manifest edit is already an explicit grant |
| D8 | Broker identity key in the QR code | Omitted in v1 | The QR code conveys only a URL; TLS authenticates the origin |
| D9 | Phone policy source | Bundled at build time and changed only by rebuilding the app | The build path is already trusted; an import path would be a second, weaker way to change the most sensitive object on the phone |
| D10 | Broker storage | SQLite in WAL mode through a pure-Go driver, plus protected files | Portable across macOS and Linux service accounts without cgo |
| D11 | Idempotency key | The requester-chosen request ID | It is already random and bound into the intent |
| D12 | Requester provenance | An enrolled intent signature is mandatory; unsigned requests cannot be approved | A compromised broker cannot relabel a request as a known machine |
| D13 | Certificate validity | 300 seconds for a shell and 60 seconds for a vault gate, from approval, with 60 seconds backdating; fixed constants | Measure usability before relaxing |
| D14 | `RogersCore` dependencies | Foundation and CryptoKit only | CryptoKit supplies hashing and signature verification on macOS and iOS; key use stays injected |
| D15 | Minimum iOS | iOS 18.0 | Observation and current SwiftUI; earlier versions are untested |
| D16 | Diagram notation | Mermaid UML in Markdown | Renders in common repository viewers without a build step |
| D17 | Secret release mechanism | An ordinary SSH certificate whose forced command releases one item at a separate vault gate | No second approval protocol or signing key; the broker holds no 1Password credential |
| D18 | Unit of release | A whole item from the gate's single vault | No field selectors and no vault identifiers in the protocol |
| D19 | Which items can be requested | Any item in the vault; the request names it and the operator decides | Listing items in phone policy in advance is too inflexible |
| D20 | Item name on the review screen | Carried in the signed request and shown by the phone, which does not contact the vault gate; the gate refuses a release whose name does not match the item | Keeps the phone to one network peer while still binding what the operator saw |
| D21 | Vault gate packaging | The operator's choice; a container is not required | A container by itself is not a security boundary; OS account separation is |
| D22 | What a certificate permits | Three fixed shapes chosen by host kind; no profiles | One operator and one homelab need no permission language, and a fixed shape cannot be widened by a policy mistake |
| D23 | How item names are listed | Over SSH, with a phone-approved certificate whose forced command is the gate's list command | The vault host exposes no unauthenticated endpoint, and the gate needs no network listener |
| D24 | Who verifies a certificate before use | The phone after signing, the broker on upload, and `sshd` at login; `mint` pins no CA | Only `sshd` is a security boundary. The broker's check feeds the audit record; a pinned CA in `mint` would be a second copy of trust to rotate |
| D25 | Replay protection for HTTP requests | A 90-second timestamp window and no nonce cache | Every route is read-only or idempotent, so a replay changes nothing |
| D26 | Audit delivery | Running services emit JSON Lines directly on stdout for the system logger; diagnostics go to stderr | Collection, rotation, retention, and processing belong to the system logger; Rogers has no audit spool or replay cursor and does not promise crash-atomic log delivery |
| D27 | Source addresses | Named by the requester in the signed request, shown in full on the review, and always encoded as `source-address`; phone policy may bound them with an optional guardrail | The operator reviews the actual values instead of trusting a list written in advance, and a guardrail remains where a fixed bound is wanted |
| D28 | Account and source guardrails | Optional `allowedAccounts` and `allowedSourceCIDRs` per host and requester in phone policy; absent means unrestricted and operator-decided, empty means nothing | A restriction is a guardrail, not a prerequisite for every approval; requester enrollment and intent verification stay mandatory |
| D29 | Principal | Derived by the phone as the host's `principalPrefix`, a colon, and the reviewed account; never taken from the request | A certificate carries principals, not login names; derivation keeps principals host-qualified when accounts are not listed in advance |
| D30 | Denial | Deny opens a dialog with an optional note of up to 4096 bytes, returned to the owning requester as `denialReason` beside the denial code | The agent learns why and can change course, through the one existing decision lifecycle |
| D31 | Main screen | The pending queue: an empty state for none, the review itself for one, a list for several; no result screen and no history there | The app is an approval surface, and one pending request should cost no extra tap |
| D32 | App name | The app's visible name is Roger; identifiers, targets, binaries, and domain tags stay Rogers | A display name must never replace the CA or invalidate pairing |

D27 through D29 came from the spike as agreed behavior. Their exact schemas are defaults that still need agreement; see [Open specification choices](#open-specification-choices).

## What approval does and does not mean

These boundaries shape every screen and document. Implementations MUST NOT claim more.

- The Secure Enclave protects key extraction. App code still decides what bytes to sign. The design trusts the installed app and its build path.
- A compromised broker can lie about inventory and can drop, delay, or withhold requests. It cannot alter a request, because the requester's signature covers every field the phone shows, and phone-side construction prevents hidden certificate fields. Neither makes a requester's own claims true.
- An intent signature authenticates a machine identity. It does not prove an uncompromised agent or a truthful reason.
- The login user and the source addresses on the review are what the requester asked for, covered by its signature. The phone shows them and can bound them with guardrails; it does not choose them. A broad source range restricts little, and `0.0.0.0/0` restricts nothing.
- A certificate names a principal, not a login user. Approval creates no account and overrides neither `sshd` nor operating-system permissions: the target host decides which accounts accept which principals.
- A policy dimension with no guardrail is not automatic approval. Every request needs the operator's decision and a biometric authorization.
- The broker's acknowledgment of a decision is not evidence of a login or a release. The app never claims that a host accepted a certificate or that a secret was released.
- A denial note is text for the requester to read. It carries no authority: no tool executes it, evaluates it, or infers privileged instructions from it.
- A certificate approval is not a per-command or single-login approval. A valid certificate can authenticate repeatedly until it expires.
- A shell certificate grants whatever its account can do, including any `sudo` the account has. Rogers restricts where and when the login can happen, not what it does.
- Certificate expiry does not end sessions or running jobs.
- A service that can deploy arbitrary SSH trust changes can bypass this CA. The configuration deployment path needs its own protection.
- Secret release trusts the vault gate with plaintext vault access. Phone approval does not survive compromise of the vault gate host or theft of its token. It does survive broker compromise.
- A release certificate is not single-use. It can print its one item repeatedly until it expires, and the released values stay usable after that.
- The item name on the review screen is the requester's claim. The phone does not verify it; the vault gate does, by refusing a release whose name does not match the item.

## Accepted known limitations

In addition to the approval limits above, v1 accepts shell-created persistent access, requester-chosen source addresses bounded only by review and optional guardrails, mistakes in operator-supplied principal prefixes and host principals files, and broker redirection to another already-known SSH host. Rogers does not prevent an approved account from installing alternate access, does not pin a requester to a source address, cannot check that each host admits only its own principals, and does not independently bind a broker-supplied destination to the requested host ID. A redirected attacker-controlled host whose key is already trusted can fabricate output; it cannot thereby authenticate to the intended host or obtain the real vault item. See [04, Known limitations](04-ssh-policy-and-hosts.md#3-known-limitations). These are documented boundaries, not planned additions to v1 enforcement.

## Milestones

Build in this order. Each milestone ends with the listed exit tests passing.

| Milestone | Deliverable | Exit criteria |
| --- | --- | --- |
| M0 | Repository scaffold: `Package.swift`, `go.mod`, `build.sh`, CI commands, fixture generator | `swift build`, `go build ./...`, and fixture generation succeed |
| M1 | Wire-format spike: `RogersCore` codec, software P-256 CA, OpenSSH interoperability | Test-spec groups SWT and IOP pass on macOS; a Swift-built certificate authenticates to a disposable `sshd` |
| M2 | Physical phone signing with manual exchange: enclave CA, file import and export, `mint` offline mode | [E2E stage 1](../testing/e2e-device.md) passes |
| M3 | Broker core: storage, signed-request auth, pairing, manifest, queue, JSONL service logging, `mint` online, foreground polling | Groups GOT, INT, FLT pass; E2E stage 2 passes |
| M4 | APNs wake-ups | E2E stage 3 passes |
| M5 | Optional 1Password secret release: `rogers-vault`, the two vault gate certificate shapes, `mint secrets` | Secret cases in GOT, IOP, INT, and FLT pass; E2E stage 4 passes |
| M6 | Hardening: rotation and revocation drills, independent recovery path, release-signing posture | E2E stage 5 passes; open validation items below are closed or documented |

Do not start M3 until a certificate built in M1 and M2 authenticates to a real `sshd`. Inspection with `ssh-keygen -L` is not verification.

Within M1, the request and intent fields for the account and the source addresses come first, with their shared vectors, after the [open specification choices](#open-specification-choices) are agreed. The denial schema, the main screen, and Settings all build on them.

The iPhone spike ran ahead of this order to try the app's design on a real phone. It satisfies no milestone exit: its requests carried no signed intent, and its helper was not the broker. What it did show is recorded under [Spike findings](#spike-findings).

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
| `sshd` applies a certificate's forced command so that a release certificate for one item cannot read another | IOP-011, E2E-403 |
| The source address that the vault host's `sshd` observes under the chosen packaging | E2E-402 |
| Behavior on macOS and Windows `sshd` | Not covered in v1; Linux only |
| Notification banners show the Roger icon on a delivered notification | E2E-307 |
| The CA fingerprint and the policy digest survive display-name, icon, and provisioning-profile changes | E2E-112 |
| Release-signing posture | Decision required before M6 exit |

The spike gave one observation each for the first and fourth items, and for the CA fingerprint surviving a provisioning change ([Spike findings](#spike-findings)). One observation with throwaway code settles nothing; the listed cases still do.

## Open specification choices

The spike settled behavior, not every schema. The specification writes a default for each choice below so that the documents are complete and consistent. Each default needs the operator's agreement before the M1 vectors are generated, and changing one means changing the listed requirements and their tests in the same change.

| Choice | Default written here | Requirements |
| --- | --- | --- |
| Schema and scope of the guardrails | `allowedAccounts` and `allowedSourceCIDRs` on each host's requester entry in phone policy | PRO-040, SSH-016 |
| How the principal is derived | One `principalPrefix` per host in phone policy, then a colon and the account | PRO-040, SSH-017 |
| Where the broker restricts accounts | Optional `accounts` lists in the manifest and in each registry access entry | PRO-038, PRO-039, BRK-009 |
| IPv6 source addresses | Not specified, and rejected until a canonical form is chosen. The spike implemented IPv4 only; that was a limit of the spike, not a decision to exclude IPv6 | PRO-004, PRO-047 |
| Cap on source CIDRs | 32 per request, as in the spike, with no size cap beyond the certificate limit | PRO-047 |
| Where history is viewed | A History view reached from Settings | IOS-031 |
| Machine-readable `mint` status | None in v1; a denial note goes to standard error | MNT-013 |

## Spike findings

A spike on 2026-11-12 built a throwaway iPhone app, a Python push helper, and a disposable Docker `sshd` to try the app's design on a physical phone. Its code and notes are under [`scratch/`](../../scratch/README.md). The behavior the operator settled on there is now in these documents as requirements. The observations:

- SwiftPM cross-compilation and command-line signing produced an app that installed and ran on the phone.
- A Secure Enclave P-256 key on a physical iPhone signed OpenSSH user certificates that the Docker `sshd` accepted, including one run from push to approval to certificate to login. A repeat login succeeded. A missing certificate, a wrong leaf key, and a tampered signature were rejected.
- The CA fingerprint stayed the same across an app update that changed the provisioning profile and added push.
- Approvals and denial notes for simulated 1Password requests reached the helper. The simulation contacted no vault and shows nothing about secret release.
- Notification banners showed a generic placeholder icon although icon lookups returned the right image. A phone restart was tried, and no correct banner has been observed since. The issue is open until E2E-307 passes.
- Not exercised: biometric cancellation, lockout, rejection of an expired certificate, and everything that depends on signed intents, the broker, or `mint`.

The spike took shortcuts that are not part of this specification and MUST NOT be carried into the implementation:

- a Python helper in place of the broker, with its `/responses` routes, CLI strings, and file layouts;
- a bearer token baked into the app, and hard-coded Docker hosts, identities, and addresses;
- requests with no requester intent signature, and uploads with no phone transport signature;
- a default account when a request named none;
- a principal taken from the request or built as the account plus `@test`;
- the response member name `reason` for what this specification calls `denialReason`;
- a success message or a broker response treated as proof that a host accepted a certificate;
- a simulated secret approval standing in for the vault gate.
