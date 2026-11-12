# Rogers specification: overview

Rogers lets one operator approve short-lived SSH access and 1Password secret releases from an iPhone. It is built for a single homelab: one operator, one phone, a handful of hosts and agents. The phone is the SSH certificate authority: its Secure Enclave key signs OpenSSH user certificates for keys that agents generate and keep. A self-hosted broker queues requests and relays results; it never holds the privileged CA key. A secret release is one more certificate: it lets the requester log in to a vault gate and run a single command that prints one named 1Password item.

This specification replaces the design notebook of 2026-11-10 to 2026-11-12. Nothing described here has been built or deployed. The repository contains no Swift or Go code yet; these documents define what to build.

## Documents

| Document | Contents |
| --- | --- |
| [Architecture](../architecture.md) | Components, trust boundaries, deployment, UML sequence, state, and class diagrams |
| [01 Protocol](01-protocol.md) | Byte formats, signatures, HTTP API, state machines, file formats |
| [02 iOS app](02-ios-app.md) | SwiftUI app and `RogersCore` library |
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

Examples use placeholder identities (`broker.example`, `storage-01`, `agent-host-03`). No requirement depends on the author's infrastructure, Apple account, or other repositories. Bundle identifiers, Apple teams, APNs credentials, broker addresses, requester identities, and inventory are deployment configuration.

## Scope

In scope for v1:

- An iPhone app that holds a Secure Enclave P-256 SSH user CA, reviews typed requests, and constructs and signs OpenSSH user certificates for Ed25519 leaf keys.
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
- Importing phone policy at run time. Policy changes by rebuilding the app.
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
| Phone | The iPhone running the Rogers app |
| Broker | The `rogers-broker` service |
| Requester | An enrolled machine identity that submits requests, usually an agent running `mint` |
| Leaf key | The ephemeral Ed25519 key pair `mint` generates for one request |
| CA key | The phone's Secure Enclave P-256 key that signs SSH user certificates |
| Transport key | The phone's Secure Enclave P-256 key that authenticates HTTP requests |
| Requester identity key | A requester's long-lived Ed25519 key for HTTP authentication and intent signatures |
| Intent | The requester-signed canonical statement of what is requested |
| Certificate shape | One of three fixed sets of certificate options and validity, chosen by the kind of host and by whether the request names an item |
| Host manifest | The broker's operator-edited list of hosts, their accounts, and the phone CA that serves each, used for discovery and routing |
| Phone policy | The phone's own trusted list of requester keys and its mapping from host, account, and requester to a principal and source addresses; bundled into the app at build time |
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
| D27 | Source addresses | One list per host, account, and requester in phone policy | The requester does not choose among routes, and one requester's certificate is not usable from another's address |

## What approval does and does not mean

These boundaries shape every screen and document. Implementations MUST NOT claim more.

- The Secure Enclave protects key extraction. App code still decides what bytes to sign. The design trusts the installed app and its build path.
- A compromised broker can lie about inventory and can drop, delay, or withhold requests. It cannot alter a request, because the requester's signature covers every field the phone shows, and phone-side construction prevents hidden certificate fields. Neither makes a requester's own claims true.
- An intent signature authenticates a machine identity. It does not prove an uncompromised agent or a truthful reason.
- A certificate approval is not a per-command or single-login approval. A valid certificate can authenticate repeatedly until it expires.
- A shell certificate grants whatever its account can do, including any `sudo` the account has. Rogers restricts where and when the login can happen, not what it does.
- Certificate expiry does not end sessions or running jobs.
- A service that can deploy arbitrary SSH trust changes can bypass this CA. The configuration deployment path needs its own protection.
- Secret release trusts the vault gate with plaintext vault access. Phone approval does not survive compromise of the vault gate host or theft of its token. It does survive broker compromise.
- A release certificate is not single-use. It can print its one item repeatedly until it expires, and the released values stay usable after that.
- The item name on the review screen is the requester's claim. The phone does not verify it; the vault gate does, by refusing a release whose name does not match the item.

## Accepted known limitations

In addition to the approval limits above, v1 accepts shell-created persistent access, mistakes in manually configured principal mappings, and broker redirection to another already-known SSH host. Rogers does not prevent an approved account from installing alternate access, and does not derive or enforce uniqueness of policy principals, and does not independently bind a broker-supplied destination to the requested host ID. A redirected attacker-controlled host whose key is already trusted can fabricate output; it cannot thereby authenticate to the intended host or obtain the real vault item. See [04, Known limitations](04-ssh-policy-and-hosts.md#3-known-limitations). These are documented boundaries, not planned additions to v1 enforcement.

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
| Release-signing posture | Decision required before M6 exit |
