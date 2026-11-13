# Rogers: phone-approved SSH certificates and secret release

Rogers is an open-source, self-hosted system for approving short-lived SSH access from an iPhone. It is built for a single homelab: one operator, one phone, a handful of hosts and agents. The phone is the SSH certificate authority. Its Secure Enclave key signs OpenSSH user certificates for keys that agents generate and keep. Servers need only the CA public key and an authorization policy installed once, not a configuration edit for every issuance.

Optional secret release lets agents request a whole item from one 1Password vault, or the list of its item names, with phone approval. The phone holds the 1Password service-account token under a Secure Enclave key. After an approval it reads the item itself, with 1Password's own SDK core, and returns it sealed to the agent that asked. The broker relays the sealed result and cannot open it; no host holds a 1Password credential.

**Status: specification only, plus two closed spikes.** No app, broker, or host configuration that implements the specification has been built or deployed. One throwaway iPhone spike tried the approval design on a physical phone, and a second showed that the phone can read a 1Password secret by itself. Their findings are folded into the specification ([Spike findings](docs/spec/00-overview.md#spike-findings)), and their proof-of-concept code is kept under [`scratch/`](scratch/README.md) for reference only. Target OS and version compatibility is unvalidated until the device tests pass.

## Components

| Component | Stack | Role |
| --- | --- | --- |
| Roger, the iPhone app (target `Rogers`) | Swift, SwiftUI, SwiftPM | Holds the CA key, shows pending requests, reviews them, constructs and signs certificates; optionally holds a 1Password token and reads approved items |
| `rogers-broker` | Go | Authenticated durable queue between requesters and phones; optional push; audit events emitted as JSON Lines on stdout |
| `mint` | Go | Requester CLI: ephemeral key, request, `ssh`; or a secret request and the opening of its sealed result |

Anyone can run Rogers for their own homelab. Deployment must not depend on the author's infrastructure, Apple account, or other repositories. To build the app under your own paid Apple Developer account, clone the repository and run `./signing/setup.sh`, which writes your identifiers into a git-ignored `signing/local.config`, then `./build.sh --install` ([IOS-050](docs/spec/02-ios-app.md)). It deliberately has no profiles, no policy import, and no audit file handling; the [overview](docs/spec/00-overview.md) lists what is out of scope. TLS termination is supplied by the operator; Tailscale Serve is the reference example.

## Documentation

Start with the [specification overview](docs/spec/00-overview.md), then the [architecture](docs/architecture.md).

| Document | Contents |
| --- | --- |
| [Specification overview](docs/spec/00-overview.md) | Scope, glossary, resolved decisions, milestones, agreed specification choices, spike findings |
| [Architecture](docs/architecture.md) | Components, trust boundaries, UML flow and state diagrams |
| [01 Protocol](docs/spec/01-protocol.md) | Byte formats, signatures, HTTP API, file formats |
| [02 iOS app](docs/spec/02-ios-app.md) | SwiftUI app and `RogersCore` |
| [03 Broker and mint](docs/spec/03-broker.md) | Go service and CLI |
| [04 SSH policy and hosts](docs/spec/04-ssh-policy-and-hosts.md) | Certificate shape, enforcement limits, host enrollment |
| [05 Secret release](docs/spec/05-secret-release.md) | Optional 1Password item release: read by the phone, sealed to the requester |
| [06 Audit and logging](docs/spec/06-audit-logging.md) | Audit events and JSONL output to the system logger |
| [Go best practices](docs/go-best-practices.md) | Engineering standard for Go code |
| [Test specification](docs/testing/test-spec.md) | Test levels, fixtures, case catalog, traceability |
| [Device E2E scenario](docs/testing/e2e-device.md) | End-to-end runbook with the developer's iPhone |

## First slice

Build the smallest thing that proves the cryptography: a Swift certificate encoder, a P-256 CA on a physical phone, an ephemeral Ed25519 requester key, a manually transported certificate, and one disposable OpenSSH target. Add the broker and push only after that certificate authenticates. The [milestones](docs/spec/00-overview.md#milestones) follow this order.
