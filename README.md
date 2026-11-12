# Rogers: phone-approved SSH certificates and secret release

Rogers is an open-source, self-hosted system for approving short-lived SSH access from an iPhone. The phone is the SSH certificate authority. Its Secure Enclave key signs OpenSSH user certificates for keys that agents generate and keep. Servers need only the CA public key and an authorization policy installed once, not a configuration edit for every issuance.

An optional integration lets agents list 1Password item names and request selected secret values with phone approval. Unlike SSH signing, that mode trusts the broker with direct vault access.

**Status: specification only.** No app, broker, or host configuration has been built or deployed. The repository holds the specification to implement; it contains no Swift or Go code yet. Target OS and version compatibility is unvalidated until the device tests pass.

## Components

| Component | Stack | Role |
| --- | --- | --- |
| Rogers app | Swift, SwiftUI, SwiftPM | Holds the CA key, reviews requests, constructs and signs certificates |
| `rogers-broker` | Go | Authenticated durable queue between requesters and phones; optional push and 1Password adapter; audit publishing |
| `mint` | Go | Requester CLI: ephemeral key, request, verification, `ssh` |

Rogers is meant for other operators and fleets. Deployment must not depend on the author's infrastructure, Apple account, or other repositories. TLS termination is supplied by the operator; Tailscale Serve is the reference example.

## Documentation

Start with the [specification overview](docs/spec/00-overview.md), then the [architecture](docs/architecture.md).

| Document | Contents |
| --- | --- |
| [Specification overview](docs/spec/00-overview.md) | Scope, glossary, resolved decisions, milestones |
| [Architecture](docs/architecture.md) | Components, trust boundaries, UML flow and state diagrams |
| [01 Protocol](docs/spec/01-protocol.md) | Byte formats, signatures, HTTP API, file formats |
| [02 iOS app](docs/spec/02-ios-app.md) | SwiftUI app and `RogersCore` |
| [03 Broker and mint](docs/spec/03-broker.md) | Go service and CLI |
| [04 SSH policy and hosts](docs/spec/04-ssh-policy-and-hosts.md) | Certificate profiles, enforcement limits, host enrollment |
| [05 Secret release](docs/spec/05-secret-release.md) | Optional 1Password release |
| [06 Audit and logging](docs/spec/06-audit-logging.md) | Audit events and durable publishing |
| [Go best practices](docs/go-best-practices.md) | Engineering standard for Go code |
| [Test specification](docs/testing/test-spec.md) | Test levels, fixtures, case catalog, traceability |
| [Device E2E scenario](docs/testing/e2e-device.md) | End-to-end runbook with the developer's iPhone |

## First slice

Build the smallest thing that proves the cryptography: a Swift certificate encoder, a P-256 CA on a physical phone, an ephemeral Ed25519 requester key, a manually transported certificate, and one disposable OpenSSH target. Add the broker and push only after that certificate authenticates. The [milestones](docs/spec/00-overview.md#milestones) follow this order.
