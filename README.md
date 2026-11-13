# Roger: phone-approved SSH certificates and secret release

Roger is an open-source, self-hosted system for approving short-lived SSH access from an iPhone. It is built for a single homelab: one operator, one phone, a handful of hosts and agents. The phone is the SSH certificate authority. Its Secure Enclave key signs OpenSSH user certificates for keys that agents generate and keep. Servers need only the CA public key and an authorization policy installed once, not a configuration edit for every issuance.

Optional secret release lets agents request a whole item from one 1Password vault, or the list of its item names, with phone approval. The phone holds the 1Password service-account token under a Secure Enclave key. After an approval it reads the item itself, with 1Password's own SDK core, and returns it sealed to the agent that asked. The broker relays the sealed result and cannot open it; no host holds a 1Password credential.

**Status: M1 started; M0 scaffold complete, plus two closed spikes.** The root Swift and Go packages build, the development-signing workflow and initial fixture generator are present, and CI targets the self-hosted NAS and Tart runners. The app and Go commands are explicitly nonfunctional scaffolds; no end-to-end app issuance, broker service, or host configuration has been deployed. One throwaway iPhone spike tried the approval design on a physical phone, and a second showed that the phone can read a 1Password secret by itself. Their findings are folded into the specification ([Spike findings](docs/spec/00-overview.md#spike-findings)), and their proof-of-concept code is kept under [`scratch/`](scratch/README.md) for reference only. Target OS and version compatibility is unvalidated until the device tests pass.

The specification is settled for implementation. Every decision needed before the first milestones is made, including the [agreed specification choices](docs/spec/00-overview.md#agreed-specification-choices), and every requirement is covered by at least one test case. The [threat model](docs/threat-model-2026-11-13.md) assessed this specification, and an external review checked the requirements added from its findings. M1 now includes bounded SSH wire primitives, certificate-intent encoders, Swift public-key and DER conversion, a fixed-shape certificate encoder and strict decoder, and independent Go certificate verification. A manual Docker proof authenticated 1,000 software-CA signatures to Linux OpenSSH; the full milestone remains in progress. See [First slice](#first-slice).

## Components

| Component | Stack | Role |
| --- | --- | --- |
| Roger, the iPhone app (target `Roger`) | Swift, SwiftUI, SwiftPM | Holds the CA key, shows pending requests, reviews them, constructs and signs certificates; optionally holds a 1Password token and reads approved items |
| `roger-broker` | Go | Authenticated durable queue between requesters and phones; optional push; audit events emitted as JSON Lines on stdout |
| `mint` | Go | Requester CLI: ephemeral key, request, `ssh`; or a secret request whose released fields go only to a command it runs, never to its own output |

Anyone can run Roger for their own homelab. Deployment must not depend on the author's infrastructure, Apple account, or other repositories. The app shell can be built under your own paid Apple Developer account: clone the repository, run `./signing/setup.sh`, which writes your identifiers into a git-ignored `signing/local.config`, then run `./build.sh --install` ([IOS-050](docs/spec/02-ios-app.md)). See the [build and signing guide](signing/README.md). Physical-device provisioning remains an E2E check. It deliberately has no profiles, no policy import, and no audit file handling; the [overview](docs/spec/00-overview.md) lists what is out of scope. TLS termination is supplied by the operator; Tailscale Serve is the reference example.

## Documentation

Start with the [specification overview](docs/spec/00-overview.md), then the [architecture](docs/architecture.md).

| Document | Contents |
| --- | --- |
| [Specification overview](docs/spec/00-overview.md) | Scope, glossary, resolved decisions, milestones, agreed specification choices, spike findings |
| [Architecture](docs/architecture.md) | Components, trust boundaries, UML flow and state diagrams |
| [01 Protocol](docs/spec/01-protocol.md) | Byte formats, signatures, HTTP API, file formats |
| [02 iOS app](docs/spec/02-ios-app.md) | SwiftUI app and `RogerCore` |
| [03 Broker and mint](docs/spec/03-broker.md) | Go service and CLI |
| [04 SSH policy and hosts](docs/spec/04-ssh-policy-and-hosts.md) | Certificate shape, enforcement limits, host enrollment |
| [05 Secret release](docs/spec/05-secret-release.md) | Optional 1Password item release: read by the phone, sealed to the requester |
| [06 Audit and logging](docs/spec/06-audit-logging.md) | Audit events and JSONL output to the system logger |
| [Go best practices](docs/go-best-practices.md) | Engineering standard for Go code |
| [Test specification](docs/testing/test-spec.md) | Test levels, fixtures, case catalog, traceability |
| [Device E2E scenario](docs/testing/e2e-device.md) | End-to-end runbook with the developer's iPhone |
| [Threat model](docs/threat-model-2026-11-13.md) | Design-level threats, ratings, operator decisions, and suggested mitigations |

## First slice

M0 provides the SwiftPM package, Go module, build and signing scripts, CI commands, and initial fixture generator. M1 includes canonical certificate intents, account/source validation, Swift public-key and DER conversion, certificate encoding and strict decoding, and independent Go verification through the specification-approved `golang.org/x/crypto/ssh`. The [manual interoperability proof](docs/testing/m1-interop.md) authenticates 1,000 Security.framework software-CA signatures to a disposable Linux `sshd` and checks rejection cases. HTTP/secret-intent vectors and the broader interoperability matrix remain. Physical-phone signing and manual file exchange follow in M2. Add the broker and push after those certificates authenticate. The [milestones](docs/spec/00-overview.md#milestones) define the exit criteria; M1 is not complete yet.

## Development

Use Swift 6.3+ with Xcode and the Go toolchain pinned in `go.mod`. Python 3 and
OpenSSH are needed for fixtures and build-workflow tests.

```sh
swift build
swift test
CGO_ENABLED=0 go build ./...
./fixtures/generate.sh --check
```

The CI entry points are `./scripts/ci-go.sh` and `./scripts/ci-swift.sh`. The Go
job runs formatting, module verification, vet, pinned static analysis and
vulnerability checks, race/fault builds, and cross-compilation for Darwin arm64
and Linux amd64/arm64. The Swift job verifies the vendored public SDK module,
builds/tests on macOS, cross-compiles an unsigned iPhone release binary, and runs
the synthetic signing tests and fixture checks. These include the first M1 wire and certificate-intent tests; later
slices add certificate, interoperability and device coverage.

CI uses the same pools as `pearce_home_money`: `[self-hosted, nas-ephemeral,
trusted, linux, x64]` and `[self-hosted, gsabrinus-tart-macos-arm64, trusted]`.
The runner controllers and their GitHub App installations must include the
Roger repository; labels alone do not enroll a repository. No runner
infrastructure is provisioned by this project.
