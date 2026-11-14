# Roger: phone-approved SSH certificates and secret release

Roger is an open-source, self-hosted system for approving short-lived SSH access from an iPhone. It is built for a single homelab: one operator, one phone, a handful of hosts and agents. The phone is the SSH certificate authority. Its Secure Enclave key signs OpenSSH user certificates for keys that agents generate and keep. Servers need only the CA public key and an authorization policy installed once, not a configuration edit for every issuance.

Optional secret release lets agents request a whole item from one 1Password vault, or the list of its item names, with phone approval. The phone holds the 1Password service-account token under a Secure Enclave key. After an approval it reads the item itself, with 1Password's own SDK core, and returns it sealed to the agent that asked. The broker relays the sealed result and cannot open it; no host holds a 1Password credential.

**Status: M1 complete; M2 online approval flow under validation; two closed spikes.** The root Swift and Go packages build, the development-signing workflow and initial fixture generator are present, and CI targets the self-hosted NAS and Tart runners. The app, broker, and `roger` implement authenticated online certificate approval over a tailnet HTTPS endpoint. AirDrop/Files approval exchange was removed at the operator’s request. A phone-issued certificate has authenticated to a disposable Linux `sshd`; the revised online phone UX and biometric exit tests remain pending. No production host configuration has been deployed. One throwaway iPhone spike tried the approval design on a physical phone, and a second showed that the phone can read a 1Password secret by itself. Their findings are folded into the specification ([Spike findings](docs/spec/00-overview.md#spike-findings)), and their proof-of-concept code is kept under [`scratch/`](scratch/README.md) for reference only. Target OS and version compatibility is unvalidated until the device tests pass.

The specification is settled for implementation. Every decision needed before the first milestones is made, including the [agreed specification choices](docs/spec/00-overview.md#agreed-specification-choices), and every requirement is covered by at least one test case. The [threat model](docs/threat-model-2026-11-13.md) assessed this specification, and an external review checked the requirements added from its findings. M1 includes bounded SSH wire primitives, all three canonical signed-message builders, shared Swift/Go vectors and signature verification, strict certificate codecs, and a software P-256 CA. The expanded Docker proof passed 1,000 stress-certificate logins plus source, PTY, forwarding, revocation and expiry controls; see the [M1 exit evidence](docs/testing/m1-evidence-2026-11-13.md). See [First slice](#first-slice).

## Components

| Component | Stack | Role |
| --- | --- | --- |
| Roger, the iPhone app (target `Roger`) | Swift, SwiftUI, SwiftPM | Holds the CA key, shows pending requests, reviews them, constructs and signs certificates; optionally holds a 1Password token and reads approved items |
| `roger-broker` | Go | Authenticated durable queue between requesters and phones; optional push; audit events emitted as JSON Lines on stdout |
| `roger` | Go | Requester CLI: ephemeral key, request, `ssh`; or a secret request whose released fields go only to a command it runs, never to its own output |

Anyone can run Roger for their own homelab. Deployment must not depend on the author's infrastructure, Apple account, or other repositories. The app shell can be built under your own paid Apple Developer account: clone the repository, run `./signing/setup.sh`, which writes your identifiers into a git-ignored `signing/local.config`, then run `./build.sh --install` ([IOS-050](docs/spec/02-ios-app.md)). See the [build and signing guide](signing/README.md). Physical-device provisioning remains an E2E check. It deliberately has no profiles, no policy import, and no audit file handling; the [overview](docs/spec/00-overview.md) lists what is out of scope. TLS termination is supplied by the operator; Tailscale Serve is the reference example.

## Documentation

Start with the [specification overview](docs/spec/00-overview.md), then the [architecture](docs/architecture.md).

| Document | Contents |
| --- | --- |
| [Specification overview](docs/spec/00-overview.md) | Scope, glossary, resolved decisions, milestones, agreed specification choices, spike findings |
| [Architecture](docs/architecture.md) | Components, trust boundaries, UML flow and state diagrams |
| [01 Protocol](docs/spec/01-protocol.md) | Byte formats, signatures, HTTP API, file formats |
| [02 iOS app](docs/spec/02-ios-app.md) | SwiftUI app and `RogerCore` |
| [03 Broker and roger](docs/spec/03-broker.md) | Go service and CLI |
| [04 SSH policy and hosts](docs/spec/04-ssh-policy-and-hosts.md) | Certificate shape, enforcement limits, host enrollment |
| [05 Secret release](docs/spec/05-secret-release.md) | Optional 1Password item release: read by the phone, sealed to the requester |
| [06 Audit and logging](docs/spec/06-audit-logging.md) | Audit events and JSONL output to the system logger |
| [Go best practices](docs/go-best-practices.md) | Engineering standard for Go code |
| [Test specification](docs/testing/test-spec.md) | Test levels, fixtures, case catalog, traceability |
| [Device E2E scenario](docs/testing/e2e-device.md) | End-to-end runbook with the developer's iPhone |
| [Threat model](docs/threat-model-2026-11-13.md) | Design-level threats, ratings, operator decisions, and suggested mitigations |

## First slice

M0 provides the SwiftPM package, Go module, build and signing scripts, CI commands, and initial fixture generator. M1 completes canonical certificate/secret intents, HTTP authentication, sealing context bytes, account/source validation, public-key and DER conversion, fixed-shape certificate encoding and strict decoding, and independent Go verification through the specification-approved `golang.org/x/crypto/ssh`. The [interoperability harness](docs/testing/m1-interop.md) verifies 1,000 software-CA signatures through real Linux SSH logins and exercises the scope, forwarding, revocation and expiry matrix. M2 now includes the authenticated durable certificate queue, enclave-backed phone signing, foreground polling, and automatic return to `roger`; see [online approvals](docs/testing/m2-online.md). Push and secret release follow later. The [milestones](docs/spec/00-overview.md#milestones) define the exit criteria.

## Requester enrollment

Build the CLI with `go build -o build/roger ./cmd/roger`, then enroll against an
already paired broker:

```sh
build/roger register --broker https://YOUR-TAILNET-HOST:PORT --name "My agent"
```

On the phone, review **Register requester**, select its allowed hosts, and approve.
No app rebuild is needed to add a requester. The CLI creates its private identity
and config in `~/.config/roger/` unless `--config FILE` is supplied. Run
`roger hosts` to see its grants. Each `roger ssh` request still requires a separate
biometric approval. Principals use `<host-id>:<account>`; host IDs are unique and
there is no namespace or configurable principal prefix. Existing host principal
files must use that same form.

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
the synthetic signing tests and fixture checks. These include the M1 wire, signed-message and certificate tests. The Docker
interoperability harness is a separate manual milestone gate; later slices add
phone, broker and secret-release coverage.

CI uses the same pools as `pearce_home_money`: `[self-hosted, nas-ephemeral,
trusted, linux, x64]` and `[self-hosted, gsabrinus-tart-macos-arm64, trusted]`.
The runner controllers and their GitHub App installations must include the
Roger repository; labels alone do not enroll a repository. No runner
infrastructure is provisioned by this project.
