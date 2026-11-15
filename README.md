# Roger: phone-approved SSH certificates and secret release

Roger is an open-source, self-hosted system for approving short-lived SSH access from an iPhone. It is built for a single homelab: one operator, one phone, a handful of hosts and agents. The phone is the SSH certificate authority. Its Secure Enclave key signs OpenSSH user certificates for keys that agents generate and keep. Servers need only the CA public key and an authorization policy installed once, not a configuration edit for every issuance.

Optional secret release lets agents request a whole item from one 1Password vault, or the list of its item names, with phone approval. The phone holds the 1Password service-account token under a Secure Enclave key. After an approval it reads the item itself, with 1Password's own SDK core, and returns it sealed to the agent that asked. The broker relays the sealed result and cannot open it; no host holds a 1Password credential.

**Status: M1, revised M2 and M3 complete.** The physical-phone
online SSH flow passed on November 14, 2026, using app build 9; see the
[M2 device evidence](docs/testing/m2-device-evidence-2026-11-14.md). M3 adds local
phone administration, consolidated broker configuration, automatic first-phone
pairing, durable default routing, APNs provider/token support and notification
setup in the app. The operator accepted the
[M3 device walkthrough](docs/testing/m3-device-evidence-2026-11-14.md), including
real push, permission denial, Focus, stale-token/offline recovery, fresh pairing
and default routing after restart. Remaining M3 device checks are nice-to-have,
nonblocking follow-ups. The [M3 software exit report](docs/testing/m3-evidence-2026-11-14.md)
records the completed hardening, fault coverage and case map.
The 1Password production path and metadata discovery remain M5 work.

## Handoff for the next agent

Work is on branch `m3`, based on `3b030ab` (the M2 device-evidence commit).
Read this status first, then the [milestones](docs/spec/00-overview.md#milestones)
and [broker requirements](docs/spec/03-broker.md). The specifications describe
both implemented behavior and agreed future work; they are not exit evidence.
Historical evidence records the configuration used for that run and must not be
rewritten to imply newer behavior was tested.

Implemented in this M3 checkpoint:

- A fresh database accepts its first phone automatically and atomically records
  that phone as the durable default while permanently closing bootstrap. Hosts
  may omit `caFingerprint`; every authorization and approval route resolves the
  default from SQLite. Explicit fingerprints override it. Retries and restarts
  preserve the default; revocation/deletion never reopens bootstrap or transfers
  authority to another phone. Later registrations require `pair`.
- Schema v1/v2 upgrades stay closed and retain explicit routing. No default is
  guessed for legacy installations, even with one phone; keep their host CA
  fingerprints. `phone list` reports default status and the exported CA path,
  plus host trust instructions. The pairing request format is unchanged.
- Optional APNs uses a private `.p8` file, ES256 provider tokens and HTTP/2.
  Pushes are bounded hints scheduled after request commit, collapsed per phone,
  retried at most three total attempts and stopped at expiry. Token replacement
  is durable; obsolete failures cannot invalidate newer token registrations.
  The app now requests notification permission during pairing, obtains/uploads
  tokens, retries failed uploads, reports setup facts separately and fetches the
  queue on notification tap. No notification action approves a request.
- `config validate` checks the single config, hosts and enabled APNs key without
  creating database state or making network calls. Schema v4 adds token state.
- One private `broker.json` contains service settings and the required `hosts`
  array. `configDir`, separate `hosts.json`, and bootstrap `requesters.json`
  support were removed. Old configs must be migrated before running this code.
- Requesters enroll with `roger register`; the phone approves their hosts and
  both sides retain their enrollment state. The broker authenticates requester
  identities from SQLite, not from configuration.
- Local `phone list` and `phone revoke` commands work. Revocation atomically
  expires pending certificate work; creation rechecks phone status inside its
  write transaction. Existing certificates remain valid until expiry or host
  revocation. Audit JSON goes to stdout and human-readable output to stderr.
- Setup scripts, config/enrollment tests, and the relevant requirements and
  runbooks were updated. No production hosts or running private scenario files
  were changed by this checkpoint.
- The later physical walkthrough installed builds 10 and 11 and updated only
  private test scenarios. Build 11 fixes the misleading offline **All clear**
  screen; the corrected **Broker unreachable** state and reconnection were
  verified on the phone with real SSH login. Remaining device checks were
  explicitly made optional by the operator on 2026-11-14.
- The first hardening follow-up bounds audit/operational stdout waits and
  buffering, including logger contention and blocked stderr diagnostics.
  Failure and dropped-line counts are sanitized and bounded. Tests retain a
  committed certificate across output failure and database restart without
  recreating a missing audit event. See the
  [logging checkpoint](docs/testing/m3-hardening-audit-2026-11-14.md#follow-up-bounded-log-output).

The remaining M3 hardening is complete: typed audit fields and required event
families, bounded rejection reporting, postcommit expiry events, strict protocol
error/query handling, certificate responsibility boundaries, keyed long-poll
wakeups and cancellation, real requester signal cleanup, deterministic process
crash/drop-response coverage, atomic CA-file crash recovery and release-binary
fault exclusion. The full Go gate, both-language fixture regeneration and real
software-phone/HTTPS/SSH interoperability passed. See the
[M3 exit report and case map](docs/testing/m3-evidence-2026-11-14.md).

M5 has started with the SDK host boundary in `Sources/OnePasswordCore`:
bounded Extism host memory, category-only errors, and isolated HTTPS exchanges
restricted to 1Password subdomains. The transport refuses redirects, limits
responses while streaming, and accepts the enclosing read's monotonic deadline.
The pinned Wasm module now loads through a lazy app-lifetime worker with the
restricted imports and only `ItemsList`/`ItemsGet` invocations. Reads run serially,
with an authenticated client cached per vault entry/token generation and a
required authorization callback before every read, including cached reads.
Clients are evicted on credential invalidation or an authentication failure.
Credential-free tests cover the boundaries, lifecycle and repeated malformed-token
rejection by the real core. `RogerCore` now has typed vault snapshots, the
`VaultReading` seam, strict SDK response decoding and the allowlisted list/item
projection. Projection checks vault and item identity, compares the reviewed name
as UTF-8 bytes, omits OTP fields and attachments, and enforces 32 KiB of encoded
plaintext without truncation.

Settings now offers token enrollment by system paste control or an in-app QR
scanner for configured vault entries, plus biometric Replace and Forget actions.
Tokens are ECIES-wrapped to per-generation Secure Enclave keys and stored only as
ciphertext in device-only, nonsynchronized Keychain records. Replacement commits
one new record before deleting the previous key, and launch cleanup prunes tokens
outside phone policy and orphan keys. The `OnePasswordVaultReader` adapter checks
the biometric state and performs a fresh biometric-protected token-key signature
before every SDK read, including a cached-session read. Only a cache miss unwraps
the token for sign-in. The SDK adapter and Settings compile for iPhone, but their
camera, Keychain persistence, ECIES and Face ID behavior have **not yet been
accepted on a physical phone**; E2E-406/407 and the
[warm-session checks](docs/testing/e2e-device.md#7-stage-4-secret-release-m5) remain
required. This does not close M5.

Secret request intake/review, provider error categorization, sealing, durable
result delivery and CLI support remain incomplete. Host imports and HTTP check
the read deadline, and interpreter fuel
bounds computation; a strict wall-clock interrupt inside pure Wasm computation
still needs validation before claiming the 60-second read gate.

Next implementation work:

**1Password and optional discovery (M5).** Continue the production SDK host in
`Sources/OnePasswordCore`; the physical read spike under `scratch/` is reference
evidence, not the production implementation. Validate the new enrollment/custody
path on a physical phone, then implement authenticated secret requests, approval
reviews, sealed releases and CLI support. An explicit per-vault app
action should publish/refresh a complete metadata snapshot after Face ID.
Optional broker `discovery.enabled` defaults off; when enabled the broker
retains catalogs and serves them to requesters authorized for that vault
without per-query approval. Secret values still require individual approval.
Current code does not accept `discovery` yet. The metadata field selection
beyond IDs, names and categories is still an open operator preference; see
[SEC-025 through SEC-028](docs/spec/05-secret-release.md#51-optional-published-metadata-catalog).

Optional M3 device follow-ups: E2E-301's ten-request delivery/latency run,
E2E-307 screenshots, remaining E2E-201 pairing variants and other uncompleted
stage-2 checks. These are nice to have, not blockers or recorded passes. See the
[operator decision](docs/spec/00-overview.md#milestones) and
[device record](docs/testing/m3-device-evidence-2026-11-14.md).

Useful implementation entry points: `internal/broker/config.go` (single config),
`phones.go`/`store.go` (registration and durable state), `admin.go` (local phone
commands), `enrollment.go`/`auth.go` (requester grants), and
`Sources/Roger/AppModel.swift`, `BrokerClient.swift`, and `RogerApp.swift`
(phone setup, networking and UI). Host trust remains an explicit deployment of
the phone CA and host-qualified principals; broker inventory does not prove a
host accepts its certificates. The broker has no 1Password credential.

Validation for automatic pairing: the full `scripts/ci-go.sh` passed, including
race/shuffle, fault tests, vulnerability checks and cross-platform builds.
Simulated phones cover concurrent registration through separate database pools,
legacy v1/v2 migration, restarts, key collisions, transactional rollback,
CA-export recovery and revoked-default routing. The updated
`scripts/m2-interop.py` passed a real Swift software-phone/Tailscale HTTPS/CLI/
Docker OpenSSH exchange without a setup window or host CA fingerprint, including
lost-acknowledgment replay. Swift CI also passed unit tests, the unsigned iPhone
build, signing-workflow tests and fixture verification. See [pairing evidence](docs/testing/m3-pairing-evidence-2026-11-14.md).
APNs software validation and config administration are recorded in the
[APNs checkpoint](docs/testing/m3-apns-evidence-2026-11-14.md). That software-only
checkpoint changed no physical phone or production configuration. The subsequent
[physical walkthrough](docs/testing/m3-device-evidence-2026-11-14.md) is accepted;
remaining M3 device checks are optional.
In the restricted local environment, use writable caches, for example
`GOCACHE="$PWD/build/go-cache" STATICCHECK_CACHE="$PWD/build/staticcheck-cache"`;
the vulnerability check needs network access and CLI integration tests bind
loopback ports.

M1's software-CA proof included 1,000 real Linux SSH logins and the scope,
forwarding, revocation and expiry matrix; see the
[M1 exit evidence](docs/testing/m1-evidence-2026-11-13.md). Earlier approval and
1Password spikes are closed and kept under [`scratch/`](scratch/README.md).
The [threat model](docs/threat-model-2026-11-13.md) predates these M3 scope changes;
it does not establish validation of the revised pairing or metadata design.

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

M0 provides the SwiftPM package, Go module, build and signing scripts, CI commands, and initial fixture generator. M1 completes canonical certificate/secret intents, HTTP authentication, sealing context bytes, account/source validation, public-key and DER conversion, fixed-shape certificate encoding and strict decoding, and independent Go verification through the specification-approved `golang.org/x/crypto/ssh`. The [interoperability harness](docs/testing/m1-interop.md) verifies 1,000 software-CA signatures through real Linux SSH logins and exercises the scope, forwarding, revocation and expiry matrix. M2 completed the authenticated durable certificate queue, enclave-backed phone signing, foreground polling, and automatic return to `roger`; see [online approvals](docs/testing/m2-online.md). Push is now part of M3; secret release and metadata discovery are M5. The [milestones](docs/spec/00-overview.md#milestones) define the exit criteria.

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

## Broker configuration

The broker reads one private JSON file with service settings and a required
`hosts` array (`[]` is allowed while preparing the service). There is no
`configDir`, separate hosts file, or requester file. Requesters use
`roger register`; their phone-approved grants persist in SQLite.

```json
{
  "brokerId": "broker-01",
  "advertisedOrigin": "https://broker.example",
  "listen": "127.0.0.1:8443",
  "stateDir": "/var/lib/roger",
  "hosts": [
    {"id": "storage-01", "name": "Storage", "kind": "ssh",
     "address": "storage.example", "port": 22,
     "caFingerprint": "SHA256:REPLACE_WITH_PHONE_CA_FINGERPRINT"}
  ],
  "limits": {"pendingPerRequester": 5, "pendingTotal": 100, "createPerMinute": 6},
  "apns": {"enabled": false},
  "log": {"level": "info"}
}
```

Replace the example CA fingerprint with the actual phone CA fingerprint for
explicit routing. On a fresh broker, hosts may omit it and use the durable
first-paired default; upgraded v1/v2 installations retain explicit routing.
For an existing installation, move the old host array into the broker config,
remove `configDir`, and enroll former bootstrap requesters using `roger register`
before requesting access. Restart to apply config edits; existing database
requests and enrolled identities are retained. Keep the config at mode `0600`.
An APNs signing key remains a separate private file referenced by its path.

Optional 1Password metadata discovery is planned with M5: a broker setting,
`discovery.enabled` (default false), permits the app to publish a complete vault
metadata snapshot that the broker retains and serves to authorized requesters
without per-query approval. This is pending implementation; current binaries do
not yet accept that setting. Secret values still require individual approval.

## Phone administration

Local phone listing and revocation are available. Run these as the broker
service account, using its private configuration:

```sh
roger-broker config validate --config /etc/roger/broker.json
roger-broker phone list --config /etc/roger/broker.json
roger-broker phone revoke 'SHA256:TRANSPORT-FINGERPRINT' --config /etc/roger/broker.json
```

Use the **Phone** transport fingerprint from the list. Revocation immediately
expires that phone's pending certificate requests and prevents new work from
being routed to it, without restarting the service. Repeating the command is
safe. Already issued certificates remain valid until expiry; use host-side
revocation to invalidate them. Human-readable output goes to stderr; the
`request.expired` events and the `phone.revoked` event go to stdout after the
transaction commits.
A fresh broker accepts its first phone using the existing typed HTTPS URL setup;
no `pair` command is needed. Hosts without `caFingerprint` use that phone as the
durable default immediately, including after restart. Run `phone list` to inspect
the CA fingerprint and exported public key, compare with the phone, and install
host trust and host-qualified principals explicitly. Additional/replacement phones
require `roger-broker pair`; they never inherit default routing. If the default
is revoked, set explicit host fingerprints for the intended replacement and
restart. Upgraded v1/v2 databases stay closed and keep their explicit routes;
no legacy default is inferred. APNs permission/token setup and config validation
are implemented. Real APNs behavior is recorded in the accepted
[device walkthrough](docs/testing/m3-device-evidence-2026-11-14.md); software
hardening is recorded in the [M3 exit report](docs/testing/m3-evidence-2026-11-14.md).
Remaining stage-2/3 device checks are optional follow-ups.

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
