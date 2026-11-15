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
**M5 is in progress:** the SDK host, token custody, projection, HPKE, broker
queue, phone approval/delivery and secret CLI are implemented. Core physical-phone
release, cancellation, denial, expiry and recovery checks passed. SDK hardening,
the remaining required stage-4 acceptance and metadata discovery remain unfinished.
The token lifecycle phone checks listed below are nice-to-have and nonblocking. See
[the approval checkpoint](docs/testing/m5-secret-approval-2026-11-15.md).

## Handoff for the next agent

### Branch, decisions and evidence

Continue on **`m5-secret-release`**. The custody baseline is `1ddfb2a`; the
HPKE/broker continuation is described in
[the software checkpoint](docs/testing/m5-crypto-broker-2026-11-14.md). Check
`git status` and recent commits before editing; continuation changes may be uncommitted.
M1–M3 are complete, M4 was absorbed into M3, and
**M5 is not complete**. Remaining M3 device checks are optional and must not be
reopened as blockers. See the [M3 exit report](docs/testing/m3-evidence-2026-11-14.md).

Read the [current architecture](docs/architecture.md),
[secret-release specification](docs/spec/05-secret-release.md),
[protocol section 9](docs/spec/01-protocol.md#9-secret-release),
[iOS app specification](docs/spec/02-ios-app.md),
[broker/CLI specification](docs/spec/03-broker.md), and
[test catalog](docs/testing/test-spec.md). Specs and diagrams include target
behavior; they are not evidence that the implementation or phone test passed.
The older [threat model](docs/threat-model-2026-11-13.md) is historical and needs
reconciliation with the cached-session design as M5 is completed.

The operator explicitly chose to keep **one lazily loaded Wasm instance and
separate authenticated clients per vault entry/token generation alive until the
app closes**, to avoid repeated sign-in cost. Preserve this decision: **every
release, private list, retry and catalog publication still requires fresh
biometric key authorization**, including warm-session reads. A warm read does
not unwrap the token. A cold read unwraps it only for `init_client`. Replacing or
forgetting a token, policy/key invalidation or an authentication failure evicts
the relevant client. No automatic read/sign-in retry is authorized by an old
approval. Local token-key signatures never leave the phone and do not
authenticate a sealed result to the requester. See SEC-021 and D36.

Settings **Test connection** passed against the configured `infra` vault after
token enrollment. On November 15, the operator also accepted live list and
`roger-test` item release, repeated release with fresh Face ID in a warm app,
biometric cancellation with no release, wrong-name/missing-item denials, and
unapproved expiry. Lost-acknowledgment replay and app-restart recovery each
preserved one read and the same encrypted result, required no additional Face
ID, and removed phone ciphertext after acknowledgment. Requester checks verified
nonempty matching env/file bindings and cleanup without printing the credential.
See [the approval checkpoint](docs/testing/m5-secret-approval-2026-11-15.md) for
request IDs, digests, observations and limits.

The complete M5 device walkthrough remains pending. Earlier SSH/APNs evidence
must not imply M5 acceptance. `scratch/` contains closed spikes, including a real
1Password read; these are references, not production code or milestone exits.

### M5 implemented so far

| Entry point | Current behavior |
| --- | --- |
| `Sources/OnePasswordCore/SDKInstance.swift`, `SDKRead.swift`, `CoreHTTP.swift`, `ExtismKernel.swift` | Pinned module verification, restricted imports, bounded host memory, isolated HTTPS to allowed 1Password subdomains, no redirects, response limits, serialized app-lifetime interpreter and authenticated-client cache. Only `ItemsGet` and `ItemsList` invocations. Public bridge in `OnePasswordCore.swift`. |
| `Sources/RogerCore/SecretProjection.swift`, `StrictJSON.swift` | Typed snapshots, `VaultReading`, strict bounded SDK JSON decoding, item/vault identity checks, UTF-8 byte comparison of the approved name, allowlisted item/list plaintext, OTP/attachment exclusion and exact 32 KiB encoded-output limit. Lists retain every overview, including duplicate names. |
| `Sources/RogerCore/TokenEnrollment.swift` | Token syntax validation and a one-use replacement permit bound to the entry/current generation, expiring after 60 seconds. |
| `Sources/Roger/TokenStore.swift` | ECIES wrapping to generation-specific Secure Enclave keys, device-only nonsynchronized Keychain records, staged replacement, Forget, policy/orphan cleanup, biometric-state binding, fresh enclave-key authorization on every read and `OnePasswordVaultReader` adapter. |
| `Sources/Roger/TokenEnrollmentView.swift`, `RogerApp.swift`, `AppModel.swift` | Settings enrollment by system paste or QR, status/time only, biometric Replace/Forget, clipboard clearing after paste, camera permission handling, SDK version/digest and a `vaultReader(entryID:)` factory. Settings connection testing uses it for a biometric overview read. Secret request approval now calls the same biometric adapter through `ApprovalVaultReader`. |
| `Sources/RogerCore/SealedSecret.swift`, `internal/sealed` | Native CryptoKit/Go base-mode HPKE, X25519/HKDF-SHA256/ChaCha20-Poly1305, empty AAD, canonical request context, fresh encapsulation and bounded opening. Both are connected to the phone/CLI pipeline; the broker cannot import the Go crypto package. |
| `internal/api/secret.go`, `internal/intents/secret.go`, `internal/broker` | Vault inventory and authenticated secret intake, enrollment grants/routing, opaque sealed-result storage, immutable retries, `released` state, digest-only audit and expiry cleanup. Schema v5 preserves certificate/routing state. |
| `Sources/RogerCore/SecretRequest.swift`, `SecretLedger.swift`, `Sources/Roger/SecretApproval.swift`, `SecretReviewView.swift` | Signed vault intake, local policy/time checks, metadata-only review, one biometric read, name/ID validation, projection/sealing, durable ciphertext retries and metadata-only history. Feedback belongs to one request; final read rejections show a stable notice. |
| `internal/rogercli/secrets.go`, `secret_process.go` | In-memory recipient keys, authenticated list/exec, strict opening/JSON validation, explicit env/file bindings, streaming redaction, terminal/process-group handling and cleanup. |
| `fixtures/vectors/sealed-*.json`, `fixtures/onepassword/` | Independent Swift/Go list/release HPKE vectors and the synthetic SDK catalog, including duplicate names, OTP/attachments, extra properties and oversize output. |

Tests cover malformed-token rejection by the real pinned core, session reuse
and isolation, authorization cancellation, invalidation, token/permit boundaries
and projection/privacy/size cases. **The operator reported a successful live
connection check after enrollment and reinstall. Remaining custody/biometric, camera,
invalidation and persistence cases are not claimed as passed. The operator
designated the specific token lifecycle phone checks below as nonblocking.**

### Nice-to-have phone follow-ups

On 2026-11-15 the operator marked these tests **nice to have, nonblocking**:

- Relaunch Roger and confirm the enrolled token still works.
- Cancel Replace/Forget and confirm nothing changes.
- Test token revocation and replacement recovery.

Keep them as optional follow-ups, not passed tests or M5 blockers. Exact case
portions are recorded in the [runbook](docs/testing/e2e-device.md#7-stage-4-secret-release-m5)
and [milestone decision](docs/spec/00-overview.md#milestones). Implementation
security behavior and automated coverage remain required; this is a change to
phone acceptance priority only.

### Next work, in order

1. **Finish SDK hardening and custody acceptance.** Live `ItemsGet`, list,
   warm-session approval, cancellation and item-only not-found have passed.
   Still validate synthetic-vault boundaries, two-entry isolation,
   required enrollment, device restart/reinstall persistence, Forget and policy
   invalidation cases under
   [E2E-406/407](docs/testing/e2e-device.md#7-stage-4-secret-release-m5), excluding
   the optional portions above. Preserve
   the signing identifiers, CA/transport keys and cached-client design. Keep
   destructive biometric/CA lifecycle drills in runbook order; E2E-114 is last.
   Complete provider error mapping without exposing provider text. Establish a
   strict 60-second wall-clock interrupt inside pure Wasm: import/HTTP deadlines
   and finite fuel do not currently prove that guarantee.
2. **Complete phone stage-4 acceptance.** The read/seal/upload path and durable
   retry/restart recovery have live evidence. Cover the remaining synthetic,
   policy, custody, privacy and fault matrix before claiming the milestone.
   Preserve the opaque broker boundary, immutable decisions, exact retries,
   no-plaintext storage and expiry cleanup. The iOS suspension/deadline
   limitation is recorded in the checkpoint.
3. **Complete requester acceptance.** `roger secrets list/exec`, strict opening,
   bindings, streaming redaction, signals, terminal input and cleanup have
   software coverage; live env/file delivery and cleanup also passed. Finish
   the live canary/privacy/redaction and negative/fault case mapping. Guaranteed
   erasure of hidden Go key/string copies remains an explicit gap under
   MNT-014/015; do not claim strict zeroization from clearing owned byte slices.
4. **Implement optional published metadata discovery.** Optional means disabled
   by default in deployment, not omitted from M5's specified deliverable.
   `discovery.enabled` is not accepted by current config. Add explicit
   biometric Publish/Refresh per vault, complete snapshot validation/atomic
   replacement, persistence, current phone/uploader and requester-grant checks,
   last-published status, and CLI discovery without per-query approval. Secret
   reads still need approval. The allowlist beyond ID/name/category is an open
   operator decision; settle it before adding provider properties. Follow
   [SEC-025–028](docs/spec/05-secret-release.md#51-optional-published-metadata-catalog).
5. **Close M5 with evidence.** Map all secret portions of SWT/GOT/IOP/INT/FLT to
   real assertions; cover fault recovery and canary absence as well as success.
   Run the remaining required [stage-4 phone scenario](docs/testing/e2e-device.md#7-stage-4-secret-release-m5),
   including actual 1Password reads, warm-session biometric behavior, renamed and
   missing items, retry/expiry, CLI binding/redaction/cleanup and
   discovery authorization/privacy, with the optional token lifecycle portions
   above explicitly recorded as nonblocking. Write an M5 exit report with commits,
   versions, case IDs, outcomes and supporting evidence; update README,
   architecture and fixture inventory. M5 closes only when its
   [exit criteria](docs/spec/00-overview.md#milestones) pass. M6 rotation/recovery
   drills remain a separate milestone.

### Validation and local environment

The current approval checkpoint records **82 passing Swift tests**, 15 signing
workflow tests, iPhone release builds, Go race/fault suites, static/vulnerability
checks, cross-platform builds and 72-fixture reproducibility. Physical evidence
covers the cases above, not the entire M5 acceptance matrix. See
[the current checkpoint](docs/testing/m5-secret-approval-2026-11-15.md) and the
[earlier crypto/broker checkpoint](docs/testing/m5-crypto-broker-2026-11-14.md)
for precise software scope and remaining gaps.

Use the repository checks as the work grows:

```sh
CLANG_MODULE_CACHE_PATH="$PWD/build/swift-cache" swift test
scripts/ci-swift.sh
GOCACHE="$PWD/build/go-cache" STATICCHECK_CACHE="$PWD/build/staticcheck-cache" scripts/ci-go.sh
```

Swift CI includes the unsigned iPhone build, signing tests and fixture checks.
Go CI includes race/shuffle, fault injection, static analysis, vulnerability
checks and cross-platform builds. The sandbox has previously blocked SwiftPM's
nested sandbox, Security.framework test-key creation and `dsymutil`; use the
appropriate execution permissions rather than changing security behavior or
assertions. Network vulnerability checks and loopback integration tests also
need their normal environment access. Never print or copy private signing inputs
or service-account tokens into the transcript, builds, fixtures or evidence.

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

### Find the 1Password vault ID

With 1Password CLI (`op`) authenticated on your Mac and `jq` installed, look up
the vault by its name. For the `infra` vault, the command used during setup was:

```sh
op vault get "infra" --format json | jq -r .id
```

Replace `infra` with your vault's name, keeping the quotes. This prints just the
vault ID. Use that output as `vaultId` in the private phone policy's entry of
kind `vault`; the display name alone is not the vault ID.

Rebuild and install with `./build.sh --install` after adding the entry. Its
1Password section then appears in Roger Settings, where you enroll the
service-account token and tap **Test connection**. The token is enrolled on the
phone separately and never goes into the policy.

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
