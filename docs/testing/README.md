# Testing Roger

Regression suites and public fixtures live beside the production components.
This guide describes the maintained checks; open validation work lives in
[issues](../../issues/README.md). No document here claims an unrun device check passed.

## Automated checks

From the repository root:

```sh
CLANG_MODULE_CACHE_PATH="$PWD/build/swift-cache" swift test
GOCACHE="$PWD/build/go-cache" go test -race -shuffle=on ./...
GOCACHE="$PWD/build/go-cache" go test -race -tags faultinject ./...
python3 -m unittest discover -s scripts/tests -v
./fixtures/generate.sh --check
scripts/check-docs.py
```

`./scripts/ci-swift.sh` stages and verifies the vendored SDK, builds and runs
the macOS tests, compiles an unsigned arm64 iPhone release, exercises synthetic
signing and profile checks, and verifies fixtures. The Swift fixture producers
reuse the macOS test build in the same coverage mode. Standalone fixture
generation builds the Swift tests as needed. The CI script also checks that
dependency resolution kept the lockfile intact. An intentional dependency
update belongs in the same change.

`./scripts/ci-swift.sh --host-only` runs the macOS tests and Swift fixture
producers. Hosted CI runs the Go fixture producers on Linux.

`./scripts/ci-go.sh` checks formatting/modules, vet, pinned staticcheck and
vulnerability tooling, shuffled race tests, fault-tagged race tests, the release
fault-code boundary and CGO-free Darwin/Linux builds. Network lookup and loopback
access must be available. Linux can verify Go-produced fixtures with
`./fixtures/generate.sh --check --producer go`; macOS verifies both producers.

`./scripts/ci-nix.sh` checks formatting and evaluates the three flake systems.
The policy evaluation fixture covers the disabled, provisioning, allowlist and
unrestricted macOS sudo configurations using synthetic inputs. It checks the
rendered PAM and sudoers policies, listener settings, the launchd revision
after a port or trust change, and the fail-closed sudo Defaults parser. Host activation checks are tracked in
[issue #0043](../../issues/0043-feature-med-in-progress-offer-macos-sudo-integration.md).
The script builds the requester and broker on the current platform and the PAM bundle
on macOS, checks their release versions and the packaged callback shell, and
builds the requester from a clean downstream flake with a shared Nixpkgs input.

[Hosted CI](../../.github/workflows/ci.yml) runs on pull requests and pushes to
`main`. In the pull request's **Checks** tab, **Build and test (Linux)** runs
the Go suite and verifies the Go fixture producers. **Swift tests (macOS)**
runs the Swift suite and verifies the Swift fixture producers. The **Unsigned
iPhone release build** runs in parallel. **Formatting and sanitizers (macOS)**
checks Swift formatting and runs the standalone PAM C tests under
AddressSanitizer and UndefinedBehaviorSanitizer. It also runs the synthetic
signing and repository tests. **Build and test (macOS)** reports the combined
status of the Swift tests, iPhone build, and signing and repository tests.
**Lint (Linux)** runs ShellCheck on tracked shell scripts. **Workflow audit**
runs zizmor offline.
**Dependency review** runs on pull requests and checks dependency changes
recognized by GitHub's dependency graph for known vulnerabilities.

The hosted jobs require 70% aggregate coverage separately for Go statements and
Swift lines. Go measures all first-party packages built by the Linux race
suite, including coverage across package boundaries. The fault-tagged suite
runs separately. Swift measures first-party `Sources/` lines instrumented by
the macOS test binaries. The report includes per-target results and omits
iOS-only code. The coverage job reads the existing suite results without
rerunning the tests. The Actions run's **Summary** page includes a **CI
check summary** table with each check's runner OS, outcome, and coverage
percentage where applicable.

Use these commands to exercise the new checks locally:

```sh
zizmor --offline .github/workflows
git ls-files -z -- '*.sh' | xargs -0 shellcheck
scripts/check-swift-format.sh
scripts/test-pam-c.sh --sanitize
ROGER_CI_COVERAGE=1 scripts/ci-go.sh     # Linux matches the hosted gate
ROGER_CI_COVERAGE=1 scripts/ci-swift.sh   # macOS with Xcode
```

[CodeQL](../../.github/workflows/codeql.yml) scans Go, C/C++, Python and GitHub
Actions. Swift CodeQL scanning is paused. The regular macOS CI job runs Swift
tests and builds the unsigned iPhone app.

To activate result uploads after this workflow reaches `main`, disable CodeQL
default setup in the repository's Advanced Security settings, set the Actions
variable `ROGER_CODEQL_UPLOAD` to `true`, and dispatch **CodeQL** on `main`.
GitHub blocks uploads from custom CodeQL workflows while default setup is active.

The [Nix package checks workflow](../../.github/workflows/native-build.yml) installs
Nix on GitHub-hosted Linux x64 and macOS ARM64 runners and runs the package
checks after changes reach `main`. It can also be dispatched manually on a
branch to verify packaging changes before merge. The hosted build and protocol
workflow runs the Go and Swift suites, including the unsigned iPhone build.

## Suite map

| Location | Coverage |
| --- | --- |
| `Tests/AWSAuthTests/` | Synthetic OIDC registration/token responses, PKCE, exact one-use callbacks, endpoint substitution and cancellation |
| `Tests/RogerCoreTests/` | Wire/certificate codecs, signatures, requester and vault state, approval/history durability, secret projection/sealing and connection adapters |
| `Tests/OnePasswordCoreTests/` | Module pin, Extism/HTTP limits, fuel/deadline boundaries, fixed errors, session authorization/cache isolation; real pinned core with an intentionally invalid token |
| `internal/api/`, `internal/wire/`, `internal/sshcert/`, `internal/sealed/` tests | Strict JSON, signed messages, independent certificate verification and HPKE opening |
| `internal/broker/*_test.go` | SQLite migrations, auth and enrollment, queues, audit/privacy, pairing/APNs, retired-route rejection, concurrency and fault behavior |
| `internal/cli/`, `internal/rogercli/{command,config,register}_test.go`, `internal/broker/cli_test.go` | State-free help/completion, scoped and interspersed flags, profile lookup and enrollment, usage diagnostics, exact commands, and verbatim child arguments |
| `internal/rogercli/*_test.go` | Authenticated requester paths, key lifetimes, env/file bindings, redaction, process groups/terminals, signals and discovery |
| `internal/pamroger/*_test.go` | Certificate trust, bounded callback input, proof attempt isolation and optional real OpenSSH authentication record check on macOS |
| `scripts/tests/` | Synthetic signing/provisioning and build workflow; no Apple account or device |
| `fixtures/` | Reproducible public parser, SDK and cross-language vectors |

The host tests and fake readers do not validate live 1Password credentials,
Secure Enclave behavior, device biometrics or APNs delivery. Those require
[physical-device validation](device.md).

For the one-button phone reset, optional external cleanup notes and fixed ignored
workspace conventions, see [development cleanup](development-cleanup.md).

## Reusable manual harnesses

To test direct login without the broker, run
`ROGER_TEST_OPENSSH=1 go test ./internal/rogercli -run TestExportedCertificateWorksWithOpenSSHOffline`
on a host with OpenSSH client/server executables and a usable local Unix account.
The check starts a disposable loopback listener and uses synthetic keys and a
broker on an ephemeral port. It exports with `roger cert`, closes the broker
and logs in with OpenSSH using the export and a pinned host key.

For native alias initialization, use `go test ./internal/rogercli -run TestNativeSSHConfig`
and inspect the effective OpenSSH configuration. For refresh, run
`ROGER_TEST_OPENSSH=1 go test -race ./internal/rogercli -run 'TestNativeSSHCredential|TestConcurrentNativeSSHRefresh'`.
This checks real authentication through a stable alias, interruption,
concurrent refresh, scope rejection and broker outage using disposable
OpenSSH and synthetic approval state.

On macOS, `scripts/test-pam.sh` builds the PAM bundle, verifies that the relocated
callback shell ignores caller arguments, checks the module exports and sibling
discovery with a standalone load probe, exercises path
ownership, mode, ACL, symlink and helper digest checks, runs the local proof tests
and starts a disposable loopback OpenSSH session with
synthetic keys. It checks whether `ExposeAuthInfo` carries the sudo
certificate accepted by the server and whether the same server rejects an
ordinary SSH certificate with the same request ID. The staging and
recovery checks in [Roger-backed sudo](../design/sudo.md#staging-and-recovery)
exercise the actual privileged integration separately.

- `scripts/interop.sh`: fresh Swift software-CA certificates, independent Go
  checks and real Linux SSH logins in disposable Docker containers. Exercises
  account/source scope, expiry, forwarding and revocation controls. Uses
  temporary synthetic keys, not your phone's CA.
- `python3 scripts/online-interop.py`: real requester and broker over an isolated
  Tailscale HTTPS route, a Swift software phone and a Docker SSH server. Checks
  pairing/enrollment, signed intent, delivery/retry and certificate reuse without a
  physical phone. Requires macOS, Docker and Tailscale; it removes only its own
  route/container and keeps logs under ignored `build/`.
- `python3 scripts/online-interop.py --sudo`: drives a signed `sudo-auth`
  request through the real HTTPS broker and Swift software phone. The
  disposable Docker client connects over the container's own IPv4 loopback.
  OpenSSH runs the forced callback and exposes the exact signed certificate.
  An ordinary SSH certificate with the same CA, leaf and request ID is denied.
  This covers the online protocol and callback. Device biometrics and macOS PAM
  timestamp behavior require their own observations.
- `python3 scripts/online-interop.py --sudo --device`: runs the positive sudo
  callback case with the installed iPhone app. In Roger Settings, record the
  current broker URL before switching to the printed temporary URL. Register
  using the existing phone CA, compare its fingerprint with the driver, then
  confirm the match on the terminal. Compare and approve the synthetic
  requester, then review and approve its sudo window on the phone. Restore
  the prior broker connection after the test. The driver removes its own
  temporary route, broker state, and Docker resources.
- `scripts/e2e.sh --origin HTTPS-ORIGIN up`: prepares an owner-only local device
  scenario, recovery identity and disposable SSH server under
  `e2e/current/`.
  Its `serve`, `request`, `collect` and `down` commands support manual
  verification. For `e2e.sh request`, put any remote command after `--` (for example
  `scripts/e2e.sh request e2e-sshd -- id -un`). Decisions remain explicit phone
  actions. Use fresh isolated
  state and a dedicated Serve port; never repurpose a running deployment.

Retain only useful numeric/metadata summaries of manual runs. Local evidence can
contain private state; do not add it to Git or recreate dated completion-report
archives. Record issue outcomes in the closing commit.

### Testing downstream agent guidance

Build the requester into a fresh private directory under ignored `build/`.
Set `ROGER_SKILL_FIXTURE_DIR` to an empty subdirectory and run
`go test ./internal/rogercli -run '^TestRogerAgentSkillFixture$' -count=1 -v`
in a separate terminal. Wait for the fixture's `ready` file. It starts a
disposable loopback OpenSSH server and an HTTPS service that simulates phone
decisions and vault data. For calls to the built Roger only, set
`SSL_CERT_FILE` to the fixture's `broker.pem`, `SSL_CERT_DIR` to a nonexistent
directory inside the fixture, and `GODEBUG=x509sslcertoverrideplatform=1` so
the Go TLS client uses the fixture trust on macOS.

To test your integration, start fresh Claude Code and Codex sessions with
your deployment’s agent instructions. Give each its own fixture profile, `claude.json` or `codex.json`,
and the built Roger path. Use equivalent prompts without supplying Roger
command syntax. Ask each to run a read-only command on `test-host` directly
and through a native OpenSSH handoff, handle a denial on `denied-host`, and
bind the `credential` field of `demo-item` (exact name `Fixture credential`)
in `test-vault` to a child that checks for the value without printing it.
For SSH, give the configured login account, source `127.0.0.1/32` and
five-minute duration. The fixture delays each terminal decision to exercise
waiting. Keep all agent tool calls within the synthetic workspace.

Record first-attempt success, incorrect or duplicate commands, questions,
and operator intervention. Create a `stop` file in the fixture directory
to stop it and print a summary of synthetic request outcomes. Keep raw
transcripts and test credentials out of Git. Rerun any affected tasks in
fresh sessions after editing your deployment’s guidance.

## AWS checks

AWS intent codec regression checks: `go test -race ./internal/api ./internal/intents ./internal/wire ./internal/awsprofile` and
`swift test --filter aws`. Regenerate the shared public vectors with
`python3 fixtures/generate-aws-intent.py` and `python3 fixtures/generate-aws-profile.py`.
The [AWS library contracts](../reference/aws-requests.md) document signed request fixture
regeneration. These checks do not exercise AWS or a phone.

AWS local trust tests run with `swift test --filter awsTrust` (also in full Swift
CI). They exercise synthetic archive/save failures and concurrent updates. UI,
backup exclusion and device-lock observations remain tracked in #0012.

Signed profile proposals: `go test -race ./internal/intents ./internal/rogercli ./internal/wire`
and `swift test --filter awsProfileProposal`. The [proposal contract](../reference/aws-requests.md#signed-profile-proposal-export-and-intake)
documents independent byte-vector and signed-fixture regeneration. These checks
include broker delivery and durable phone decisions using synthetic data; they
do not observe physical phone paste/review.

Broker proposal integration: `go test -race ./internal/broker ./internal/rogercli`
and `go test -race -tags faultinject ./internal/broker`. Coverage includes v6→v7
migration preserving existing work, caller/signature isolation, queue limits,
expiry, concurrent immutable decisions, restart and process crash/dropped response.
`swift test --filter awsProfileProposal` includes archive v1→v2 migration, atomic
profile/handled-ID saving, uncertain saves and duplicate delivery after a later
grant. Settings refresh, actual phone review/lock/backup and relaunch still require
physical observation under #0012; these tests need no AWS account or phone.

AWS SSO compatibility: `swift test --filter 'awsAuthorization|awsLoopback'` exercises synthetic
flow/HTTP/parser failures, ignored token extensions with strict required-field/
duplicate protection, and real Mac loopback binding/receipt/cancellation; full Swift CI also compiles the iPhone browser adapter.
[Physical callback/token/cancellation checks](device.md#aws-sso-compatibility)
were observed under #0014. The sign-in observation could not establish which
factor satisfied the IdP. No automated test calls AWS or changes an anchor.

AWS local keys/certificates: `swift test --filter 'awsGeneration|awsCertificate'`
and `go test -race ./internal/awscert`. Full Swift CI compiles the real unsigned
Secure Enclave/Settings adapters. Deterministic public fixtures are regenerated
with `python3 fixtures/generate-aws-certificates.py` (Python `cryptography >= 45`,
used only for fixture regeneration); `--check` compares without writing. Swift
and Go consume the committed fixture without that Python dependency. The suite
also covers strict generation-archive v1→v2 migration and the synthetic enrollment
engine's mutation failures, wrong readback, restart reconciliation, authorization
cleanup and remote-generation deletion guard. These checks establish no enclave
custody, biometric behavior, live SSO/bootstrap exchange or AWS acceptance; follow
[physical local-staging checks](device.md#aws-local-key-staging). The main device
flow was observed in #0017; remaining fault/accessibility checks are in #0018.
