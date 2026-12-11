# Software development process

Roger 0.1 consists of a Swift iPhone app, a Go broker and a Go requester CLI.
Start with [README.md](README.md) for build/deployment orientation and
[the architecture](docs/architecture.md) for component boundaries.

## Before editing

Read relevant current contracts under `docs/design/` and `docs/reference/`, inspect `git status` and recent
commits, and preserve unrelated or in-progress work. Check for an existing issue
before opening another. Do not modify local deployment state or signing inputs
as part of source cleanup or ordinary development.

## Track work once

Use the file-based tracker in `issues/` and follow
[docs/issue-tracking.md](docs/issue-tracking.md). Allocate IDs from `NEXT_ID`;
filenames own type, importance and state, and dependency edges use numbers.
Move deferred work and incomplete validation into issues. Keep acceptance
criteria concrete and optional checks optional. Do not create parallel milestone
status, dated handoffs, progress diaries or completion-report archives.

Design, reference and architecture documents describe what the current code does. Update code, tests
and contracts together when behavior changes; preserve requirement IDs. State
actual security/OS/runtime limitations. A software test is not a physical-device
observation, and labeling a version never marks an unrun check as passed.

## Implement and validate

Roger is designed for a single operator through at least 1.0. SSH is the first go-live
workflow. Before 1.0, breaking changes to commands,
protocols, configuration and persisted state are allowed. For incompatible
state changes, discard the incompatible development data and document an
explicit reset and fresh setup. Prefer **Erase all local Roger data** on
the phone, delete the selected requester profile's local data, and start with
an empty broker state directory when its state is incompatible. Keep resets
operator-initiated. See the [reset procedures](README.md#reset-upgrade-and-remove).

Keep `RogerCore` independent of UI, networking, Keychain and provider credentials.
Keep the Wasm host in `OnePasswordCore`; the broker must never import the secret
opening package or hold provider credentials. Preserve signing identifiers,
CA/transport keys, fresh authorization on every vault read, per-entry/generation
client isolation, immutable approval decisions and ciphertext-only retry.

Follow [the Go engineering standard](docs/go-best-practices.md). Keep changes
focused, add meaningful regression coverage for behavior changes, and run checks
appropriate to the touched components. The maintained commands and harnesses
are in [the testing guide](docs/testing/README.md). Full CI entry points are:

```sh
scripts/ci-swift.sh
scripts/ci-go.sh
scripts/check-docs.py
```

For Roger CLI changes, verify the command reference and integrator examples
against the built CLI's help and behavior. Update affected documentation in
the same change.

Keep the README's [agent environment setup](README.md#configure-agent-environments),
the [agent configuration guide](docs/install/agent-guidance.md), and its
example instruction and skill files current when requester setup, approval
behavior, or agent-facing commands change. Use synthetic deployment details
in the examples.

Swift CI compiles an unsigned iPhone release and runs fixture/signing checks; Go
CI includes race/fault suites, static/vulnerability checks and cross-platform
builds. macOS SwiftPM, Security test keys, loopback tests and vulnerability
lookups need their normal execution permissions. Do not weaken security behavior
or assertions to work around an execution sandbox.

Use GitHub-hosted runners for every Roger Actions job, including manual
validation and package builds. Keep Roger out of self-hosted runner groups.

Use synthetic data. Never commit or print private keys, tokens, provider values,
local broker configs, device archives or credential-bearing logs. Keep private
manual-test artifacts under ignored `e2e/` or `build/`. Retain maintained tests
and fixtures; remove throwaway spikes and reports after their enduring contracts
or remaining work have been captured. Do not delete active local state in a
cleanup. The existing threat-model files are reserved for the separate update.

## Finish a change

Review the diff, run relevant checks and repair documentation links. Report
what changed, validation and any actual limitations. Close the issue with the
implementation or explicit decision and follow the tracker pruning rules.
Keep secrets and detailed local run transcripts out of commit messages.

`internal/version/VERSION` is the release-version source for both Go binaries
and app packaging. Track wire protocol and database schema versions separately
from the software release version. A release/version change does not authorize
publishing, tagging, installing or changing a running deployment by itself.
