# 0026 — Move roger-broker to the shared Cobra command conventions

**Found:** CLI usability review of `roger-broker` 0.1 (#0024)
**Affects:** `cmd/roger-broker/main.go`, `internal/broker/command.go`, `internal/broker/admin.go`, [§6 of the broker specification](../docs/spec/03-broker.md#6-pairing-and-phone-administration), README broker deployment section
**Depends on:** #0024, #0025

## What happens

`Run` in `internal/broker/command.go` dispatches by hand. `serve`, `pair` and
`config validate` share one `flag.FlagSet`, and `phone list` and `phone revoke`
build another in `admin.go`. These results were observed with a synthetic
`HOME`:

- `roger-broker --help`, `-h` and `help` print `roger-broker: unknown command`
  and exit 1. With no arguments it prints a one-line hint. A typo such as
  `srve` reports `unknown command` with no suggestion.
- The help for `serve`, `pair` and `config validate` lists `--window`, which
  only `pair` uses. The help for `config validate` is titled
  `Usage of validate`.
- Every subcommand's `--help` exits 1.
- The specification's command table omits `--config FILE` from `phone list` and
  `phone revoke`, although both commands require it.

## Why it matters

Operators run these commands rarely: during deployment, pairing and
revocation, which is exactly when accurate help matters. The impact is bounded
to a handful of commands that need state-directory access.

## What would close this

- `roger-broker` uses the conventions in #0024 and the shared root setup from
  #0025. Its commands are `serve`, `pair`, `phone list`, `phone revoke PHONE`
  and `config validate`, plus `help`, `completion` and `--version`. Each
  command has a description and an example with synthetic paths and
  fingerprints.
- Help, `--version`, `completion` and usage errors run before `LoadConfig`,
  `executableSafe`, push-provider loading or opening the store. A test runs
  each command's `--help` without a config and checks for exit 0 and output on
  stdout.
- Flags are scoped:
  - Every subcommand that needs `--config FILE` requires it.
  - `--window` exists only on `pair` and keeps its 1s–1h bound.
  - `phone revoke` accepts PHONE before or after its flags, and still checks
    the fingerprint format before opening the store.
  - Tests check that `serve --help` and `config validate --help` do not list
    `--window`, and that a typo suggests the intended command.
- Existing behavior is preserved:
  - `roger-broker --version` prints exactly `roger-broker <version>`.
  - Startup, pairing and revocation output, exit statuses and the BRK-005
    checks are unchanged.
  - The `serve --config FILE` and `phone list --config FILE` invocations in the
    README, `scripts/e2e.py` and `scripts/online-interop.py` keep working
    without edits.
  - The tests that drive `Run` with documented forms pass unchanged as
    compatibility checks: `admin_test.go`, `config_test.go` and
    `push_test.go`. No existing test is deleted or weakened.
- The broker imports no requester package and still does not import
  `internal/sealed` (BRK-001).
- Documentation and checks:
  - Add a requirement ID for the broker command conventions without
    renumbering existing IDs.
  - Correct the §6 command table and update the README.
  - Run `scripts/ci-go.sh` and `scripts/check-docs.py`.

## Outcome

The broker uses the shared Cobra conventions. Operational leaves require
`--config`; only pairing accepts `--window`. Fingerprints, arguments and window
bounds are checked before loading config, push credentials or database state.
Existing administration/startup behavior and compatibility tests are preserved.

Validation: full Go CI and documentation checks pass. Help/completion and usage
regressions run without configuration. The broker dependency graph contains
neither the requester package nor the secret-opening package. No deployment
state, app text or signing inputs changed.
