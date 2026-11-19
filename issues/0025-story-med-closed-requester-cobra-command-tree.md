# 0025 — Move the requester CLI to a Cobra command tree

**Found:** CLI usability review of `roger` 0.1 (#0024), reproduced with a synthetic home directory
**Affects:** `cmd/roger/main.go`, `internal/rogercli` (`roger.go`, `register.go`, `online.go`, `secrets.go`, `catalog.go`, `aws.go`, `aws_exec.go`), `go.mod`, `go.sum`, [§10 of the broker specification](../docs/spec/03-broker.md#10-roger), [the AWS intent specification](../docs/spec/07-aws-intent.md), README
**Depends on:** #0024

## What happens

`Run` in `internal/rogercli/roger.go` recognizes `--version`, `--help` and
`--config FILE` only as the leading arguments. Before it dispatches `identity`,
`hosts`, `ssh`, `cert` or `secrets`, it loads the config and sweeps the runtime
directory. Each handler then builds its own `flag.FlagSet`. These results were
observed with a synthetic `HOME`:

- `roger --help` prints a single 515-byte syntax line with no descriptions,
  examples or exit codes. `roger identity --help` and `roger shh` print
  `unknown command; use --help` with no suggestion.
- Without a config, `roger help` and the `--help` of `identity init`, `hosts`,
  `ssh`, `cert` and all three `secrets` commands fail with an
  `lstat …/roger.json` error. When a config exists but the identity does not,
  they fail on the identity file instead. `roger hosts --help` also creates
  the `runtime/` directory, a side effect of the sweep.
- `register --help`, `ssh HOST --help` and the `aws` subcommands' `--help` do
  print flag lists, but exit 1, because `flag.ErrHelp` is treated as a failure.
- `--config` is honored only in first position, so `roger hosts --config FILE`
  reports `hosts takes no arguments`. `ssh` and `cert` require HOST before any
  flag: `roger ssh --help` and `roger ssh --account A HOST` both report
  `supply HOST`, and `roger secrets exec --help` reports `supply ITEM-ID`.
- `ssh` and `cert` share one parser, so `ssh` help lists `--out` and rejects it
  only after parsing.
- `roger secrets --help` and `roger aws --help` print one-line hints. The
  secrets hint omits `discover`. The AWS hint omits `exec`, `submit-profile`
  and `profile-status`.
- There is no shell completion.

## Why it matters

`roger` runs on agent hosts, where people and models alike learn the commands
from `--help`; a model's context reads `roger`'s output (MNT-015). A new machine
cannot discover the `identity`, `ssh` or `secrets` syntax before it is
configured. Scripts cannot tell successful help from a usage error.

## What would close this

- `roger` is a Cobra command tree with these commands:
  - `register`
  - `identity init`
  - `hosts`
  - `ssh`
  - `cert`
  - `secrets discover|list|exec`
  - `aws propose-profile|submit-profile|profile-status|exec`

  It also has `help`, `completion` and `--version`. Root help groups the
  commands (setup, SSH, secrets, AWS), gives each a one-line description,
  notes that every request needs a fresh phone approval, and lists the MNT-011
  exit codes. Every leaf has an example that uses synthetic IDs.
- The #0024 side-effect rule is tested. A table-driven test walks the command
  tree with `HOME` set to an empty directory. For every command it runs
  `--help` and checks for exit 0, output on stdout and an empty directory
  afterwards. The same test covers `--version`, `completion` and
  unknown-command and unknown-flag errors.
- Flag and argument validation still finishes before config loading,
  sweeping, key generation or any network call.
  `TestSecretBindingsAndUsageBeforeRequest` and
  `TestNoSourceMakesNoNetworkRequest` keep passing.
- Configuration errors say what to do next:
  - A missing config names its path and suggests
    `roger register --broker URL --name NAME` or `--config FILE`.
  - A missing identity suggests `roger identity init`.
  - A missing HOST suggests `roger hosts`.

  Errors contain no file contents, keys or tokens.
- `--config FILE` is a root persistent flag and is accepted before or after the
  subcommand. `roger ssh --account A HOST` and `roger ssh HOST --account A`
  are equivalent.
- Flags are scoped to their commands:
  - `--out` exists only on `cert`.
  - `--source` exists only on `ssh` and `cert`.
  - `--timeout` exists only on commands that create a request.
  - `--name`, `--env` and `--file` exist only on `secrets exec`.

  Cobra enforces required and mutually exclusive flags and names them before
  any work starts: the twelve required profile flags, and exactly one of
  `--out` or `--submit`.
- `--source`, `--grant`, `--env` and `--file` use `StringArray`, not
  `StringSlice`, semantics. A regression test passes a comma inside a binding's
  field label (MNT-015) and a comma inside a source value, and checks that
  each stays one value.
- `ssh`, `secrets exec` and `aws exec` take a child command only after `--`,
  and pass everything after `--` verbatim, including `--help`, `--config` and
  `-la`. `ssh` now requires `--`, as the other two already do: a positional
  argument after HOST without `--` is a usage error. This matches the
  documented synopsis, `roger ssh HOST … [-- COMMAND...]`.
- Single-dash long flags such as `-config` stop working, because pflag parses
  them as shorthand clusters. The spec records this change. Repository
  harnesses and app text already use the double-dash forms.
- Existing behavior is preserved:
  - MNT-011 exit codes and the passthrough statuses of `ssh` and
    `secrets exec` (MNT-015).
  - MNT-013: a denial writes nothing to stdout.
  - `roger --version` prints exactly `roger <version>`.
  - The umask and signal context in `main`.
- Existing tests:
  - Tests that drive `Run` with documented argument forms pass unchanged and
    serve as compatibility checks: `roger_test.go`, `register_test.go`,
    `aws_test.go` and `internal/broker/lifecycle_test.go`.
  - Tests that call the current parsers or handlers with raw argument slices
    are ported to the command tree. Each keeps every case and its assertion:
    - `parseAWSExecOptions` and `parseAWSProposalOptions`, in
      `aws_exec_test.go` and `aws_test.go`.
    - `parseSecretOptions` and `secretsWithClient`, in `secrets_test.go` and
      `catalog_test.go`.
    - `onlineWithClient`, in `client_test.go`.
  - No existing test is deleted or weakened. Currently no test asserts the
    old error wording.
- Scripts and app text need no edits and serve as compatibility checks:
  - `scripts/e2e.py`: `--config` first, then `identity init` and `ssh`.
  - `scripts/online-interop.py`: `register`, and `ssh … -- id -un`.
  - The command text in `Sources/Roger/AWSSettings.swift` and
    `Sources/Roger/RogerApp.swift`.

  `scripts/e2e.sh request` passes its arguments to `roger ssh` unchanged, so a
  remote command given there now also needs `--`. The testing guide says so.
- `roger completion bash|zsh|fish` prints a script and exits 0 without a
  config. Completion covers commands and flags. HOST, ITEM-ID and other
  identifier positionals offer no filename completion. Completion never reads
  config, signs a request or contacts the broker. The README documents
  installation.
- Dependency approval and shared setup:
  - Read the pinned version of `github.com/spf13/cobra` under
    [Go standard §2](../docs/go-best-practices.md#2-dependencies) and record
    the reason in BRK-001 and in the change description. When this issue was
    written, the current version was v1.10.2. It requires only
    `github.com/spf13/pflag` v1.0.9 and the Windows-only
    `github.com/inconshreveable/mousetrap` v1.1.0.
  - Do not import `cobra/doc` or Viper. `go mod tidy`/`verify`, `govulncheck`
    and the cross-platform builds pass.
  - Put the shared root setup in one small internal package that imports
    neither `rogercli` nor `broker`, so #0026 can reuse it. That setup covers
    the error prefix, exit mapping, version template, silenced Cobra defaults
    and suggestions.
- Documentation:
  - Add a requirement ID for the requester command conventions without
    renumbering existing IDs.
  - Update the §10 command table: add `register` and `secrets discover`, and
    reference the AWS commands.
  - Update the AWS spec synopses and the README requester sections. Add shell
    completion setup to the README.
  - In [the testing guide](../docs/testing/README.md), add the CLI help and
    compatibility tests to the coverage table, and add the `e2e.sh request`
    note.
  - The examples in `docs/testing/device.md`, `docs/architecture.md` and
    `docs/spec/proposed/aws-roles-anywhere.md` already use compatible forms.
    Change them only where a command table or help pointer changes.
  - Leave the threat-model files alone; they are reserved for their separate
    update.
  - Run `scripts/ci-go.sh` and `scripts/check-docs.py`, and run
    `scripts/ci-swift.sh` if app text changes.

## Outcome

The requester now uses Cobra command definitions with typed options and
validation before state access. Existing behavioral cases parse through those
same definitions; no existing test cases or assertions were removed. Shared
root/error/help/completion support lives in `internal/cli`. Cobra v1.10.2,
pflag v1.0.9 and mousetrap v1.1.0 are pinned for consistent command discovery
and parsing (BRK-001); no Viper or documentation-generation dependency is used.

Validation: full Go CI passes, including existing compatibility, race and fault
suites, module verification, static/vulnerability checks and cross-platform
builds. New regressions cover state-free discovery, usage ordering, command
boundaries, comma preservation, config guidance and identifier completion.
Documentation links pass. App text and harness invocation forms remain compatible;
SSH remote commands now require the documented `--` separator.
