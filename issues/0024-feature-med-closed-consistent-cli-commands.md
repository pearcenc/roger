# 0024 — Consistent, discoverable command-line interfaces

**Found:** CLI usability review, reproduced against the 0.1 binaries with a synthetic home directory
**Affects:** `cmd/roger`, `cmd/roger-broker`, `internal/rogercli`, `internal/broker/command.go`, `internal/broker/admin.go`, `go.mod`, README and CLI specs

## What happens

Both binaries use the standard `flag` package with hand-written dispatch
(`internal/rogercli/roger.go`, `internal/broker/command.go`,
`internal/broker/admin.go`). Each command grew its own parser, so help, flag
placement, error text and exit status differ from command to command. `roger
--help` prints one long syntax line, and `roger-broker --help` reports
`unknown command`. Most requester help needs a working config. Help that does
print exits 1. Commands expose flags they then reject. Neither binary offers
shell completion or typo suggestions. #0025 and #0026 record the evidence for
each binary.

## Why it matters

People and agent harnesses learn these commands from `--help`. If help fails,
needs configuration or exits 1, a caller cannot tell help apart from a usage
error. Discovery then depends on reading the README.

## What would close this

- #0025 (requester) and #0026 (broker) are closed.
- Both binaries follow one set of conventions, recorded as requirements in
  [the broker and requester specification](../docs/spec/03-broker.md):
  - `--help`, `-h` and `help [COMMAND]` at every level, plus `--version` and
    `completion`, exit 0 and print to stdout. They do no other work: no
    config or identity read, no runtime sweep, no directory creation, no key
    generation, and no broker, database or push access.
  - A usage error exits 1 (MNT-011) and prints nothing on stdout. On stderr it
    prints one `roger:` or `roger-broker:` line naming the problem, followed by
    a pointer to the relevant `--help`. An unknown command suggests the nearest
    valid command. A typo never runs a command: no prefix matching and no
    abbreviations.
  - Each command accepts only its own flags. Flags may come before or after
    positional arguments.
  - Every leaf command's help has a description and at least one example with
    synthetic values.
  - A child command is taken only after `--` and is passed on verbatim. Nothing
    after `--`, including `--help`, is parsed as a Roger flag.
  - Repeatable flags never split a value on commas.
  - Flags never read environment variables, and no configuration library such
    as Viper is added. No secret is accepted as an argument
    ([Go standard §11](../docs/go-best-practices.md#11-cryptography-and-secrets)).
- Cobra is the single approved command library. Its recorded reason is in
  BRK-001, and its versions are pinned.
- README, specs and the testing guide match the command tree. Existing
  harness invocations and the command text shown in the iPhone app keep working.

## Scope

This changes only the command-line interface: parsing, help, errors and
completion. It does not change protocol, request, approval, exit-code meanings
or signing behavior, and it adds or renames no commands except `help` and
`completion`. Dynamic completion of hosts, vaults or phones is out of scope,
because it would need a signed broker call or a state read on every key press.
That would need a separate decision.

## Outcome

Implemented the shared CLI conventions in MNT-016 and BRK-031. #0025 and
#0026 are closed. Both command trees provide state-free help, version and
completion, scoped flags, consistent usage diagnostics and explicit child
separators. README, specifications and testing guidance describe the command tree.

Validation: `scripts/ci-go.sh` and `scripts/check-docs.py` pass. This CLI-only
change requires no physical-phone observation; no live deployment was changed.
