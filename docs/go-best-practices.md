# Go best practices for Roger

This is the engineering standard for all Go code in the repository: `roger-broker`, `roger`, and their shared packages. It applies general Go practice to a small security-sensitive service. Reviewers hold changes to it. Where a rule here conflicts with a requirement in the [specification](design/decisions.md), the requirement governs.

## 1. Toolchain and module

- Target the current stable Go release; `go.mod` names the minimum version and a `toolchain` line pins the exact one. The repository was specified against Go 1.26.
- One module at the repository root. Do not create nested modules.
- Build without cgo: `CGO_ENABLED=0`. Both binaries must cross-compile for `darwin/arm64`, `linux/amd64`, and `linux/arm64`.
- Pin developer tools with `tool` directives in `go.mod` and run them with `go tool`, so every contributor and CI job uses the same versions.
- Commit `go.sum`. Run `go mod tidy` and `go mod verify` in CI and fail on a diff.

## 2. Dependencies

A dependency in this codebase is part of the trusted computing base.

- Prefer the standard library. The approved set is in BRK-001; adding to it needs a written reason in the change description.
- Before adopting a library, read the version you will pin: check its license, its handling of malformed input, its own dependencies, and its maintenance.
- Run `govulncheck ./...` in CI. A reachable vulnerability blocks release.
- Never vendor or copy cryptographic code. Use `crypto/*` and `golang.org/x/crypto`.

## 3. Package design

- Put everything except `main` packages under `internal/`. Nothing is a public API.
- Keep `main` thin: parse flags, load configuration, construct dependencies, call `run(ctx) error`, and exit. All logic lives in packages that tests can call.
- Name packages for what they provide (`wire`, `store`, `audit`), not for what they contain (`utils`, `common`, `helpers`).
- Dependencies point one way. Leaf packages (`wire`, `sshcert`, `api`) import nothing else in the module. `httpserver` depends on services; services never import `httpserver`.
- Define an interface where it is consumed, keep it small, and add it only when a second implementation exists, usually a test fake. Return concrete types.
- Pass dependencies explicitly through constructors. No package-level mutable state, no `init` functions with side effects, no global logger or database handle.
- Make the zero value useful or make construction mandatory through an unexported field and a `New` function. Do not leave half-valid states reachable.

## 4. Types and parsing

Parse at the boundary and carry validated types inward.

- Give each identifier its own type (`RequestID`, `HostID`, `Fingerprint`) with a `Parse` constructor that enforces the grammar in PRO-004. Handlers and stores accept the typed value, so an unvalidated string cannot reach a query or a command line.
- Model states as a defined type with constants and an explicit transition table. Reject unknown values when decoding.
- Represent absent optional data with a pointer or an explicit `ok` result, not a sentinel string.
- Keep wire types (`internal/api`) separate from domain types. Convert in one place.

## 5. Errors

- Return errors; do not panic outside of `main` startup or a programmer-error invariant.
- Wrap with context using `%w`: `fmt.Errorf("load manifest %s: %w", path, err)`. State what the function was doing, not that it failed.
- Compare with `errors.Is` and `errors.As`. Define sentinel errors (`store.ErrNotFound`, `store.ErrStateConflict`) or small typed errors for conditions callers branch on.
- Handle an error once: either return it or log it, not both.
- Map domain errors to API error codes in one function in `httpserver`. Handlers never write ad hoc status codes.
- Error text that can reach a client, a log, or an audit event must not contain secrets, request bodies, sealed results, or raw subprocess output.
- Check every error, including `Close` on files opened for writing, `rows.Err()`, and `tx.Commit()`.

## 6. Context and cancellation

- `ctx context.Context` is the first parameter of every function that does I/O or may block. Never store a context in a struct.
- Derive the process context from `signal.NotifyContext` in `main` and pass it down.
- Bound every outbound call with a deadline: database statements and APNs requests.
- Use context values only for request-scoped data set by middleware, namely the authenticated caller, behind typed accessor functions with an unexported key type.
- Work that must finish after a request ends, such as sending a push for a request that has just committed, uses `context.WithoutCancel` with its own timeout.

## 7. Concurrency

- Start a goroutine only when you know how it stops. Every goroutine is tied to a context and joined on shutdown with `sync.WaitGroup` or `errgroup.Group`.
- Share memory by communicating where it is natural, and otherwise guard state with a mutex declared beside the fields it protects. Keep critical sections short and never hold a lock across I/O.
- The database is the source of truth for request state. In-process notification, such as the long-poll wake-up, is a hint; always re-read state after waking.
- Enforce exclusivity with a database compare-and-set, not an in-memory lock, so that it survives restarts and holds across processes such as the CLI.
- Run all tests with `-race`. A data race is a release blocker.
- Test time-dependent code with `testing/synctest` rather than real sleeps.

## 8. HTTP server

- Use `net/http` with `http.ServeMux` method-and-path patterns (`"POST /v1/approvals/{id}/result"`) and `r.PathValue`. No web framework.
- Construct `http.Server` explicitly with `ReadHeaderTimeout`, `ReadTimeout`, `IdleTimeout`, and `MaxHeaderBytes`. Long-poll handlers extend their own write deadline with `http.ResponseController`; do not disable timeouts server-wide.
- Wrap every request body in `http.MaxBytesReader` before reading.
- Compose behavior as middleware in a fixed order: panic recovery, request ID, body limit, authentication, then the handler. Authorization happens in the service the handler calls.
- Handlers decode, call one service method, and encode. They contain no business rules.
- Set `Cache-Control: no-store` and `Content-Type` centrally. Never reflect request data into headers.
- Shut down with `Server.Shutdown` under a bounded context so in-flight requests finish.
- Use one `http.Client` per upstream with explicit timeouts and a `CheckRedirect` that returns `http.ErrUseLastResponse`. Never use `http.DefaultClient`.

## 9. JSON

- Decode with a `json.Decoder` configured with `DisallowUnknownFields`, then confirm that no trailing data follows the first value.
- The standard decoder accepts duplicate object keys. PRO-001 forbids them, so request decoding goes through one shared function that detects duplicates by walking tokens before unmarshalling.
- Decode into purpose-built structs. Never decode into `map[string]any` or forward a provider's JSON.
- Carry 64-bit unsigned values as strings in JSON and convert with `strconv.ParseUint`.
- Build responses from allowlisted struct types. A field that must never be serialized gets `json:"-"` and a comment saying why.
- Never sign or hash JSON text. Signatures cover the canonical messages in `internal/wire`.

## 10. Database

- Use `database/sql` with a pure-Go SQLite driver. Open with WAL journaling, foreign keys on, a busy timeout, and immediate write transactions.
- Use one connection for writes (`SetMaxOpenConns(1)` on the write handle) and a separate read-only handle for concurrent reads.
- Every statement takes a context: `ExecContext`, `QueryContext`, `BeginTx`.
- Use placeholders for every value. Never build SQL with string concatenation or `fmt.Sprintf`.
- Wrap each unit of work in a helper that begins a transaction, runs a function, and commits, rolling back on error or panic. Emit the success audit event only after that helper commits; stdout emission is not part of the transaction (AUD-005).
- Express a state transition as `UPDATE … SET state = ? WHERE id = ? AND state = ?` and check `RowsAffected`. Zero rows means the caller lost the race; return `store.ErrStateConflict`.
- Migrations are numbered, forward-only SQL files embedded with `embed` and applied at startup inside a transaction.
- Always `defer rows.Close()` and check `rows.Err()`.

## 11. Cryptography and secrets

- Use `crypto/rand` for every identifier, nonce, and key. Never use `math/rand` for anything security-relevant.
- Use `crypto/ed25519`, `crypto/ecdsa`, `crypto/ecdh`, `crypto/hpke`, `crypto/sha256`, and `golang.org/x/crypto/ssh`. Do not implement primitives.
- No Go code holds a 1Password credential or talks to 1Password (SEC-001). `roger` opens a sealed result with `crypto/hpke` and a per-request X25519 key that never leaves process memory (MNT-014); the broker stores sealed results and has no code that can open one.
- Verify P-256 application signatures from their fixed 64-byte `r‖s` form with explicit range checks before calling `ecdsa.Verify` (PRO-015).
- Compare secrets and MACs with `crypto/subtle.ConstantTimeCompare`. Fingerprint lookups of public keys need no constant-time treatment.
- Parse certificates with `ssh.ParsePublicKey`, then apply the stricter checks in `internal/sshcert`. Library acceptance alone is not sufficient (PRO-011).
- Give types that hold secrets a `LogValue` method that returns a redaction marker and a `String` method that does the same, so that neither `slog` nor `%v` can print them.
- Keep secret values in `[]byte` for the shortest possible time and overwrite the slice after use. Go cannot guarantee that no copy remains, so treat this as hygiene and keep lifetimes short.
- Read keys and other secrets from private files at startup. Never accept a secret as a command-line argument or from the process environment, and never write one to a temporary file.

## 12. Subprocesses

Subprocess entry points include the requester CLI's SSH and secret delivery
commands and the macOS PAM helper. A local sudo request keeps its SSH leaf in
the in-process client and opens a pinned connection to the system SSH server.

- Use `exec.CommandContext` with an absolute, configured executable path and an explicit argument slice. Never invoke a shell, and never join arguments into one string.
- Set `cmd.Env` explicitly.
- Bound runtime with the context, and set `cmd.WaitDelay` so a child that ignores the kill signal cannot hang the caller.
- Validate every argument derived from a request against its identifier grammar before building the command.

## 13. Files

- Create private files with mode `0600` and directories with `0700`. Set the process umask to `0077` at startup.
- Write atomically: create a temporary file in the destination directory, write, `Sync`, `Close`, `Rename`, then sync the directory.
- Confine file access that is derived from external input to a directory with `os.Root`, and validate names against an allowlist pattern.
- Check ownership and mode of security-sensitive files at startup and refuse to run when they are too open (BRK-005).

## 14. Logging

- Use `log/slog` with the JSON handler. Construct one logger in `main` and pass it down; add request-scoped attributes with `logger.With`.
- Log events, not prose: a constant message and typed attributes (`slog.String("request_id", id.String())`).
- Never log request or response bodies, `Authorization` headers, tokens, secret values, or subprocess output.
- Use `Debug` for developer detail, `Info` for lifecycle events, `Warn` for degraded but working states, and `Error` for failures that need attention.
- Build audit events through `internal/audit` and emit them as JSONL on stdout, sharing a serialized writer with structured operational logs. Audit emission is independent of operational log levels (AUD-016). Plain-text diagnostics go to stderr. The system logger owns collection and retention; there is no audit table, spool, or export command (AUD-006).

## 15. Configuration

- One JSON configuration file, decoded strictly into a struct and validated in full by a `Validate` method before anything starts.
- Fail at startup, with a message that names the field, rather than at first use.
- Flags are for process-level choices such as `--config`. Behavior lives in the file.
- No configuration through package-level variables. Tests construct a config value directly.

## 16. Testing

- Write table-driven tests with named cases and run each case as a subtest. Call `t.Parallel()` where the test owns its state.
- Use the standard `testing` package and `go-cmp` style comparison helpers written locally; avoid assertion frameworks.
- Prefer real dependencies that are cheap: a SQLite database in `t.TempDir()`, an `httptest.Server`. Use fakes for APNs and the phone.
- Mark helpers with `t.Helper()`. Register cleanup with `t.Cleanup`. Use `t.Context()` for a context that ends with the test.
- Keep golden files and shared vectors under `fixtures/` and `testdata/`. Regenerate them only through the documented script.
- Write a fuzz test for every parser of untrusted input: wire primitives, the `Authorization` header, certificates, JSON request bodies, the manifest, and the plaintext of a sealed result. Commit the seed corpus.
- Control time and randomness through injected interfaces (`Clock`, `io.Reader` for entropy) so tests are deterministic.
- Test failure paths as thoroughly as success paths. For each state transition, test the lost race.
- Run `go test -race -shuffle=on ./...` in CI. Tests must pass in any order and never depend on the network.
- Guard tests that need Docker, `sshd`, or `ssh-keygen` with an environment check and skip with a clear message when the tool is absent; CI runs them in a job that has the tools.

## 17. Style

- Format with `gofmt`; CI fails on unformatted code.
- Follow the conventions of *Effective Go* and the Go Code Review Comments: short receiver names, `MixedCaps`, initialisms in consistent case (`ID`, `URL`, `HTTP`, `SSH`), no stutter (`store.Request`, not `store.StoreRequest`).
- Keep the happy path at the left margin. Return early on error.
- Accept the narrowest input type that works (`io.Reader`, not `*os.File`).
- Write a doc comment for every exported identifier and every package. Comments explain why, and state invariants and security assumptions; they do not restate the code.
- Avoid `any` and reflection outside encoding. Use generics only where they remove real duplication.
- Keep functions short enough to read in one screen. Split by responsibility, not by line count.

## 18. Static analysis and CI

Every change runs:

```sh
gofmt -l .                       # must print nothing
go vet ./...
go tool staticcheck ./...
go tool govulncheck ./...
go test -race -shuffle=on ./...
go build -tags faultinject ./... # fault-injection build must compile
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build ./cmd/...
```

A `golangci-lint` configuration MAY aggregate linters; if used, it enables at least `errcheck`, `govet`, `staticcheck`, `gosec`, `errorlint`, `bodyclose`, `sqlclosecheck`, `rowserrcheck`, `noctx`, and `contextcheck`. A lint suppression needs a comment giving the reason.

## 19. Review checklist

A reviewer confirms each of these before approving a Go change:

1. Untrusted input is size-bounded, strictly decoded, and converted to validated types at the boundary.
2. No secret, body, header, or subprocess output can reach a log, an audit event, an error, or the database. A sealed result is opaque ciphertext: it is stored in the artifacts table and appears nowhere else.
3. Request lifecycle transitions use compare-and-set transactions; success audit events are emitted after commit, with the documented stdout delivery limits.
4. Every blocking call takes a context and has a deadline.
5. Every goroutine has an owner and a shutdown path.
6. Errors are wrapped with context, checked, and mapped to API codes in one place.
7. New parsers have fuzz tests; new transitions have lost-race tests.
8. No new dependency without a recorded reason.
9. The requirement IDs the change implements are named in the change, and their tests in the [testing guide](testing/README.md) pass.
