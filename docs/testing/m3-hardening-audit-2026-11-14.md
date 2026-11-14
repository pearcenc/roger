# M3 hardening audit — 2026-11-14

**Historical baseline audit.** The remaining items below were subsequently
closed by the [M3 software exit](m3-evidence-2026-11-14.md), which records the
implementation, validation and case-to-assertion map. The baseline findings and
earlier checkpoints below are preserved as recorded.

Baseline: `95b9a5d`. `scripts/ci-go.sh` passed during the physical-device
walkthrough. This is an initial gap inventory, not a complete case-by-case
coverage declaration or M3 exit evidence. Secret-release portions of shared
cases remain M5 work.

The operator subsequently accepted the [physical walkthrough](m3-device-evidence-2026-11-14.md)
and made remaining M3 stage-2/3 device tests nice-to-have and nonblocking.
The software gaps and GOT/INT/FLT work below remain required and are the next
implementation work; the device waiver does not resolve them.

## Confirmed implementation gaps

These describe the baseline above. The stdout-blocking gap is resolved by the
follow-up below; the remaining rows are still open.

| Required behavior | Current evidence | Work to close |
| --- | --- | --- |
| Bounded stdout waits and stderr diagnostics on failure (AUD-008, FLT-003) | `server.go` serializes writes with a mutex and calls the supplied writer synchronously. `slog` errors are ignored. A blocked output can block request completion indefinitely. | Bound output memory and waiting; report failures/dropped-line counts without leaking content; exercise a blocked and failing sink while committed issuance remains usable. |
| Required audit families and flood bounds (AUD-003/015, GOT-028, INT-026) | Authentication failures in `ServeHTTP`, authorization failures and rate-limit failures return responses without the corresponding audit events. `Store.expire` updates rows without `request.expired` events. | Add typed event construction and bounded rejection reporting; verify exact action/outcome correlation and suppression under virtual time. |
| Tagged deterministic crash points (BRK-025, GOT-038, FLT-001/015) | No `faultinject` build-constrained Go source or `ROGER_FAULT` handling exists. Running the suite with `-tags faultinject` currently exercises the same implementation. | Implement fault-only hooks and process-level crash/drop-response tests before/after result-event emission; prove replay preserves one artifact/decision across restart and does not reconstruct missing audit events. |
| Broker does not enforce the requested principal (BRK-016, INT-015) | `results.go` compares the certificate principal with `hostId:account`; the test specification requires acceptance of an otherwise valid, trusted signed certificate regardless of principal/options. The fixed v1 certificate parser separately enforces its documented structural shape. | Reconcile the result handler with the agreed responsibility boundary and add a nonmatching-principal regression, retaining signature/leaf/key-ID/type/expiry checks and fixed-shape validation. |

## Existing coverage to retain

- Automatic bootstrap/default routing: `pairing_test.go` covers lifecycle,
  concurrent registrations through separate stores, legacy migration, revoked
  routing and export recovery. `admin_test.go` exercises revocation and rollback.
- APNs: `internal/apns/client_test.go` covers real local HTTP/2, payload/headers,
  provider JWT verification/reuse, categorized failures and credential handling.
  `push_test.go` covers commit ordering, durable collapse, retry/expiry bounds,
  token generations, revocation, shutdown and foreground operation.
- Durable certificate/denial state: `server_test.go` covers restart and replay,
  immutable approval bodies, concurrent conflicting decisions and basic expiry.
  These are useful partial coverage; they do not establish process crash points,
  every malformed result, every ownership case or every denial-note boundary.
- Configuration: `config_test.go` covers consolidated config, legacy-field
  rejection, startup snapshots and read-only validation. A full matrix of
  permissions, field-specific diagnostics and every malformed host remains to
  be mapped to GOT-012 through GOT-019.
- CLI: `internal/rogercli` tests cover signed transport, redirects, denial and
  leaf cleanup, certificate checks/SSH arguments, private files and source
  selection. Signal/process lifecycle coverage must be checked separately from
  ordinary return-path cleanup.

## Remaining audit pass

Map every non-M5 GOT and INT row to a specific assertion, identifying partial
coverage rather than assigning whole-case credit by test name. Add missing
HTTP ownership/role/response/cache/long-poll and shutdown tests; complete the
denial-note and expiry boundary matrix. Re-run the Go gates after changes and
retain process-level fault outputs. Keep the physical-device evidence separate:
neither a source audit nor simulated APNs proves OS notification behavior.

## Follow-up: bounded log output

Implemented on top of `b6371d5` on 2026-11-14. This closes AUD-008 and the
implemented SSH portion of FLT-003; secret-release fault coverage remains M5.
It does not close M3 or the other audit gaps above.

- Audit and operational JSONL share one stdout sink. Each sink retains at most
  one copied line (maximum 64 KiB) and one in-flight writer; there is no queue,
  spool, retry or replay service. Serialization and stdout write waits are each
  capped at 100 ms, including contention before entering the `slog` handler.
  Healthy concurrent audit sequences remain ordered in the emitted stream.
- Failures, short writes, timed-out writes and dropped lines are counted
  separately. A timed-out line may still finish later, so it is not counted as
  dropped. Sanitized stderr diagnostics carry cumulative counters, at most
  once per ten seconds, plus one final updated-count attempt on shutdown.
  Diagnostics contain neither writer error text nor line contents.
- Stderr also retains at most one bounded in-flight write, so a stalled
  diagnostic consumer cannot accumulate workers or hold up issuance. Service
  exit and phone-revocation command exit attempt to finish pending output with
  a shared 100 ms output grace period. An arbitrary `io.Writer` cannot be
  canceled: a permanently blocked sink can retain its single writer goroutine
  until process exit. Shutdown does not wait indefinitely for it.
- `TestLogOutputBlockedFloodAndRecovery` uses virtual time to drive 10,000
  dropped writes, checks bounded diagnostics and cumulative counts, and proves
  recovery does not replay dropped lines or retain the caller's mutable buffer.
  `TestLogOutputErrorsAndSizeLimit` covers sanitized errors, short writes and
  the per-line size limit. `TestLogOutputBlockedDiagnosticsAndShutdown`,
  `TestLogOutputFlushesFinalCounts` and
  `TestLogOutputShutdownFinishesPendingLine` cover both blocked sinks, final
  counts and normal in-flight flushing within the grace period.
- `TestConcurrentLoggingDoesNotQueueWriteWaits` exercises 1,000 concurrent
  logger callers against a stalled sink; total caller wait does not grow with
  the caller count. `TestConcurrentAuditLinesRemainOrdered` checks complete
  JSONL, all audit events and process/sequence order with healthy concurrent
  audit and operational output.
- `TestCertificateSurvivesLogOutputFailure` accepts a certificate against both
  failing and blocked writers, reopens SQLite and constructs a fresh server
  with healthy output while the original sink is still blocked, then verifies
  replay and owner retrieval preserve the exact certificate/serial and emit no
  reconstructed `ssh.certificate.stored` event.

Validation: `scripts/ci-go.sh` passed after these changes, including vet,
staticcheck, vulnerability scanning, race/shuffle tests, fault-tag tests/build,
and Darwin arm64 / Linux amd64 / Linux arm64 command builds. The vulnerability
scanner reported zero affected code or imported packages (one advisory in an
unused module path). The initial restricted run stopped at vulnerability DB
DNS access; the full run passed with network and loopback access. No physical
phone, APNs setup or deployed broker configuration was changed.

Next: typed required event families and deterministic rejection flood bounds,
followed by tagged process-crash tests and the remaining responsibility-boundary
and case-by-case coverage work. Passing fault-tag tests here still does not
establish fault points that have not been implemented.
