# M3 hardening audit — 2026-11-14

Baseline: `95b9a5d`. `scripts/ci-go.sh` passed during the physical-device
walkthrough. This is an initial gap inventory, not a complete case-by-case
coverage declaration or M3 exit evidence. Secret-release portions of shared
cases remain M5 work.

The operator subsequently accepted the [physical walkthrough](m3-device-evidence-2026-11-14.md)
and made remaining M3 stage-2/3 device tests nice-to-have and nonblocking.
The software gaps and GOT/INT/FLT work below remain required and are the next
implementation work; the device waiver does not resolve them.

## Confirmed implementation gaps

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
