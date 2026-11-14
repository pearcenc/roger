# M3 automatic pairing and default routing — 2026-11-14

Later update, 2026-11-14: the [physical walkthrough](m3-device-evidence-2026-11-14.md)
adds actual first-phone pairing and default routing across process restart.
The operator accepted that walkthrough and made remaining M3 device checks
optional/nonblocking. The software-only results below retain their original scope.

Result: **PASS for the software-tested pairing/routing slice** on branch `m3`,
based on `24bad47` plus this implementation. This does not close M3 or its
physical-device/APNs gates. The iPhone app source and registration wire format
were unchanged; no physical phone interaction or installation was required.

## Implemented behavior

A schema-v3 fresh database accepts its first valid signed registration without
`pair` or a timeout. The phone insert, permanent bootstrap closure and durable
default phone ID commit in one immediate SQLite transaction. Hosts may omit
`caFingerprint`; explicit fingerprints override the default. Request creation,
requester host grants, catalogs, approval reads and decision uploads use the
same routing rule. Requester enrollment's existing selection rule is unchanged:
an omitted enrollment CA fingerprint requires exactly one unrevoked phone.

Schema-v1/v2 upgrades remain closed and retain their explicit routes. The
migration deliberately infers no legacy default, including for empty, revoked,
single-phone or multiple-phone databases. Revocation or deletion never reopens
bootstrap or automatically chooses a new default. Additional/replacement phones
still need a bounded `pair` window and explicit host routing when appropriate.
Local `phone list` reports default status, the CA export path and host trust
instructions. Registration itself deploys no host trust.

## Validation

| Check | Result |
| --- | --- |
| `scripts/ci-go.sh` | PASS: module verification/tidiness, formatting, vet, staticcheck, vulnerability scan, race/shuffle tests, fault-tag tests/builds and cgo-free Darwin arm64/Linux amd64/arm64 CLI builds. No reachable vulnerabilities reported. |
| `scripts/ci-swift.sh` | PASS: macOS build; 32 RogerCore tests and one OnePasswordCore test; unsigned release build of the actual iPhone target; 15 signing/build-workflow tests; 36 public fixtures checked with no fixture or package-resolution drift. The opt-in network test is exercised separately below. |
| `python3 scripts/m2-interop.py` | PASS: real Swift software phone, authenticated Tailscale HTTPS broker, phone-approved requester enrollment, real CLI, disposable Docker OpenSSH server, successful pinned SSH login and leaf-key cleanup. No setup window was opened and the host configuration omitted its CA fingerprint. SQLite inspection confirmed bootstrap closure/default identity with zero setup windows; local administration reported that default and CA. Lost acknowledgment recovered the same certificate with one signature. Temporary containers/network/Serve route were cleaned up. |
| Python helper syntax | PASS for `scripts/e2e.py` and `scripts/m2-interop.py`. |

Go simulation coverage includes:

- Twelve simultaneous distinct signed registrations through two independent
  database pools: exactly one initial phone succeeds. One explicit later setup
  window admits exactly one additional phone without changing the default.
- Fresh-service restarts before pairing and a delayed initial registration;
  retries after restart; immutable transport/CA collisions; invalid and wrongly
  authenticated proposals that leave bootstrap available.
- A forced metadata-update failure after the phone insert: the whole
  transaction rolls back. A CA-export failure after commit: bootstrap remains
  closed and the original phone's exact retry repairs the export after restart.
- Legacy schema-v1/v2 upgrades with zero, one, revoked and multiple phones:
  initial registration stays closed; an explicit setup window still works;
  further restarts do not invent a default.
- Complete certificate issuance/result replay with both explicit and default
  routes, including database restart before requesting and after issuance.
- A second phone cannot read or decide the default phone's work. An explicit
  second-phone route works for its separately approved requester and does not
  transfer the original requester's grants or existing work. Unknown explicit
  routes fail closed.
- Revoking the default expires pending work and removes host availability even
  with another unrevoked phone present. Exact registration retry cannot restore
  revoked authority. Deleting the last phone and restarting cannot reopen
  bootstrap or erase its recorded default identity.

## Remaining gates

APNs provider delivery, token routes and pairing notification setup are still
unimplemented. Physical-device cases in E2E stages 2/3 remain open; these
software results do not establish real notification delivery or biometric UX.
Production host trust, running broker configuration and private device-test
scenario files were not changed.
