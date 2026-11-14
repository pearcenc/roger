# M2 online evidence — 2026-11-13

Current status: **M2 physical gate closed on November 14**. The staged notes
below preserve earlier checkpoints; see the [final walkthrough evidence](m2-device-evidence-2026-11-14.md)
for current results and remaining later-milestone work.

Result: **IN PROGRESS**. Mac validation and the first physical-phone online
approval pass. Cancellation, repeated authorization and remaining lifecycle
checks are still open. The operator resumed device testing on November 14 and
operates the phone directly; iPhone Mirroring is excluded.

The operator replaced the AirDrop/Files approval design with the online flow
([scope change](m2-scope.md)). The earlier [file-exchange record](m2-evidence-2026-11-13.md)
is historical evidence for an enclave signature and real SSH scope checks, not
the current supported workflow.

## Mac-side evidence

| Requirement | Current evidence |
| --- | --- |
| Authenticated tailnet endpoint | The loopback broker's `/healthz` returns `ok` over ordinary validated Tailscale HTTPS on port 8445; the real `mint hosts` command authenticated and listed its enrolled synthetic hosts |
| Preserve existing Serve services | The 8443 and 8444 proxy configuration was retained; the revised test broker uses an otherwise unused 8445 endpoint |
| Real online vertical slice | `scripts/m2-interop.py` passed: real `mint` → authenticated Tailscale HTTPS → separate SQLite-backed broker → Swift software phone's independent request-intent/policy checks → signature → automatic result upload → real pinned Linux `sshd` login as `agent` → requester leaf cleanup |
| No physical phone used in that proof | The integration driver creates its own software CA in Swift process memory, isolated broker/state and disposable sshd; it removes its temporary Serve port and containers afterwards |
| Durable and idempotent decisions | Broker tests reopen the SQLite store and read the accepted certificate; repeated creation/results return stored state even after expiry; concurrent differing results produce one success and one conflict |
| Authentication and authorization | Broker tests cover requester/phone role separation, unknown keys, modified signed fields, independent phone routing, required members, duplicate/unknown fields and result certificate checks |
| Denial, expiry, privacy and cleanup | Broker/CLI tests cover exact denial notes without service-log leakage, expiry conflicts, control-character rendering, source preflight, redirected HTTPS refusal and temporary-key cleanup on denial or invalid certificate |
| Core approval pipeline | Swift tests cover independent policy/intent verification, account/source guardrail semantics, time checks, fixed certificate construction, cancelled signer, storage failure/retry, concurrent decisions and replay prevention |
| iPhone source compatibility | The actual SwiftUI broker client and explicit key-ACL authorization release-cross-compile for iOS 18+ with Swift 6 checks |
| Correct icon rendering | A temporary SVG copy is rendered at 1024 intrinsic pixels before generating every icon size; the generated full-tile icon was visually inspected |
| Distribution artifact | A source-configured release `build/Roger.app` was assembled, code-signed and verified on the Mac without installation; the policy digest remains `4284ae5cd2067c90039a73129cd75840d66b458ffb07210188a8a38f65e1befb` |

Logs remain under ignored `build/m2-online-*.log`, `build/m2-interop-*.log` and
`build/m2-broker.log`. The real test broker's private config/state remains under
ignored `e2e/`; it contains no CA private key. The only newly added direct runtime
dependency is the specification-approved pure-Go SQLite driver `modernc.org/sqlite`
v1.62.0 (BSD 3-Clause license), pinned in `go.mod`. Its driver API, immediate
transaction option, license and resolved module graph were inspected locally.

## Device gate still open

### November 14 physical online checkpoint

Build 3 was installed on the paired iPhone, and the operator registered the
existing enclave CA with the native Settings broker UI. The broker recorded the
same previously verified CA fingerprint and a separate phone transport key.

Request `d93de8faf535ed229eb0411fab07762c` (reason “M2 online physical phone
login”) reached `issued` through the online flow. The operator answered “yes”
when asked whether Face ID prompted. The certificate returned automatically,
and `mint` exited 0 after real SSH returned
`uid=1000(agent-ops) gid=1000(agent-ops) groups=1000(agent-ops)`.
The broker stored serial `3926145406170062034`. Logs are
`build/m2-device-online-login.{log,stderr}`. No file exchange or Mirroring was
used. This proves the first explicit online approval and reported Face ID
prompt; it does not establish cancellation, repeated authorization or lockout.

The successful SSH invocation also exposed an OpenSSH identity-loading warning.
With certificate-only algorithms, OpenSSH filters a raw leaf identity before
associating a separate certificate with its private key. The requester keeps
the certificate associated directly through the identity's `.pub` file and
disables duplicate certificate loading with `CertificateFile=none`. The retained
`-cert.pub` artifact remains available for certificate export. The isolated
HTTPS/Swift/broker/sshd integration passed with one signature and no identity
loading/format warning (`build/m2-device-interop-fix.log`).

- Confirm repeated fresh biometric authorization, cancel a prompt without
  issuance, and verify lockout/no passcode fallback. The first November 14
  online prompt is reported above; the earlier manual trial was ambiguous.
- Observe a phone retry of the same stored artifact without another signature;
  initial automatic result return is established above.
- Run denied/expired and guardrail cases through the revised phone path.
- Confirm CA and history persistence through relaunch and update, plus the
  remaining physical lifecycle cases.
- Confirm the corrected icon on Home Screen, iOS Settings and the app switcher.

No phone-level gate above is inferred from a successful build or a software fake.
M2 remains active until those checks have authoritative evidence.

Final Mac checkpoint: full Go race/shuffle tests, fault-tag tests/build, vet,
staticcheck, cgo-free Darwin ARM64/Linux AMD64/Linux ARM64 builds, the full Swift
suite, 15 synthetic signing tests, and the 36-fixture consistency check passed.
The online integration proof passed after the API/idempotency changes. Current
vulnerability scanning found no reachable vulnerabilities. The final signed
bundle is build 3, has no document handlers or 1Password core, and was **not
installed** while the operator was using the phone. The owned loopback broker
was refreshed gracefully; its Tailscale HTTPS health and authenticated host
catalog were rechecked. Existing Serve ports 8443 and 8444 remain unchanged.

## Recovery audit follow-up

A Mac-only audit found and fixed a lost-acknowledgment gap in phone reconciliation:
locally stored decisions were retried only while their IDs remained in the
broker's pending list. Recovery now begins from local history, including after a
process restart or the request deadline. A definitive broker acknowledgment or
rejection settles the typed delivery state; no recovery path invokes a new CA
signature. Historical file-exchange records and decisions for another broker
origin are excluded from network replay.

The extended real HTTPS/Swift/broker/sshd integration deliberately discards the
first acknowledgment, confirms that the request is absent from the broker queue,
reloads phone history from disk, and replays byte-identical certificate upload.
It passed with the same certificate/serial and exactly one software CA signature,
while the real requester still authenticated to sshd and cleaned up its leaf.

Additional Swift tests cover signed-but-unsaved artifacts, failed denial writes,
legacy history decoding, and retrying a failed history deletion without allowing
a second signature after restart. The UI now distinguishes in-memory decisions
from durable artifacts, and History offers retry for unacknowledged decisions.
The refreshed build-3 bundle was signed and verified on the Mac only. No phone
access, installation, biometric claim, or device-gate completion is inferred from
this follow-up.
