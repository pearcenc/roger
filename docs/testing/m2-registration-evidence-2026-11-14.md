# M2 requester registration and review changes — 2026-11-14

Current status: **M2 physical gate closed on November 14**. The staged notes
below preserve earlier checkpoints; see the [final walkthrough evidence](m2-device-evidence-2026-11-14.md)
for current results and remaining later-milestone work.

Implementation and automated checks pass on branch `m2`. Build 4 is installed on
the existing physical iPhone under the same app/keychain identity. Physical
observation of the new enrollment and review screens is still pending; no
Mirroring or phone UI automation was used.

Changes:

- The CLI is `roger`, built from `cmd/roger`, with default config
  `~/.config/roger/roger.json`. No `mint` alias is installed.
- Principals are exactly `<host-id>:<account>`. The phone rejects the removed
  `principalPrefix` field; the certificate constructor validates the host ID.
  The disposable sshd's principal file was updated. Historical certificate
  records retain their original principal names.
- The request screen has a compact logo/green-title bar and trailing settings
  gear, body-sized labels, a regular-weight login user, and **Requested by**.
  Principal and requester-key fingerprint are absent from login review.
- `roger register` creates/reuses a private requester identity, submits a
  self-signed enrollment, and waits for a phone decision. The phone chooses
  allowed local hosts, saves the decision and public-key trust before delivery,
  and retries unacknowledged enrollment decisions across restarts. No rebuild
  is needed for a new requester. Bootstrap identities/guardrails remain intact.
- SQLite schema 2 adds durable requester enrollment; existing schema-1 state is
  migrated. Pending/denied keys cannot create login requests or list hosts.
  Only the owning paired phone may grant access, and grants cannot move to a
  different phone through host routing changes. Names are explicitly presented
  as requester-supplied during enrollment. Each SSH request remains a separate
  biometric approval.

Validation:

- Full Go race/shuffle suite, targeted enrollment/requester race tests, fault-tag
  tests, vet and staticcheck pass. The renamed CLI and broker build without cgo
  for Darwin ARM64, Linux AMD64 and Linux ARM64.
- Swift passes 32 RogerCore tests plus the vendored-module pin test. Coverage
  includes namespace-free principals, local trust persistence/origin isolation,
  rejected identity overwrites, host selection, cancellation and artifact retry.
- All 36 regenerated synthetic public fixtures pass the consistency check.
- The final real integration passed: fresh `roger register` with no prior config
  or requester entry → durable software-phone trust and host grant → real
  authenticated Tailscale HTTPS → SQLite broker → Swift intent/policy checks →
  automatic certificate return → pinned Linux sshd login → requester leaf cleanup.
  Enrollment replay after a lost acknowledgment is idempotent. Certificate
  recovery uses the identical artifact and exactly one software CA signature.
  No OpenSSH identity-loading/format warning occurs.
- The signed release iPhone bundle builds and verifies; build 4 was installed
  successfully. Existing Tailscale Serve ports were preserved. The updated
  physical-test broker reports healthy, and the existing requester still lists
  its hosts after the schema upgrade.

Logs are under ignored `build/m2-registration-*.log`; private physical-test
configuration stays under ignored `e2e/`. The physical enrollment named
**Mac test agent** completed: the CLI returned success with grants for
`e2e-other` and `e2e-sshd`. A subsequent SSH approval with that identity remains
untested on the physical phone. The broader M2 device gate remains open.

The operator reported that build 4's toolbar wrapped and clipped the branding.
Build 5 replaces the main navigation toolbar with an ordinary full-width header:
logo and green title keep their intrinsic width, with a separate plain settings
button on the right. The build signed, verified and installed successfully;
`build/m2-header-fix-install.log` records installation. Visual confirmation of
this correction is still pending; no Mirroring was used.


The operator confirmed build 5's header correction. Build 6 changes Settings:
registered brokers show their origin, connection, last contact and Check
connection, with confirmed local removal at the bottom. Successful registration
is persisted separately from connectivity, so going offline does not restore the
setup form. Removing the broker clears the connection and visible pending work,
while retaining CA keys, history and origin-scoped requester trust. The CA QR
option/renderer and Policy section were removed. All trusted requesters now list
their allowed hosts and explicit guardrails together. The release build compiled,
signed and verified (`build/m2-settings-build.log`). Phone presentation and the
remove/cancel interaction still need operator observation.


Final UI checkpoint before commit: the operator accepted the build-5 header and
subsequent Settings/indentation changes. Build 8 changed foreground polling to a
task keyed by scene activity, Settings visibility and completed model loading;
this avoids a long-running SwiftUI task retaining its initial scene state. The
approval screen now has a compact login-window/countdown display, no request ID
or explanatory prose, and adjacent green-check/red-X controls with accessible
Approve/Deny names. Notification permission can be requested in Settings, but
APNs token registration and provider delivery remain unwired; the prior scratch
implementation was located for that follow-up. Build 9 removes the dismissible
message banner below the header, as requested, and was compiled, signed, verified
and installed (`build/m2-remove-banner-install.log`). The operator approved its
appearance. Physical live-refresh and broader M2 behavioral gates are not inferred
from this visual acceptance.
