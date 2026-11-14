# M3 physical-device walkthrough — 2026-11-14

Status: **device walkthrough accepted; remaining device checks nonblocking.**
M3 exit remains open for software hardening. Implementation checkpoint
`95b9a5d`, installed builds 10 and 11, bundle `com.jjpdev.roger`, development APNs
(`sandbox` at the broker), physical iPhone 16e running iOS 27.2. The operator
controls the phone and biometrics. The Mac uses the existing disposable
`roger-sshd` container and existing tailnet HTTPS origin on port 8445.

## Setup and software checks

- The existing private M2 broker config was backed up and migrated to the
  single-file host configuration. Its database was upgraded, preserving the
  phone, requester enrollment and explicit host CA routing. This is an upgrade
  test, not fresh first-phone/default-route evidence.
- The existing owner-only APNs signing key recorded by the earlier spike was
  used without copying its contents into the repository. The existing profile
  permits development push for the unchanged application identity.
- Build 10 was signed, verified and installed. The broker configuration
  validator passed, the real APNs provider started, and the phone's sandbox
  device token was accepted by the broker.
- `scripts/ci-go.sh` passed, including static analysis, vulnerability scanning,
  race/shuffle tests, fault-tag builds/tests and cross-platform command builds.
  Passing the existing fault-tag command does not establish missing fault-point
  coverage.
- Tools: Swift 6.4.2, Go 1.27.4 darwin/arm64, OpenSSH 10.3p1, Docker 29.9.2,
  Tailscale 1.102.3.

## Observations

| Check | Evidence and outcome |
| --- | --- |
| Settings and registration | Operator confirmed connected and registered, with notifications on. Broker independently confirmed a valid sandbox token for the app topic. |
| Locked notification | Request `597a2f4ff9881ea24791dcfa4a71f554`: APNs accepted attempt 1; operator confirmed notification display with Roger icon and generic text, then a separate Face ID approval. Real SSH exited 0 with `uid=1000(agent-ops)`. No delivery latency was measured. |
| Unlocked banner and Notification Center | Request `b9277542d206332ed2d82c95a8e33bdc`: operator confirmed Roger icon and generic text; no screenshots were captured. Real SSH completed with `uid=1000(agent-ops)`. E2E-307 screenshot evidence remains open. |
| Notifications disabled (E2E-302) | Request `b48dcaaec1f9520141074e7789840edf`: operator confirmed no banner, foreground discovery and approval. Real SSH exited 0 with `uid=1000(agent-ops)`. |
| Focus (E2E-303) | Request `385e908e1b5650dfbb83a692ddced85a`: operator reported that Focus silenced the notification and the request was present on opening Roger. Real SSH completed with `uid=1000(agent-ops)`. |
| Stale token and relaunch (E2E-304) | With Roger force-quit, the test broker's token was replaced with a synthetic invalid token. For request `409bdc6f959c2e12059e63b06310eb99`, APNs returned the sanitized category `invalid_token` on attempt 1; the broker set token generation 3 invalid. Operator relaunched Roger, found the pending request and approved it. The app uploaded valid generation 4, and SSH exited 0. The next push displayed on the physical phone, as recorded below. |
| Push with Tailscale disconnected (E2E-305 finding) | Request `e70dde7392ab832c01222c65dca26cd7`: operator received the notification after force-quitting Roger and disconnecting the phone's Tailscale. This also verifies real delivery with the recovered token for E2E-304. On tapping, build 10 showed **All clear**, rather than reporting the unreachable broker. E2E-305 fails at this checkpoint; a UI fix and device retest are required. |
| Connected build-11 regression | Request `9ea41d99ce49b57dd89696a75f6db7a2` appeared, was approved and completed a real SSH login with `uid=1000(agent-ops)`. |
| Tailscale-disconnected build-11 retest | Request `2839fe58fc39426efd0706bceb317f2e`: operator confirmed **Broker unreachable** while Tailscale was disconnected, then request discovery and approval after reconnecting. SSH exited 0 with `uid=1000(agent-ops)`. This closes the observed offline-screen defect; the separate Airplane Mode portion of E2E-305 remains open. |
| Airplane Mode (remaining E2E-305 portion) | Request `19f8d89eb5fe34ac09747153e75993c5` was created while the operator held the phone in Airplane Mode with Wi-Fi off. After restoring connectivity/Tailscale and opening Roger directly, the operator found and approved the pending request. SSH completed with `uid=1000(agent-ops)`. Together with the build-11 Tailscale retest, this closes E2E-305. |
| Fresh first-phone pairing and default routing (part of E2E-201) | A separate empty database behind tailnet HTTPS port 8446 had zero phones, zero setup windows, bootstrap open, and no configured host CA fingerprints. Operator removed only the app's broker connection, registered the new URL and confirmed unchanged CA and ready notifications. The broker atomically closed bootstrap and set the phone as default. Operator registered **M3 fresh agent** for both test hosts. After graceful broker process restart, request `37dc6fbf6b319a3e39f9f30024b8d6a4` arrived, required Face ID, and completed SSH with `uid=1000(agent-ops)`. Default routing and requester enrollment survived restart. Permission-denied/APNs-disabled fresh-pairing variants and malformed URL UI checks remain open. |

## Offline-screen correction

The build-10 empty view selected **All clear** solely from empty local arrays,
regardless of fetch success. The correction tracks whether the queue is being
checked, was fetched successfully, or is unreachable. **All clear** requires a
successful queue fetch; connection failure shows **Broker unreachable** and
retained requests are labeled as previously fetched. Foreground polling remains
responsible for recovery. Build 11 compiled, signed and installed successfully;
the Swift unit suite passed. The old offline-test request expired before a
recovery approval, so a fresh request is used for the retest;
the correction does not retroactively pass the build-10 observation. The operator
then verified the corrected screen and successful recovery on build 11.

## Operator acceptance and optional follow-ups

On 2026-11-14 the operator requested that the remaining device tests be marked
**nice to have, not blockers**, and that work move on. The physical walkthrough
is accepted under that revised scope. The following remain optional and unrun
or incomplete; none is recorded as a pass:

- E2E-301: the ten-request locked delivery/latency series; no median or worst
  delivery latency is claimed.
- E2E-307: screenshot capture. The operator confirmed actual Roger icons, but
  no screenshots were retained.
- E2E-201: permission-denied and APNs-disabled fresh-pairing variants and invalid
  URL UI checks, beyond the successful fresh first-phone registration above.
- Other uncompleted M3 stage-2 device cases.

The [software hardening audit](m3-hardening-audit-2026-11-14.md) and M3
GOT/INT/FLT coverage remain required. This device acceptance does not close M3
or change later milestone gates. No new trust was installed on a production host.

Private raw evidence is retained in `e2e/evidence/` and
`e2e/evidence/m3-device-2026-11-14/run.json`; captured service output and CLI
results are under `build/m3-*`. The broker's stdout capture is external test
evidence, not a broker-managed audit file.
