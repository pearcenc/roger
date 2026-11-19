# 0022 — Provide one guided AWS setup and status path

**Found:** Physical-phone setup attempts after a fresh local reset
**Affects:** iOS AWS Settings and review UI, AppModel state presentation, device procedures
**Depends on:** #0012

## What happens

The **AWS setup and status** screen now derives one next action from local
trust and generation state. It retains a fixed failure category on the
generation and routes exceptional records to advanced recovery. The
[guided device procedure](../docs/testing/device.md#guided-aws-setup) reached
a bootstrap-role rejection on the physical iPhone with the synthetic profile.
The operator reported the rejection in the enrollment sheet. A read of public
phone metadata confirmed that the matching generation was staged, retained the
fixed bootstrap-rejection category, and held no enrollment attempt. This
failure occurs before an anchor operation.

## Why it matters

This blocks practical validation of the core AWS workflow and makes it too easy
to mistake transient browser progress for durable, remotely verified enrollment.
It also causes avoidable repeated setup and cleanup during development.

## What would close this

- Provide one guided AWS setup/status entry point for the selected broker origin
  and accepted profile. It shows exactly one ordinary next action derived from
  durable state.
- Keep profile acceptance, requester authorization, local key staging, remote
  anchor replacement and each credential release as separate explicit security
  decisions. The guided presentation must not combine or silently approve them.
- Show persistent status for profile acceptance, requester grant and generation
  state, including absent, staged, enrolling, uncertain and enrolled/usable.
  Browser completion alone must never be presented as enrollment success.
- Retain a safe failure category and actionable recovery status after dismissing
  a sheet or relaunching the app. State whether remote mutation may have started,
  without displaying raw provider responses, credentials or other secrets.
- Keep cleanup in the main Settings reset entry point, which distinguishes
  the phone's complete local reset from optional external cleanup. Ordinary use must not require navigating
  retained-generation internals.
- Present one active generation in the ordinary flow. Put stale, duplicate and
  reconciliation details behind an advanced recovery view without weakening the
  existing one-key/one-anchor and uncertain-state protections.
- Add state-transition and presentation regression tests, update the maintained
  device procedure, and observe the guided path on a physical phone from fresh
  setup through either verified enrollment or a durable, understandable failure.
  Accessibility and remaining device-edge observations stay tracked in #0018.

## Outcome

The operator confirmed after force-quit and relaunch that the status showed the
accepted ACME DNS test profile, **Staged locally**, the saved bootstrap-role
rejection, and **Review AWS enrollment** as the next step. The broker recorded
separate requester and synthetic profile approvals. The matching generation
held no enrollment attempt. This completes the guided failure-path observation.
Successful live enrollment and anchor reconciliation remain under #0019, and
accessibility and device-edge observations remain under #0018.
