# 0022 — Provide one guided AWS setup and status path

**Found:** Physical-phone setup attempts after a fresh local reset
**Affects:** iOS AWS Settings and review UI, AppModel state presentation, device procedures
**Depends on:** #0012

## What happens

The AWS workflow currently exposes profile acceptance, requester grants, local
key staging, remote enrollment and credential release across several dense
Settings screens. The security decisions are intentionally separate, but the UI
requires the operator to infer their order and the meaning of internal states
such as staged, enrolling and enrolled. A completed browser interaction can look
like completed enrollment even when the durable generation remains staged.

During physical-phone enrollment attempts, the operator could not reliably tell
which screen or action came next and chose to erase the local state rather than
continue. Fixed safe provider-failure categories now exist in the implementation,
but the final diagnostic path was not observed before that reset. The next test
therefore starts from a fresh local phone and development workspace, with no live
enrollment result retained.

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
- Provide one cleanup entry point that distinguishes the phone's complete local
  reset from optional external cleanup. Ordinary use must not require navigating
  retained-generation internals.
- Present one active generation in the ordinary flow. Put stale, duplicate and
  reconciliation details behind an advanced recovery view without weakening the
  existing one-key/one-anchor and uncertain-state protections.
- Add state-transition and presentation regression tests, update the maintained
  device procedure, and observe the guided path on a physical phone from fresh
  setup through either verified enrollment or a durable, understandable failure.
  Accessibility and remaining device-edge observations stay tracked in #0018.
