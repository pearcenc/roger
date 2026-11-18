# 0021 — Simplify development reset and test-state conventions

**Found:** Operator requested a simple phone-local factory reset and stable disposable workspace locations for ongoing testing
**Affects:** iPhone local reset, development cleanup notes, broker/test harnesses and ignored runtime state
**Depends on:** #0020

## What happens

The first cleanup design treated external AWS, 1Password, broker and host state as
prerequisites to the phone reset and described a coordinated retirement runbook.
That is more coupling than the development workflow needs. The operator wants one
button that deletes everything Roger created locally after initial installation;
external cleanup is optional, independent documentation.

Development scenarios have also accumulated multiple dated/milestone folders.
Future broker and requester runs need fixed ignored project locations, while
container writable state should disappear whenever the container stops. Host
`sshd` configuration is the intentional persisted exception.

## Why it matters

A local reset must remain simple and useful even when providers or hosts are
offline. Stable disposable paths make later cleanup obvious and prevent private
test state from spreading across the machine or repository.

## What would close this

- Make **Erase all local Roger data** delete every Roger-owned Keychain item,
  protected file and preference regardless of local AWS generation state. No AWS,
  1Password, broker or SSH-host action may block or accompany the button.
- Keep concise independent notes: AWS needs no action because the phone private
  keys are destroyed and a later anchor update replaces its one current bundle;
  1Password vault/service-account cleanup is optional; development broker files
  may be inspected and discarded as a folder; SSH host CA/principals removal is
  an explicit host-administration step.
- Standardize ongoing physical-phone development state at ignored
  `e2e/current/`, automated artifacts at `build/`, and short-lived coordination
  at `tmp/`. Do not create new dated or milestone scenario directories.
- Start test containers with automatic removal so generated host keys and other
  writable runtime state disappear on stop. Bind-mount only intentional inputs
  from the fixed project folders. Persist `e2e/current/sshd/` read-only into the
  SSH test container so host CA/principals/KRL configuration remains inspectable;
  do not persist other container runtime state.
- Update maintained commands, messages and tests; compile the iPhone app and run
  relevant documentation/harness checks. Physical execution of the destructive
  phone button remains an explicit operator action.

This issue changes development cleanup behavior and conventions only. It does not
authorize deleting existing external resources, retained deployments or signing
inputs, and it does not change protocol or software release versions.

## Outcome

The phone factory reset no longer consults or blocks on AWS generation state and
the UI states that external cleanup is independent. The cleanup document is now
four concise notes rather than a coordinated retirement workflow. Manual device
state uses `e2e/current/`; automated artifacts and coordination use the existing
ignored `build/` and `tmp/` roots. SSH test containers are automatically removed
on stop, with only the deliberate read-only host configuration mount persisted.
Regression tests enforce the fixed workspace and ephemeral-container flags. Full
Swift CI, the unsigned iPhone production build, Python harness tests, fixtures and
documentation checks pass. During the later explicitly requested fresh-start
test, the phone action completed and the fixed local development workspace,
broker process and Roger test containers were cleared independently. No AWS
resource mutation was performed as part of cleanup.
