# 0039 — Validate Roger sudo authentication on macOS

**Found:** Review of the earlier `dot-nix-darwin` #0005 proposal against Roger's SSH, requester, broker and phone contracts
**Affects:** macOS PAM, `roger-pam`, broker and phone approval, and local OpenSSH callback policy

## What happens

Roger ships a separate `sudo-auth` operation, a native PAM module and an
attempt-bound proof over a dedicated same-host SSH callback. The
[sudo design](../docs/design/sudo.md) and
[certificate contract](../docs/reference/protocol.md#73-sudo-authentication)
describe the implementation. A physical iPhone approved a synthetic request
and Docker OpenSSH exposed the issued certificate to the forced callback.
The [maintained tests](../docs/testing/README.md#reusable-manual-harnesses)
exercise the protocol, proof isolation, bundle loading and disposable OpenSSH.
The interaction between Roger and native macOS sudo, PAM and OpenSSH still
needs an end-to-end test. Declarative installer validation is tracked in #0043.

## Why it matters

Roger must fail closed when authentication fails and leave authentication for
accounts outside its PAM scope available. Command authorization and timestamp
reuse must follow sudoers policy.

## What would close this

Run a repeatable integration test on a disposable or recovery-capable Mac
with a synthetic agent, a control administrator on stock sudo, and an isolated
Roger broker and phone pairing. Record the macOS, sudo, OpenSSH and Roger
versions and the observed results. Use the
[PAM staging procedure](../docs/design/sudo.md#staging-and-recovery).

- Verify that Apple sudo loads the staged PAM bundle under the host's normal
  library-validation policy. Check service routing, the dedicated authentication
  stack, absence of password or Touch ID fallback for the agent, and rejection of
  mismatched PAM identities. Confirm the installed OpenSSH accepts only the
  reserved certificate principal on the loopback listener, exposes the actual
  accepted certificate through `SSH_USER_AUTH`, and runs only the fixed
  callback. Verify the callback's exact proof command needs no phone approval.
- Exercise cold `sudo`, `sudo -v`, `sudo -n`, `sudo -i`, `sudo -A`,
  `sudo -S` and no-terminal invocations. Verify one approval when authentication
  is required, cold `sudo -n` without terminal input, and refusal for any mode
  that cannot use the dedicated service safely. Check denial, cancellation and
  expiry, including concurrent attempts where only the approved attempt
  succeeds. Confirm the phone shows the host, invoking account and terminal
  (or its absence) and describes the authentication window and sudoers authority.
  When host policy can establish unrestricted scope, verify that the review
  makes it prominent.
- Verify same-terminal reuse and sliding expiry, a cold request after `sudo -k`
  or inactivity, second-terminal isolation and parent-process isolation without
  a terminal. With a warm timestamp, confirm a command outside the allowlist
  stays denied.
- Stop the listener or make the test broker unavailable. Verify cold agent
  sudo fails without executing the command and the control administrator's
  stock sudo authentication still works.
- Run the [maintained checks](../docs/testing/README.md) for any integration
  fixes. Record the native macOS integration results separately from synthetic
  software test results.
