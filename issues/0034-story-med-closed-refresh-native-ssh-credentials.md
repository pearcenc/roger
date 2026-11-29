# 0034 — Refresh approved credentials for a native OpenSSH alias

**Found:** Requester tooling discussion about async phone approval and stable SSH aliases
**Affects:** Requester CLI, SSH credential storage, OpenSSH interoperability, SSH design and command reference
**Depends on:** #0033

## What happens

`roger cert` writes one export to a new directory. It does not keep the
credential used by an initialized OpenSSH alias current. The tool that needs
SSH should be able to start after Roger finishes waiting for approval.

## Why it matters

The operator can approve access before a tool starts. The tool can then use
its usual OpenSSH invocation and the same destination on each run.

## What would close this

- Provide a refresh command for an initialized host and account. Reuse the
  existing request and approval lifecycle, including account, source CIDRs,
  duration and certificate validation. Report ready only after broker contact,
  valid approval and successful credential publication. Keep approval waiting
  in Roger, before the calling tool makes its normal SSH connection.
- Refresh the managed leaf key and certificate at the location selected by
  init, without editing SSH config. Keep the key and enclosing directory
  owner-only. Scope credentials to the selected profile, host and account.
  Failed, denied or expired requests preserve any prior usable generation.
  Test an interrupted publication and concurrent refreshes for the same alias
  so they cannot leave a mismatched credential installed.
- Use stock OpenSSH against a synthetic host before and after refresh using
  the same alias. Verify host-key checking, the requested principal and
  source restriction, and the original signed expiry. Verify that refresh
  fails during a broker outage and that a previously published credential
  can still authenticate directly until expiry, subject to host trust.
- Document usage and cleanup in the [SSH design](../docs/design/ssh.md),
  [command reference](../docs/reference/commands.md#requester-configuration-and-commands)
  and [requester setup guide](../README.md#enroll-and-use-a-requester) when the
  workflow ships. Cover that native SSH can continue using published credentials
  until expiry after requester revocation, subject to host-side revocation, and
  that refresh does not extend an existing certificate's validity.

## Outcome

The refresh command waits for phone approval, rechecks broker enrollment and
the paired CA, and publishes a complete private credential generation behind
the stable alias. Race and loopback OpenSSH tests covered interrupted and
concurrent refreshes, rejection of the wrong principal, source or host key,
and use of an already-published credential during a synthetic outage.
