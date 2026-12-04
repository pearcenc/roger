# 0043 — Validate Roger’s nix-darwin sudo module

**Found:** Review of a downstream nix-darwin deployment
**Affects:** Roger's opt-in nix-darwin module and activation logic

## What happens

Roger exports `darwinModules.roger-sudo` for Apple silicon. The module ships
with [installation and lifecycle instructions](../docs/install/sudo.md#install-with-nix-darwin)
and a [synthetic policy evaluation fixture](../docs/testing/README.md#automated-checks).
The fixture covers disabled, provisioning-only, allowlisted and unrestricted
configurations, rendered policies and listener revision changes. A native
integration test still needs to exercise the module’s activation code against
macOS service accounts, sudoers, PAM, launchd and timestamp storage.

## Why it matters

Module activation must preserve enrollment and leave the stock authentication
policy for other accounts intact. A wider grant must require fresh
authentication across all existing agent sessions.

## What would close this

Exercise a minimal nix-darwin test configuration on a disposable or
recovery-capable Apple silicon Mac with synthetic service and agent accounts,
a control administrator and isolated Roger enrollment. Record macOS, Apple sudo and OpenSSH versions,
the Roger build and the nix-darwin revision. The PAM authentication matrix is
in #0039.

- Verify a disabled import has no host effects. Exercise clean provisioning
  with agent access disabled, explicit phone enrollment with fingerprint
  comparison, and repeat activation preserving the identity and fingerprint.
  Confirm refusal of unsafe provisioning file types and ownership, account ID
  collisions and a pinned host-key mismatch. Verify that repeat activation
  recognizes the installer’s exact multiword Directory Service marker and
  rejects an unrelated or multi-valued marker. Confirm activation accepts
  nix-darwin’s root-owned, read-only sudoers include while continuing to reject
  unrelated sudoers permission and syntax diagnostics. Verify an ordinary SSH
  switch with the same PAM policy and service accounts issues no system-file
  consent request, while a disabled switch still locks the callback shell.
- Verify ordinary SSH rejects both service accounts. Confirm the locked
  callback account works only on the dedicated listener with the reserved
  principal. Change the port or trust input and check that launchd runs the
  updated listener. Check cold approval and verify that the control
  administrator still uses stock sudo when the listener is stopped.
- Verify a protected zero-argument allowlist entry, denial of an unexpected
  argument with a warm timestamp and refusal of a path replaceable through a
  parent directory or ACL. Check direct and inherited sudoers conflicts,
  including a command-bound authentication override. Verify refusal before
  installing the new grant. With a zero-minute timestamp, verify the next
  invocation requires fresh approval.
- Warm timestamps in two terminals and a nonterminal parent context. Verify
  `sudo -K` and the fresh timestamp directory across a wider allowlist,
  unrestricted access and rollback to broader authority. Each context must
  require a cold approval before its first newly authorized action.
- Exercise a matched bundle upgrade and rollback without re-enrollment.
  Interrupt a switch after grant withdrawal and verify that a retry preserves
  enrollment and requires a cold approval. Verify failure to update the current
  generation or its GC root leaves the staged grant inactive and stock sudo
  available to the control account. Check that allowlist paths through the
  current generation are revalidated after the links switch. Verify that a
  disabled switch withdraws the grants, invalidates timestamps and removes
  the managed listener and PAM registration while retaining enrollment.
