# 0043 — Offer a first-party macOS sudo integration

**Found:** Integration review of pearcenc/dot-nix-darwin at `e78240dce10036e7c5259539b0f8fb82325a75a3`. [Reviewed implementation](https://github.com/pearcenc/dot-nix-darwin/blob/e78240dce10036e7c5259539b0f8fb82325a75a3/common/roger-agent-sudo.nix)

**Affects:** Roger packaging and an opt-in nix-darwin module

## What happens

The host wrappers need only a host ID, requester ID and pinned host key beyond shared defaults. The common module still provisions two locked accounts, stages a digest-matched bundle outside the group-writable Nix store, generates the identity and enrollment profile, routes three sudo PAM services, and manages a dedicated loopback sshd through launchd. OpenSSH uses the callback account’s login shell for forced commands. The integrator supplied a fixed-action shell and made its revision trigger listener restart.

## Why it matters

Every integrator must keep privileged paths, account shells, sudoers, PAM and sshd in agreement through upgrades and rollback. The fixed-action shell is part of making Roger work on macOS.

## What would close this

Provide an opt-in module and package-owned callback entry point. Exercise clean provisioning, enrollment with fingerprint comparison, upgrade, rollback and independent administrator recovery. Preserve the loopback-only listener, reserved principal, forwarding restrictions, ordinary-listener account exclusions and exact zero-argument proof grant. Leave host trust inputs and agent command authorization explicit. Cover the provisioning boundary in #0042.
