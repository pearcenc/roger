# 0043 — Offer a first-party macOS sudo integration

**Found:** Review of a downstream nix-darwin deployment. [Reference implementation in dot-nix-darwin](https://github.com/pearcenc/dot-nix-darwin/blob/951c7ad4d30b565c7da41e6cbd85c7a7867d7221/common/roger-agent-sudo.nix)

**Affects:** Roger packaging and an opt-in nix-darwin module

## What happens

Roger ships a PAM bundle with a fixed-action callback shell and a [manual macOS setup procedure](../docs/design/sudo.md#staging-and-recovery). A nix-darwin deployment must coordinate two locked service accounts, a protected copy of the PAM bundle, requester enrollment, three sudo PAM routes, and a dedicated loopback sshd job. The reference deployment restarts the listener when its callback shell changes. A port-only change leaves its launchd job definition unchanged. The
first-party module renders a revision from the bundle and listener policy and
restarts the dedicated listener while the managed grants are withdrawn.

## Why it matters

Integrators have to keep privileged paths, account shells, sudoers, PAM and sshd in agreement through upgrades and rollbacks. Roger can own that integration while each operator supplies host trust, selects command authority, and verifies a recovery path.

## What would close this

### Module interface

- Export `darwinModules.roger-sudo` from the Roger flake. Importing it declares `services.rogerSudo` options. `enable` defaults to `false`, and enabling it provisions the integration on the supported macOS package platform, initially `aarch64-darwin`. Resolve the requester and PAM packages from the same Roger flake revision using the target platform. Consumers can import the module without private `specialArgs`, a particular host inventory, or deployment-specific defaults.
- Require `brokerOrigin`, `hostId`, `requesterId`, `phoneCA`, `hostKey`, and `agentUser` when enabled. Accept an exact HTTPS broker origin, a verified phone CA public key, and a pinned local Ed25519 host public key. Verify the host key against the key used by the callback listener during activation. Default the service account names to `_roger_request` and `_roger_callback`, with operator-selected UID/GID pairs checked for collisions. Bind only to IPv4 loopback. Default to port 2224, a 120-second approval timeout, and a five-minute per-terminal sudo timestamp. Allow operators to override the port, set the approval timeout to 30–300 seconds inclusive, and set the sudo timestamp duration to a nonnegative number of minutes. Zero requires fresh authentication for each invocation. Reject out-of-range settings at module evaluation.
- Use `agentAccess.mode = "disabled"` by default so the operator can provision and enroll before granting access. In `"allowlist"` mode, require `agentAccess.commands` with absolute executable paths and optional literal sudoers argument strings. Omitted arguments mean zero arguments. Render an authenticated grant targeting root and emit the explicit sudoers empty argument string (`""`) for zero arguments. Reject specifications whose literal meaning cannot be preserved. Sudoers compares one joined argument string. For commands whose safety depends on individual argument boundaries, require a protected wrapper that validates the argument vector. `"unrestricted"` explicitly grants authenticated access to all commands and run-as users.
- Before publishing an allowlist, verify that each entry resolves to a regular executable. Check the file and every path component, including symlinks, their parents and resolved targets. Reject a target the agent can modify or replace through ownership, group membership, mode bits or ACLs. Apply the same checks to allowlisted wrappers and revalidate on activation.
- Scope all three `roger-sudo` PAM routes, `pam_ruser`, `noninteractive_auth`, timestamp policy and one password try to the selected agent when access is enabled. Use a single required Roger module as the dedicated PAM authentication stack. Before enabling access, verify the agent’s effective sudoers policy, including inherited group grants and Defaults. Keep the new grant disabled if a conflicting rule bypasses Roger or broadens the selected allowlist, or if effective authority cannot be established. Preserve the independent administrator's stock authentication and recovery access. A successful `roger sudo doctor` exit alone cannot establish command authority. [Diagnostic limits](../docs/reference/commands.md#discovering-roger-backed-sudo)

### Package and listener

- Include a package-owned `roger-callback-shell` beside `pam_roger.so` and `roger-pam` in both the Nix output and the standalone PAM build. The fixed-action shell invokes the sibling helper's `callback` action using its installed path and ignores arguments from OpenSSH or a local caller. Keep proof validation in the existing helper and preserve the exact zero-argument `NOPASSWD` grant to that version's helper. Keep `roger sudo doctor` able to recognize the installed callback shell and listener.
- Stage the complete bundle at a versioned path under `/Library/Roger`, validating the root-owned chain, permissions, ACLs and module/helper digest per the existing bundle contract. Publish a fully staged version before referencing it, leave installed versions intact, and retain the previous bundle for rollback. Keep the standalone bundle usable for manual macOS installation.
- Run a dedicated launchd-managed sshd on `127.0.0.1` using the pinned host key. Accept only the callback account, the pinned CA and the reserved `<hostId>:sudo-auth:<callbackUser>` certificate principal. Enable `ExposeAuthInfo` and require the fixed callback. Disable passwords, ordinary authorized keys and key commands, forwarding, TTYs, user startup files and user environment. Exclude both service accounts from ordinary SSH. Generate the launchd job from the bundle revision and the rendered listener policy, including trust and principal inputs, so configuration-only changes trigger a restart.

### Provisioning and lifecycle

- Validate public inputs, account collisions and protected paths before changing live policy. Provision distinct password-disabled service accounts with no interactive shell. Apply the boundary in #0042. Generate and validate requester-owned state under the requester UID. Transfer newly generated identity bytes through a bounded private channel to root-controlled staging, validate the key and publish atomically without replacing an existing identity. Root must never create, read, chmod, chown, or rename files by name inside requester-writable directories. Validate and reuse an existing identity at the protected standard path. Update the private registration profile under the requester UID and keep private material out of the Nix store and logs.
- Document a two-step rollout. Provision with agent access disabled, then run the existing `roger register` as the dedicated requester. Compare the printed fingerprint with the phone enrollment before approving. Check effective policy and recovery access before explicitly enabling the agent grant. Build and evaluation have no activation effects.
- Stage and validate sudoers and sshd policy before publication. Before first enablement or a change in agent authority, including a wider allowlist, unrestricted access, or rollback to a broader grant, quiesce agent sudo and let in-flight authentication finish or expire. Then invalidate all sudo timestamp records for the affected agent across terminals and parent-process contexts before publishing the new grant. Keep the new grant disabled if invalidation or any built-in activation step through the generation-link updates fails. Follow the same staging order during bundle upgrades. Apply the bundle, callback shell, PAM configuration, proof grant and listener as a matched set. Restart and verify the listener before re-enabling agent access. Preserve the enrolled identity when the deployment's requester remains the same. Document disablement and removal, including timestamp invalidation and explicit operator revocation or deletion of retained enrollment state. Keep migration of any particular downstream deployment in that deployment's configuration.

### Acceptance checks

- Evaluate a minimal independent nix-darwin configuration with the module disabled, provisioning-only, allowlisted, and explicitly unrestricted. Check the rendered sudoers, PAM and sshd policies with synthetic inputs. Verify disabled import has no host effects, a port-only change alters the launchd job, the packaged shell ignores caller arguments, and provisioning refuses unsafe file types, ownership and ID collisions. Verify repeated provisioning preserves the existing identity and its fingerprint.
- On a disposable or recovery-capable Mac, exercise clean provisioning, explicit phone enrollment with fingerprint comparison, first approved sudo, an out-of-policy command with a warm timestamp, bundle upgrade and rollback without re-enrollment, and independent administrator recovery. With the callback listener unavailable, verify a cold agent invocation fails without executing the command while the recovery administrator can still use ordinary sudo.
- Evaluate timeout boundaries at 29, 30, 300 and 301 seconds and sudo timestamp durations of −1, 0 and 5 minutes. Verify a zero-minute timestamp requires another approval on the next invocation. Exercise a protected zero-argument allowlist entry, an unexpected argument, and paths writable or replaceable by the agent through a parent directory or ACL.
- Warm the agent’s timestamps in two terminals under an allowlist. Switch to unrestricted access and verify each terminal requires a fresh approval before its first newly authorized command executes. Repeat for a wider allowlist and a rollback to broader authority. Interrupt activation after the old grant is disabled and verify the new grant stays unavailable. In a separate fixture with a conflicting inherited grant, verify activation reports the conflict and refuses to enable the new policy.

Record the OS, sudo and OpenSSH versions for the live checks. Keep the broader physical-host checks tracked in #0039.

### Live validation pending

Run the acceptance scenarios above from a disposable or recovery-capable Apple
silicon Mac. Record macOS, Apple sudo and OpenSSH versions and the nix-darwin
revision. Check these implementation boundaries explicitly.

- Verify ordinary SSH rejects both service accounts, the dedicated listener
  accepts the locked callback account only with the reserved certificate
  principal, and the independent administrator retains ordinary console sudo
  during an activation failure and a stopped-listener test.
- Check the host sudo engine and reporting of effective Defaults with direct and
  inherited conflicts, including a command-bound authentication override.
  Confirm refusal happens before an agent grant is installed.
- Verify `sudo -K` and the fresh timestamp directory across two terminal
  sessions and a nonterminal parent-process context. Exercise wider allowlists,
  unrestricted access, and rollback to broader authority. Interrupt a switch
  after withdrawal and confirm a retry preserves the enrollment and performs a
  cold approval. Verify a failure updating the current generation or its GC
  root leaves the staged grant inactive. Check that an allowlist entry reached
  through the current generation is revalidated after the link switches.
  Later custom hooks or wrapper failures can be reported after publication.
- Check first provisioning, repeated activation, pinned host-key mismatch,
  protected path and account collisions, and disablement before removing the
  module import. Physical enrollment and recovery remain operator-run checks.
