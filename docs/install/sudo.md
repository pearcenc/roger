# Enable phone-approved sudo on a Mac

Roger authenticates a local sudo credential window for one account. The host’s sudoers policy decides which commands it can run. With the example five-minute per-terminal policy, activity can extend the window and an approved root process can outlive it.

**You need** a recovery-capable Mac, a working independent console administrator, a [paired iPhone and broker](iphone.md), and permission to provision two locked service accounts. Plan to enroll a dedicated requester identity for this Mac. The host needs OpenSSH with `ExposeAuthInfo`, PAM, and sudo 1.9.10 or newer for cold `sudo -n` authentication. On the phone, open **Settings → Certificate authority → Share CA public key**. Transfer the file to the administrator over a trusted path and compare `ssh-keygen -lf FILE` with the fingerprint in Roger. Obtain the listener’s host public key directly on the Mac. For the default nix-darwin listener, use `/private/etc/ssh/ssh_host_ed25519_key.pub`.

## Install with nix-darwin

Import `inputs.roger.darwinModules.roger-sudo` into the target Mac’s module
list. The module supports Apple silicon and uses the requester and PAM bundle
from the Roger input’s revision. It is disabled by default. Have the system’s
Ed25519 host key at `/private/etc/ssh/ssh_host_ed25519_key` before the first
switch. Verify the corresponding public key locally.

Start with a provisioning-only configuration. Replace the example names,
public keys and IDs with values for the host. Select an existing agent account
and choose unused UIDs and GIDs for the service accounts.
Confirm independent console sudo and keep that recovery session available.

```nix
services.rogerSudo = {
  enable = true;
  brokerOrigin = "https://roger-broker.example-tailnet.ts.net";
  hostId = "example-mac";
  requesterId = "example-mac-sudo";
  agentUser = "agent";
  phoneCA = "ecdsa-sha2-nistp256 REPLACE_WITH_VERIFIED_PUBLIC_BLOB";
  hostKey = "ssh-ed25519 REPLACE_WITH_VERIFIED_PUBLIC_BLOB";
  requester = { uid = 601; gid = 601; };
  callback = { uid = 602; gid = 602; };
  agentAccess.mode = "disabled";
};
```

Build first, then switch from the independent administrator’s session.
Activation creates the locked `_roger_request` and `_roger_callback`
accounts and the dedicated IPv4 loopback listener. It retains the isolated
identity across repeated activations. If the broker or requester ID changes,
repeat registration for that configuration. On a host with an existing manual or
downstream installation, use that deployment’s removal or migration procedure
before activating the module.

From the independent administrator’s session, run the requester’s registration
command. Compare the fingerprint printed by the CLI with the fingerprint on
the phone before approving.

```sh
sudo -u _roger_request -- /run/current-system/sw/bin/roger \
  --config /private/var/db/roger-pam-requester/config.json register
```

Verify the administrator’s recovery access and choose the agent’s authority
explicitly. For a smoke test, grant only `/usr/bin/true` without arguments.

```nix
services.rogerSudo.agentAccess = {
  mode = "allowlist";
  commands = [ { path = "/usr/bin/true"; } ];
};
```

Switch again, then follow [Verify a cold approval](#verify-a-cold-approval).
An allowlist entry with `arguments` matches the literal joined argument string
used by sudoers. Use a protected executable wrapper that validates individual
arguments when command safety depends on those boundaries. The module checks
that each path resolves to a root-owned regular executable through protected
components without extended ACLs. To grant all commands and run-as users,
explicitly set `agentAccess.mode = "unrestricted"`.

The callback port defaults to `2224` and can be changed with `sshPort`. The
`approvalTimeoutSeconds` option accepts 30 to 300 inclusive and defaults to
120. The `sudoTimestampMinutes` option defaults to five minutes per terminal
and accepts zero for fresh approval on every invocation.

### Upgrade, roll back and remove

On repeat activation, the installer checks the installed PAM file and leaves
it in place when its contents, ownership and mode match. It also leaves
verified service-account IDs and unchanged attributes in place. While the
callback listener and proof grant are withdrawn, a matching protected callback
shell can stay configured if ordinary SSH denies both accounts. Disabling the
integration or switching to a different callback shell still locks the old
shell during the handoff. Creating or changing service accounts and installing,
changing, or removing the PAM file may require macOS authorization to
administer system files. Use the independent administrator’s desktop session
when macOS needs that consent.

Use the independent administrator for each switch. The module removes the old
agent grant, waits for in-flight sudo processes, and invalidates the old
credentials. It stages a versioned bundle and verifies the restarted listener
before staging the new agent grant with a fresh timestamp directory. The
module publishes the grant after nix-darwin updates the current generation
and its garbage-collection root. A failure in a later custom hook or an
external switch wrapper can still leave the grant active. To withdraw it,
switch from the independent administrator’s session with agent access disabled.
Older bundles remain available for rollback. A change to a wider grant or a
rollback to wider authority starts with a cold timestamp. An interrupted
switch can leave agent sudo unavailable. Retry from the independent
administrator after the previous switch has exited.

Set `agentAccess.mode = "disabled"` and clear `agentAccess.commands` to
withdraw the grant while keeping the enrollment and callback integration. To
remove the integration, switch with `enable = false` **before** removing the
module import or selecting a generation that predates the module. The disabled
switch withdraws the grants, clears the active timestamps, stops the listener,
and removes its launchd and PAM registrations. Service accounts, enrollment
files and staged bundles are retained for explicit operator cleanup. Revoke
the requester on the phone before deleting the retained identity and
registration profile. After a successful disabled switch and once outstanding
attempts have ended, the operator can remove the two service accounts,
`/private/etc/roger-pam`, `/private/var/db/roger-pam-requester`,
`/private/var/db/roger-pam`, and the installer’s
`/private/var/db/roger-sudo-install` state. Remove unneeded staged versions
from `/Library/Roger` after confirming no retained configuration uses them.

## Install manually

1. **Check recovery first.** Confirm the independent administrator can use ordinary sudo at the console with Roger unavailable. Save the current policy. Use a disposable Mac or a recovery-capable console for the first setup.
2. **Build and stage the bundle.** Install the [requester CLI](requester.md) on the Mac for registration and diagnostics. For the dedicated service identity, use the registration procedure in the staging guide below. On macOS, `scripts/build-pam.sh` uses the pinned Go toolchain and Xcode’s C compiler and macOS SDK. Apple silicon also has a [Nix package](../../README.md#build-with-nix). Follow the [numbered staging procedure](../design/sudo.md#staging-and-recovery) for the versioned root-owned paths, two locked service accounts, dedicated requester enrollment and public configuration. Compare the requester fingerprint on the phone before approving enrollment.
3. **Configure the listener and sudo policy.** Continue with steps 5–7 in that procedure. They specify the loopback-only listener, reserved principal, forced callback and exact zero-argument proof grant. OpenSSH invokes the forced command through the callback account’s login shell. Use the staged bundle’s `roger-callback-shell` for that account. Keep both service accounts out of ordinary SSH. Validate effective sshd and sudoers configuration before enabling the selected agent’s rule last.

## Verify a cold approval

As the selected agent on this Mac, run `roger sudo status --json`. Use `roger sudo doctor` to investigate missing or restricted evidence. With the guide’s test rule allowing only `/usr/bin/true` with no arguments, run the following in one terminal.

```sh
sudo -k
sudo -n /usr/bin/true
```

Wait for that invocation, approve the host and account on the phone, and check for exit status 0. Verify same-terminal reuse, rejection of a disallowed command, denial or expiry of a cold request, and independent administrator recovery with the listener unavailable. Keep recovery access until those host checks pass. [Host validation scope](../../issues/0039-feature-high-in-progress-roger-backed-sudo-authentication.md) · [Diagnosing Roger sudo](../reference/commands.md#discovering-roger-backed-sudo)
