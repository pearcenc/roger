# Enable phone-approved sudo on a Mac

Roger authenticates a local sudo credential window for one account. The host’s sudoers policy decides which commands it can run. With the example five-minute per-terminal policy, activity can extend the window and an approved root process can outlive it.

**You need** a recovery-capable Mac, a working independent console administrator, a [paired iPhone and broker](iphone.md), and permission to provision two locked service accounts. You will enroll a dedicated requester identity for this Mac during step 2. The host needs OpenSSH with `ExposeAuthInfo`, PAM, and sudo 1.9.10 or newer for cold `sudo -n` authentication. Have the phone CA public key and the Mac’s SSH host public key available to verify locally.

## Install and enable

1. **Check recovery first.** Confirm the independent administrator can use ordinary sudo at the console with Roger unavailable. Save the current policy. Use a disposable Mac or a recovery-capable console for the first setup.
2. **Build and stage the bundle.** On macOS, `scripts/build-pam.sh` uses the pinned Go toolchain and Xcode’s C compiler and macOS SDK. Apple silicon also has a [Nix package](../../README.md#build-with-nix). Follow the [numbered staging procedure](../design/sudo.md#staging-and-recovery) for the versioned root-owned paths, two locked service accounts, dedicated requester enrollment and public configuration. Compare the requester fingerprint on the phone before approving enrollment.
3. **Configure the listener and sudo policy.** Continue with steps 5–7 in that procedure. They specify the loopback-only listener, reserved principal, forced callback and exact zero-argument proof grant. OpenSSH invokes the forced command through the callback account’s login shell, so that account needs a protected shell capable of the fixed callback. Keep both service accounts out of ordinary SSH. Validate effective sshd and sudoers configuration before enabling the selected agent’s rule last. Host activation is manual in this release.

## Verify a cold approval

As the selected agent on this Mac, run `roger sudo status --json`. Use `roger sudo doctor` to investigate missing or restricted evidence. With the guide’s test rule allowing only `/usr/bin/true` with no arguments, run the following in one terminal.

```sh
sudo -k
sudo -n /usr/bin/true
```

Wait for that invocation, approve the host and account on the phone, and check for exit status 0. Verify same-terminal reuse, rejection of a disallowed command, denial or expiry of a cold request, and independent administrator recovery with the listener unavailable. Keep recovery access until those host checks pass. [Host validation scope](../../issues/0039-feature-high-new-roger-backed-sudo-authentication.md) · [Diagnosing Roger sudo](../reference/commands.md#discovering-roger-backed-sudo)
