# Roger-backed sudo on macOS

Roger can authenticate one pending local sudo attempt. The phone approves an
authentication window for the displayed host, invoking account and terminal.
Sudoers determines command authorization, and sudo owns timestamp reuse and
invalidation. The five-minute policy below is a sliding inactivity window.
Commands allowed by sudoers can have effects that survive the window.

## Authority and lifetime

The `roger-sudo` PAM module reads the authentication subject, invoking user and
terminal from PAM. It uses Darwin's descriptor-safe `posix_spawn` to launch a
fixed root-owned supervisor with a small environment. The supervisor checks
both identities against the configured agent UID and establishes a monotonic
deadline and a root-only socket for a random request ID.

The supervisor starts a dedicated requester under its own UID and GID with
supplementary groups removed. The requester creates an in-memory Ed25519 leaf.
The supervisor reconstructs and pins the full intent digest and public leaf
before allowing the broker submission. The phone verifies the enrolled
requester's signature and uses its existing SSH CA after biometric approval.
Sudo uses the separate [certificate profile](../reference/protocol.md#73-sudo-authentication).
There is no sudo policy to configure on the phone.

The requester uses only IPv4 loopback, a pinned server host key and the
per-attempt certificate. The in-process SSH client reads no OpenSSH configuration
and retains no certificate cache. The server runs a fixed callback under a
separate account. The callback reads the public certificate from
`SSH_USER_AUTH` as that account. The root proof helper treats the certificate
and all callback-supplied data as untrusted. It validates the certificate
against the locally pinned phone CA, sudo principal and time window before
opening the socket named by the signed request ID.

The supervisor checks the root peer, fresh challenge, request ID, intent digest
and leaf. It returns success only after that proof and its own requester's
successful SSH exit, before the deadline. Each socket accepts one proof.
Cancellation, missing proof, requester failure and expiry return an
authentication error. An old certificate expires at its original request
deadline and refers to its original socket. It cannot authenticate another
attempt or extend a sudo timestamp by itself. The broker's receipt records an
artifact, and only sudo can report the local authentication outcome.

## Staging and recovery

This feature requires explicit host setup. Verify the module loading and
service routing with the installed sudo, PAM and OpenSSH on a disposable
macOS host or recovery-capable console before enabling agent access. See the
open acceptance checks in [issue #0039](../../issues/0039-feature-high-new-roger-backed-sudo-authentication.md).

1. Verify an independent administrator can use conventional sudo from the
   console with Roger unavailable. Keep that account on its existing PAM
   service. Save a known-good copy of affected policy for rollback.
2. Build `scripts/build-pam.sh`. Stage the native module and two root-owned
   copies of the Go binary at
   `/private/etc/roger-pam/bin/roger-pam` and
   `/private/etc/roger-pam/bin/roger-pam-proof`. Use regular files and
   root-owned directories. Neither binary is setuid. Keep the trusted paths
   free of symlinks and write grants to unprivileged users, including ACLs.
   Where the pinned system rejects third-party PAM modules under library
   validation, leave the agent rule disabled and retain normal OS protections.
3. Provision two separate, password-disabled service accounts with distinct
   UIDs and no interactive access. Enroll the dedicated requester through
   the existing `roger register` flow in a private staging directory. Install
   its identity as an owner-only file at
   `/private/etc/roger-pam/requester/identity`, owned by the requester. Its
   parent directories remain root-owned. Provision
   `/private/var/db/roger-pam/run` as root-owned mode `0700`. The worker and
   callback do not need access to this directory. The supervisor unlinks on
   normal exit. After a forced shutdown, remove stale sockets only after
   confirming their attempts have stopped.
4. Write root-owned, world-readable, non-group-writable
   `/private/etc/roger-pam/config.json`. Use the registered requester ID, the
   exact HTTPS broker origin, and key text independently verified from the
   existing phone CA and the callback listener's host key. The CA private key
   stays on the phone. Update the broker and the paired app to versions that
   support `sudo-auth` before enabling the agent rule.

   ```json
   {
     "v": 1,
     "brokerOrigin": "https://broker.example",
     "requesterId": "pam-example",
     "hostId": "example-mac",
     "agent": "agent",
     "requesterUser": "_roger_request",
     "callbackAccount": "_roger_callback",
     "sshPort": 2224,
     "timeoutSeconds": 120,
     "phoneCA": "ecdsa-sha2-nistp256 REPLACE_WITH_VERIFIED_PUBLIC_BLOB",
     "hostKey": "ssh-ed25519 REPLACE_WITH_VERIFIED_PUBLIC_BLOB"
   }
   ```

5. Stage a dedicated `sshd` listener bound to `127.0.0.1` on the configured
   port. Allow only the callback account and certificate authentication using
   the pinned CA. Admit only the single principal
   `example-mac:sudo-auth:_roger_callback` in a root-managed
   `AuthorizedPrincipalsFile`. Explicitly disable ordinary authorized keys
   and key commands, password and keyboard-interactive login, forwarding,
   TTY allocation, user rc and user-managed environment. Enable
   `ExposeAuthInfo` and force the absolute action
   `/private/etc/roger-pam/bin/roger-pam callback`. Keep the callback account
   inaccessible through ordinary SSH listeners and ensure only this listener
   accepts the reserved principal. Inspect the effective configuration with
   `sshd -t` and `sshd -T -C` on the target.
6. Use `visudo` to stage the callback's exact rule with empty arguments and
   no broader grant. The callback runs the proof with `sudo -n`. The
   `""` matches an empty argument list.

   ```sudoers
   _roger_callback ALL=(root) NOPASSWD: /private/etc/roger-pam/bin/roger-pam-proof ""
   ```

7. Stage a dedicated `/etc/pam.d/roger-sudo` whose authentication stack
   contains a single required Roger module at its absolute root-owned path.
   Review account and session entries for the target's sudo build and keep
   them separate from authentication. In sudoers, route normal, login-shell,
   and askpass authentication for the agent to `roger-sudo` using the
   user-scoped `pam_service`, `pam_login_service`, and `pam_askpass_service`.
   Set `timestamp_type=tty`, `timestamp_timeout=5`, `passwd_tries=1` and
   `!noninteractive_auth`. Verify `PAM_RUSER` is set by the installed sudo.
   Use an authenticated allowlist for the agent and review all effective
   sudoers rules for group grants or options that could skip or change
   authentication. Enable the agent rule last and exercise the pinned-host
   scenarios in #0039, including `sudo -n`, timeout, and independent recovery.

   A synthetic smoke-test allowlist for the agent admits only `true` with
   no arguments. Check that a cold `sudo -v` opens a window, a subsequent
   `sudo /usr/bin/true` reuses it, and a denied command stays denied with
   the window open.

   ```sudoers
   Defaults:agent pam_service=roger-sudo, pam_login_service=roger-sudo, pam_askpass_service=roger-sudo
   Defaults:agent pam_ruser, !noninteractive_auth, timestamp_type=tty, timestamp_timeout=5, passwd_tries=1
   agent ALL=(root) PASSWD: /usr/bin/true ""
   ```

For rollback, use the independent console administrator to remove the agent
sudo rule first and invalidate its cached credentials. Then remove the
callback proof grant and listener, the dedicated PAM service, and the staged
files. Revoke the dedicated requester on the phone and remove the service
identity and runtime directory after outstanding attempts stop. The ordinary
SSH setup can continue to trust the same CA. Existing effects of authorized
root commands remain subject to the host's own recovery procedures.
