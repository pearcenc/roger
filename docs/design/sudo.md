# Roger-backed sudo on macOS

Roger can authenticate one pending local sudo attempt. The phone approves an
authentication window for the displayed host, invoking account and terminal.
Sudoers determines command authorization, and sudo owns timestamp reuse and
invalidation. The five-minute policy below is a sliding inactivity window.
Commands allowed by sudoers can have effects that survive the window.

## Authority and lifetime

The `roger-sudo` PAM module reads the authentication subject, invoking user and
terminal from PAM. It uses Darwin's descriptor-safe `posix_spawn` to launch its
package's supervisor by absolute path with a small environment. The supervisor
checks both identities against the configured agent UID and establishes a
monotonic deadline and a root-only socket for a random request ID.
The native module polls and reaps that supervisor; signals that interrupt its
bounded polling sleep cause an immediate status recheck rather than an
authentication failure.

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

On failure, each root helper process makes a best-effort append to
`/private/var/db/roger-pam/diagnostic.log`. The root-only regular file is bounded
at 1 MiB, and each line contains only a timestamp, process ID and constant
diagnostic stage. It contains no request ID, certificate, key, account,
terminal, broker data or underlying error text. Unprivileged requester and
callback roles cannot write it, and failure to open or write it does not change
the authentication result. The operator may inspect and remove the file during
local integration testing; Roger recreates it on the next root-side failure.

## Executable bundle

The macOS PAM package contains `pam_roger.so`, `roger-pam`, and
`roger-callback-shell` in `libexec/roger` under its package prefix.
The module derives the sibling helper path from its absolute loaded image path.
It opens each component from
the filesystem root without following symlinks. Each directory must be owned
by root and forbid group and other writes. The helper must be a root-owned,
owner-executable regular file with no group or other writes or set-ID bits.
The module rejects extended ACLs on this chain. It hashes the helper and
compares it with the SHA-256 digest embedded when the module was built. A
mismatched pair fails before the helper starts. The protected ancestors and
file prevent unprivileged changes between verification and absolute-path spawn.

The callback account uses `roger-callback-shell` from the staged bundle as
its login shell. OpenSSH passes the forced command to this shell. The shell
ignores its arguments and invokes the sibling `roger-pam callback` at its
installed path. The helper derives the worker and proof commands from its own
package path. Callback sudo policy authorizes the helper with an empty
argument list for the proof entry point. The proof step requires root and
validates the phone certificate. The config, requester identity and socket
directory use separate data paths and supply no executable paths.

For direct use of an immutable package prefix, every ancestor, including the
store directory itself, must meet these checks. For example, a group-writable
`/nix/store` will fail even if the individual output is read-only. In that
case build the Nix output and stage the three files together under a compliant
root-owned prefix. A Homebrew formula, cask or other installer can distribute
the bundle. An operator must stage it in a compliant root-owned location before
enabling authentication. A user-writable Cellar is unsuitable for direct use.
Use the actual versioned path in all host policy, and keep a Nix output rooted
for as long as host policy refers to it.

## nix-darwin activation

The opt-in `darwinModules.roger-sudo` export renders the public settings,
PAM stack, sudoers fragments, and dedicated launchd job from the Apple silicon
packages in the same Roger flake. See the [nix-darwin installation guide](../install/sudo.md#install-with-nix-darwin)
for enrollment, upgrades and removal.

Activation checks the callback key against the public key derived from the
listener’s local private key. It checks the root-owned bundle path and compares
each staged artifact with the packaged build. The PAM module still verifies
the embedded helper digest before spawning it. Identity creation and profile
updates run under the requester UID. That process handles files by name
inside the requester-writable registration directory. Root receives a bounded
stream into a protected staging file and uses a hard link to publish the
validated identity without replacing an existing key.

Before adding either sudoers grant, activation asks the host sudo binary for
existing effective authority, including group grants. It then inspects the same engine’s effective Defaults with a temporary
deny-only rule. Custom plug-in policies, external sudoers
sources, and Defaults whose effect cannot be established cause activation to
refuse the grant. The host probe does not replace recovery testing. Agent
policy is staged after the dedicated listener presents the pinned key. The
module publishes it after nix-darwin updates the current generation and its
garbage-collection root, following another listener and authority check. It
revalidates allowlist paths after the links have switched and immediately
before publishing the grant.
Failures in later custom hooks or external wrappers are outside this
publication sequence.
Each publication uses a fresh root-controlled timestamp directory, including
rollback to a previously installed bundle.

## Staging and recovery

The manual path requires explicit host setup. Verify the module loading and
service routing with the installed sudo, PAM and OpenSSH on a disposable
macOS host or recovery-capable console before enabling agent access. See the
open acceptance checks in [issue #0039](../../issues/0039-feature-high-in-progress-roger-backed-sudo-authentication.md).

1. Verify an independent administrator can use conventional sudo from the
   console with Roger unavailable. Keep that account on its existing PAM
   service. Save a known-good copy of affected policy for rollback.
2. Run `scripts/build-pam.sh` for `build/pam/libexec/roger`, or build the
   `roger-pam` flake output. For a traditional install, stage all three files in a
   new versioned prefix such as
   `/Library/Roger/<bundle-id>/libexec/roger`. Install them as root-owned
   mode `0755` files in root-owned directories with no extended ACLs. Use
   artifacts from one build and leave the helper intact after the module is
   built. Examples below use `/Library/Roger/example-build/libexec/roger`
   as the bundle directory.
   Where the pinned system rejects third-party PAM modules under library
   validation, leave the agent rule disabled and retain normal OS protections.
3. Provision two separate, password-disabled service accounts with distinct
   UIDs and no interactive access. Set the callback account's login shell to
   the staged `/Library/Roger/example-build/libexec/roger/roger-callback-shell`.
   Enroll the dedicated requester through the existing `roger register` flow
   in a private staging directory. Install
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
   `/Library/Roger/example-build/libexec/roger/roger-pam callback`. Keep the
   callback account inaccessible through ordinary SSH listeners and ensure
   only this listener accepts the reserved principal. Inspect the effective
   configuration with `sshd -t` and `sshd -T -C` on the target.
6. Use `visudo` to stage the callback's exact rule with empty arguments.
   The callback runs this command with `sudo -n`. The `""` matches an empty
   argument list, which selects the proof entry point.

   ```sudoers
   _roger_callback ALL=(root) NOPASSWD: /Library/Roger/example-build/libexec/roger/roger-pam ""
   ```

7. Stage a dedicated `/etc/pam.d/roger-sudo` whose authentication stack
   contains a single required Roger module at its absolute root-owned path.
   Review account and session entries for the target's sudo build and keep
   them separate from authentication. In sudoers, route normal, login-shell,
   and askpass authentication for the agent to `roger-sudo` using the
   user-scoped `pam_service`, `pam_login_service`, and `pam_askpass_service`.
   Set `timestamp_type=tty`, `timestamp_timeout=5`, `passwd_tries=1` and
   `noninteractive_auth` for the Roger account. This requires sudo 1.9.10 or
   later. Verify that the installed sudo sets `PAM_RUSER`. A cold `sudo -n`
   can request phone approval without reading terminal input and waits within
   Roger's configured approval deadline.
   Use an authenticated allowlist for the agent and review all effective
   sudoers rules for group grants or options that could skip or change
   authentication. Enable the agent rule last and exercise the pinned-host
   scenarios in #0039, including `sudo -n`, timeout, and independent recovery.

   A synthetic smoke-test allowlist for the agent admits only `true` with
   no arguments. After `sudo -k`, run `sudo -n /usr/bin/true` and check that
   it requests one phone approval. Approve it, then repeat the command in the
   same terminal and check that it succeeds without another prompt. Check
   that a disallowed command stays denied with the window open.

   ```sudoers
   Defaults:agent pam_service=roger-sudo, pam_login_service=roger-sudo, pam_askpass_service=roger-sudo
   Defaults:agent pam_ruser, noninteractive_auth, timestamp_type=tty, timestamp_timeout=5, passwd_tries=1
   agent ALL=(root) PASSWD: /usr/bin/true ""
   ```

For upgrade or rollback, disable the agent rule and let outstanding attempts
stop. Stage a complete bundle at a new versioned path, or select the retained
previous bundle. Switch the PAM module, callback account shell, SSH forced
command and callback sudo grant together. Validate integration with the
independent administrator before re-enabling the agent rule. Keep the previous
bundle until validation finishes.

For removal, use the independent console administrator to remove the agent
sudo rule first and invalidate its cached credentials. Then remove the
callback proof grant and listener, the dedicated PAM service, and the staged
files. Revoke the dedicated requester on the phone and remove the service
identity and runtime directory after outstanding attempts stop. The ordinary
SSH setup can continue to trust the same CA. Existing effects of authorized
root commands remain subject to the host's own recovery procedures.
