# 0039 — Approve sudo credential windows through Roger

**Found:** Review of the earlier `dot-nix-darwin` #0005 proposal against Roger's current SSH, requester, broker and phone contracts
**Affects:** new macOS PAM module and `roger-pam` helper, requester internals, protocol and broker, phone approval and certificate signing, SSH callback policy, packaging, documentation and tests

## What happens

Roger cannot authenticate a local `sudo` credential window. The only current
certificate operation approves the fixed interactive SSH shape, and the public
`roger ssh` path may reuse a cached certificate. Treating a sudo request as an
ordinary SSH request would misdescribe the approval on the phone and could let a
still-valid certificate satisfy a later PAM attempt unless the SSH credential
that actually authenticated is bound to the pending root-owned request.

The desired workflow keeps sudoers responsible for command authorization and
uses Roger only when sudo needs to authenticate the invoking user. A successful
approval starts or refreshes sudo's normal credential timestamp; it does not
approve the command, create a Roger-specific lease or promise a fixed total
elevation duration.

## Why it matters

An interactive agent should be able to use ordinary local sudo semantics without
holding a password, standing administrator credential or unrestricted login as
an administrator. This crosses a root authentication boundary: fallback PAM
paths, reusable credentials, mutable requester configuration, an insufficiently
restricted callback account or a proof not bound to the authenticated
certificate could grant unauthorized root access.

## What would close this

### Approval and certificate contract

- Define a strict `sudo-auth` request operation and a separate domain-separated
  signed intent. Bind the request ID, requester and broker audience, host ID,
  actual invoking user, bounded terminal/session label when present, callback
  account, ephemeral leaf key, loopback source scope, creation time and expiry.
- Give `sudo-auth` its own broker validation, immutable decision handling, audit
  metadata and phone review. The phone must describe opening a normal sudo
  credential window, state that sudo controls later reuse, and never claim that
  Roger verified or approved the final command.
- Add an explicit phone signing path that constructs and verifies the certificate
  from the reviewed sudo intent. Reuse the existing strict OpenSSH certificate
  wire shape and CA only if the design establishes that host policy, authenticated
  key-ID extraction and the dedicated callback principal preserve its boundaries;
  do not accept opaque certificate bytes or a generic certificate profile.
- Keep denial, retry and result ownership on the existing request lifecycle while
  preventing an SSH request, secret request or sudo request from being decoded or
  signed as another operation.

### Shipped components and privilege boundaries

- Ship a small native macOS PAM loadable module, `pam_roger.so`, implementing only
  the required authentication and credential entry points. Do not load the Go
  runtime, perform HTTPS or run OpenSSH inside sudo's PAM process.
- Ship a dedicated static Go `roger-pam` executable with narrowly installed
  requester, forced-callback and root-proof entry points. Refactor broker signing,
  polling and certificate verification into internal packages shared with the
  public `roger` CLI; the PAM path must not execute or parse the public CLI.
- The PAM module must invoke the fixed helper with `fork` and `execve`, never a
  shell, and must use absolute root-owned paths, a minimal explicit environment,
  bounded file descriptors and an async-signal-safe child path before `execve`.
- Use distinct locked service accounts for the requester and SSH callback. The
  PAM child permanently drops supplementary groups, GID and UID to the requester
  account, whose enrolled Roger identity and private runtime are inaccessible to
  the invoking agent. Only the callback account receives the exact narrow
  `NOPASSWD` proof rule.
- Enrollment and deployment remain explicit operator actions. Building or
  upgrading Roger must not silently register the requester, edit PAM/sudo/sshd,
  activate a deployment or delete local state.

### One-shot root proof

- The privileged PAM parent must validate the expected PAM service, effective
  root execution, configured invoking identity, `PAM_RUSER` and `PAM_TTY`; create
  a random request ID and a one-shot Unix socket beneath a fixed root-owned
  directory; and retain the authoritative expected context.
- The requester helper must always create a fresh sudo approval. It must not read
  the agent's Roger configuration, reuse or publish a cached certificate, accept
  a caller-selected destination, inherit OpenSSH configuration or expose the
  ephemeral leaf credential.
- Connect over IPv4 loopback to a dedicated callback account using a pinned host
  key and explicit OpenSSH options. The account must accept only its host-qualified
  Roger principal and certificate authentication, run one root-owned forced
  callback, and disable passwords, ordinary authorized keys, TTYs, forwarding,
  user rc files and all unrelated session capabilities.
- On the pinned macOS OpenSSH, establish and test that `ExposeAuthInfo` records the
  exact certificate used for authentication. The forced callback must strictly
  parse that bounded root/sshd-created record and derive the request ID only from
  the authenticated certificate key ID `roger:<requestId>`, never from a client
  command, argument, environment claim or standard input.
- The callback account may invoke only the root-owned proof helper with the exact
  reviewed sudoers command and no arguments. The proof helper must accept a
  strictly bounded request ID through its fixed input protocol, derive the socket
  path under the root-owned directory, connect once and complete a challenge. It
  must not accept an arbitrary path, execute another command, proxy data or open a
  shell.
- The PAM parent must require the matching unused request ID and challenge and
  verify the connected peer's effective UID is root with macOS peer credentials.
  A replayed certificate can address only its original request socket; success,
  denial, expiry, malformed input, disconnect, cancellation, signal or child
  failure must terminate the process group, remove credentials and socket state,
  and fail closed.

### PAM, sudo and recovery behavior

- Select a dedicated fail-closed PAM service for the configured agent through the
  pinned sudo's user-scoped `pam_service`, `pam_login_service` and
  `pam_askpass_service` settings. Its authentication stack must have no password,
  Touch ID, OpenDirectory or other successful fallback. Review and document the
  minimum account and session stack rather than assuming the stock sudo stack is
  safe to copy.
- Keep an independent administrator/recovery account on the stock password-backed
  sudo PAM policy. Stage, validate and deploy the module, helper, service accounts,
  CA/principal policy, forced command, proof rule, PAM service and agent sudoers
  rule in an order that never exposes a permissive intermediate state, with a
  tested console rollback path.
- Pin and document the intended sudo timestamp policy, including per-terminal
  behavior, timeout and retry count. Verify that noninteractive sudo cannot start
  a phone approval when no timestamp exists, while the callback's exact
  `NOPASSWD` proof remains noninteractive.
- Verify `sudo`, `sudo -i`, `sudo -A`, `sudo -S`, `sudo -v`, `sudo -n`, `sudo -k`
  and the no-terminal case on the pinned sudo/PAM versions. Disable any invocation
  mode that cannot be routed through the dedicated service without fallback or
  repeated approval prompts.

### Tests and enduring documentation

- Cover strict sudo-intent encoding and cross-operation rejection in Go and Swift;
  broker ownership, idempotency, expiry and immutable decisions; phone review and
  signing; fresh non-caching requester behavior; certificate/request binding; and
  bounded parsing of every local protocol.
- Cover privilege dropping, group removal, environment and descriptor sanitation,
  root-owned path checks, symlinks, socket peer credentials, request-ID and nonce
  replay, concurrent PAM attempts, process-group cancellation, signals, timeouts,
  denial, malformed authentication records and every cleanup/failure path.
- Add a disposable integration harness for the requester, sshd forced callback,
  authenticated certificate record and root-proof protocol using only synthetic
  identities. A reviewed prototype must also verify the PAM ABI, module loading,
  signing/library-validation behavior, `SSH_USER_AUTH` contents and sudo service
  routing on the pinned physical macOS host; software tests must not be reported as
  those observations.
- Run `scripts/ci-go.sh`, `scripts/ci-swift.sh` and `scripts/check-docs.py`, plus a
  maintained PAM/helper build and test entry point. Check the Claude and Codex
  Roger skills against any affected public CLI help or behavior.
- Update architecture, design, protocol, command, audit, testing, reset/removal and
  deployment documentation with the implemented boundaries, normal sliding sudo
  timestamp limitation, certificate replay analysis, installation order and
  recovery procedure. Keep machine-specific activation in the deployment project,
  not in Roger's source tree.
