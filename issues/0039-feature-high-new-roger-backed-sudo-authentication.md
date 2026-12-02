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
  Roger verified or approved the final command. Explain that unrestricted sudo
  permits root actions whose effects can persist after the timestamp expires.
- The phone derives a reserved principal such as `<host-id>:sudo-auth:<callback-account>`
  only from a verified, biometrically approved sudo intent. Ordinary SSH issuance
  derives `<host-id>:<account>` from fields that exclude colons. The callback
  account admits only the sudo principal, and ordinary login accounts must reject it.
- Bind the issued certificate to the complete review. Specify a sudo-specific
  signed key ID containing the PAM request ID and a digest of the canonical sudo
  intent. The broker and requester verify the sudo certificate against that
  intent. Keep the existing SSH principal and key-ID rules strict in their own
  signing and verification paths. Include a negative test with a valid ordinary
  SSH certificate for the same host, callback account, leaf and request ID.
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
- The PAM module must spawn the validated sibling supervisor from the same
  package using Darwin's `POSIX_SPAWN_CLOEXEC_DEFAULT`, absolute root-owned
  paths, a minimal explicit environment and standard descriptors redirected
  to `/dev/null`.
  The privileged supervisor owns the attempt and launches the requester with
  dropped credentials. The supervisor and requester run outside sudo's PAM
  process, and the executable paths are bound to the installed bundle.
- Use distinct locked service accounts for the requester and SSH callback. The
  PAM child permanently drops supplementary groups, GID and UID to the requester
  account, whose enrolled Roger identity and private runtime are inaccessible to
  the invoking agent. Only the callback account receives the exact narrow
  `NOPASSWD` proof rule.
- Enrollment and deployment remain explicit operator actions. Building or
  upgrading Roger must not silently register the requester, edit PAM/sudo/sshd,
  activate a deployment or delete local state.

### One-shot root proof

- At authentication time, require the configured PAM service and root execution.
  Resolve both `PAM_USER` (authentication subject) and `PAM_RUSER` (invoker)
  to the configured agent UID. A missing or mismatched identity, including a
  sudoers setting that changes the authentication subject, fails before submission.
  Capture the terminal from `PAM_TTY` when present. Represent an absent terminal
  explicitly in the signed context and phone review.
- The PAM parent creates a random request ID and a one-shot socket under a fixed
  root-owned directory. It retains the attempt context and enforces the request
  lifetime with a monotonic deadline that also bounds the callback exchange.
  The parent and its requester child exchange setup data over a private inherited
  channel. Before submission, pin the expected intent digest using the parent's
  local context, deployment policy and the fresh public leaf from that child.
- The requester helper must always create a fresh sudo approval. It must not read
  the agent's Roger configuration, reuse or publish a cached certificate, accept
  a caller-selected destination, inherit OpenSSH configuration or expose the
  ephemeral leaf credential.
- Connect over IPv4 loopback to a dedicated callback account using a pinned host
  key and explicit OpenSSH options. The account must accept only its host-qualified
  Roger principal and certificate authentication, run one root-owned forced
  callback, and disable passwords, ordinary authorized keys, TTYs, forwarding,
  user rc files and all unrelated session capabilities.
- On the pinned macOS OpenSSH, verify that `ExposeAuthInfo` supplies the public
  certificate used for the login. The forced callback reads the bounded record
  as its own UID and passes the certificate bytes to the proof helper. Treat the
  record, its path and everything supplied by the callback UID as untrusted.
- The callback account may invoke only the root-owned proof helper with the exact
  reviewed sudoers command and no arguments. The proof helper must accept a
  bounded certificate through its fixed input protocol. It verifies the phone
  signature against the independently pinned, root-owned CA, the reserved local
  principal, certificate validity, loopback scope and strict sudo certificate
  shape. Only then may it derive the socket name from the signed request ID and
  return the verified intent digest in the one-shot challenge exchange. It
  must not accept an arbitrary path, execute another command, proxy data or open a
  shell.
- The parent checks root peer credentials, the challenge, request ID and locally
  pinned digest. It acknowledges receipt so the callback and SSH client can exit.
  Return `PAM_SUCCESS` exactly once, after both a matching proof and successful
  completion of the parent's own requester/SSH child, while the attempt is live.
  An invalid proof, failed child, denial, cancellation or deadline closes the
  attempt with an authentication error. Terminal states reject late or duplicate
  proofs. On every exit close the socket and remove transient state. Terminate
  and reap outstanding helper processes on failure.
- Exercise a fabricated callback record, a valid certificate substituted from a
  concurrent attempt, and correct proof racing cancellation, expiry or child
  failure. With two pending attempts and one approval, only the matching live
  attempt may succeed. Callback-UID input and a root socket peer alone must
  never suffice.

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
  behavior, timeout and retry count. With `noninteractive_auth` scoped to the
  agent, verify that cold `sudo -n` sends exactly one phone request, waits for
  approval without terminal input, and fails on denial or expiry. Verify that
  the callback's exact `NOPASSWD` proof runs without a phone request.
- Verify `sudo`, `sudo -i`, `sudo -A`, `sudo -S`, `sudo -v`, `sudo -n`, `sudo -k`
  and the no-terminal case on the pinned sudo/PAM versions. Disable any invocation
  mode that cannot be routed through the dedicated service without fallback or
  repeated approval prompts.
- On the pinned host, first use or cold `sudo -v` must require one phone approval.
  Within the configured five-minute sliding window, permitted commands on that
  terminal reuse and refresh the timestamp. A second terminal requires its own
  approval. Both `sudo -k` and inactivity expiry must cause the next permitted
  interactive command to request fresh approval. Verify sudo's parent-process
  timestamp scope without a terminal, including isolation between parents.
- With a warm timestamp, verify that sudoers still rejects a disallowed command
  under a restricted test rule. With Roger unavailable, verify that a cold agent
  request fails and the independent administrator can still use recovery sudo.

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
  identities. A physical iPhone approved a synthetic request over the test
  broker, and Docker OpenSSH returned the issued certificate from its forced
  callback. A reviewed prototype must also verify the PAM ABI, module loading,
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

## Downstream review evidence

At pearcenc/dot-nix-darwin revision `e78240dce10036e7c5259539b0f8fb82325a75a3`, the agent receives unrestricted sudo after authentication. The five-minute per-terminal timestamp slides with activity, and a privileged process can outlive it. The phone review should make unrestricted host access prominent when its scope can be established from trustworthy policy. When scope is unknown, explain that host sudoers determines command authority. [Reviewed sudoers policy](https://github.com/pearcenc/dot-nix-darwin/blob/e78240dce10036e7c5259539b0f8fb82325a75a3/common/roger-agent-sudo.nix#L218-L234)

The 14 downstream integration tests passed during the review. They cover declared configuration and wrapper behavior. Live denial, expiry, cross-terminal isolation, cold and warm sudo, and independent administrator recovery still require host observations. [Downstream verification procedure](https://github.com/pearcenc/dot-nix-darwin/blob/e78240dce10036e7c5259539b0f8fb82325a75a3/docs/roger-agent-sudo.md#deployment-verification)
