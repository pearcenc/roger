# 0044 — Diagnose the effective macOS sudo configuration

**Found:** Integration review of pearcenc/dot-nix-darwin at `e78240dce10036e7c5259539b0f8fb82325a75a3`. [Reviewed implementation](https://github.com/pearcenc/dot-nix-darwin/blob/e78240dce10036e7c5259539b0f8fb82325a75a3/common/roger-agent-sudo.nix#L559-L589)

**Affects:** requester CLI (`roger sudo status --json`, `roger sudo doctor`), macOS sudo integration, and integrator documentation

## What happens

Activation checks sudoers syntax, sshd syntax and the helper version. Those checks can all succeed with a callback login shell that prevents the forced command from running.
Agents also lack a simple way to discover whether the current account uses
Roger PAM, distinguish missing setup from failed authentication, and choose
the normal sudo invocation without trying several commands that create
overlapping approvals.

## Why it matters

Diagnosing a failed phone-approved sudo attempt currently requires reconciling several independently configured macOS services.

## What would close this

### Read-only discovery and diagnosis

- Add `roger sudo status --json` for agent discovery. Report the current account,
  whether its effective sudo policy routes to Roger, the detected PAM/helper
  installation and callback listener configuration, and actionable setup problems.
  Define stable machine-readable states and exit statuses. Distinguish a normal
  password/Touch ID account from a Roger account with broken configuration.
- Add `roger sudo doctor` for readable diagnosis. Report bundle trust and pairing,
  service-account IDs and shells, requester identity permissions, effective listener
  restrictions, launchd state, agent PAM routing, and effective noninteractive
  authentication policy. Check enrollment and broker connectivity where they can
  be established without approval; otherwise report them as unknown or unverified.
  Identify missing enrollment, unreachable broker, listener failure, mismatched
  helper, incorrect sudoers policy, and a callback shell that cannot run the proof.
- Neither command may request phone approval, prompt for a password, create or
  refresh sudo timestamps, enroll a requester, or change host state. Checks that
  require administrator access must be clearly marked unavailable, with an explicit
  operator diagnostic step where useful; do not silently elevate to inspect them.
- Distinguish configuration checks, local observations, network checks, and a live
  approved end-to-end sudo operation. Lack of inspection permission must not be
  reported as proof of misconfiguration. Never print private keys, certificates,
  bearer tokens, or other credentials.

### Simplified agent workflow

Update the command reference and integrator guidance to cover the following behavior.

1. Use status to determine whether Roger applies to the current account. Consult
   doctor when configuration is missing or a Roger-backed sudo attempt fails.
2. For an already authorized command on a correctly configured Roger account with
   noninteractive authentication enabled, run `sudo -n COMMAND` directly and wait
   for that original invocation. A cold invocation can request phone approval
   without terminal input; `-n` does not guarantee immediate failure under this
   policy. Approval wait is bounded by the configured Roger timeout.
3. Avoid speculative sequences of sudo probes, duplicate submissions, or parallel
   approval attempts. Do not retry a denied or expired operation automatically,
   or silently switch to another authentication path after Roger fails.
4. Use `sudo -v` only when preauthentication is needed, and run it and the command
   in the same terminal context. Timestamp reuse depends on effective sudo policy;
   under the per-terminal policy, a status check or approval in one tool terminal
   cannot promise that a later tool call in another terminal is authenticated.
5. Keep ordinary sudo responsible for command execution and timestamp handling;
   this issue does not require a separate `roger sudo run` execution wrapper.
   Phone approval authenticates access, without authorizing additional effects
   beyond the user's task.

Cover a valid installation, ordinary recovery account, misconfigured callback
shell, missing identity/enrollment evidence, listener failure, helper mismatch,
and restricted diagnostic permissions with synthetic fixtures. Verify status and
doctor do not invoke authentication or mutate state. Document separate live
checks for cold approval, warm timestamp reuse, denial, expiry, and a different
terminal; source tests do not establish that those deployment checks passed.

## Outcome

Implemented read-only sudo status and doctor reports, including explicit unknown states for restricted evidence. Synthetic fixtures cover policy, bundle pairing, callback shells, identity permissions, listener restrictions and signed enrollment lookup. Physical-host acceptance remains tracked in #0039.
