# 0044 — Diagnose the effective macOS sudo configuration

**Found:** Integration review of pearcenc/dot-nix-darwin at `e78240dce10036e7c5259539b0f8fb82325a75a3`. [Reviewed implementation](https://github.com/pearcenc/dot-nix-darwin/blob/e78240dce10036e7c5259539b0f8fb82325a75a3/common/roger-agent-sudo.nix#L559-L589)

**Affects:** a proposed read-only `roger sudo doctor` command

## What happens

Activation checks sudoers syntax, sshd syntax and the helper version. Those checks can all succeed with a callback login shell that prevents the forced command from running.

## Why it matters

Diagnosing a failed phone-approved sudo attempt currently requires reconciling several independently configured macOS services.

## What would close this

Report bundle trust and pairing, service-account IDs and shells, identity permissions, effective listener restrictions, launchd state and agent PAM routing. Distinguish configuration checks from a live approval. Cover a misconfigured callback shell and a valid installation. Diagnostics must avoid exposing credentials or changing host state.
