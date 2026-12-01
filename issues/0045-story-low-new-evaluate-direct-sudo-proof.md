# 0045 — Evaluate direct phone proof for macOS sudo

**Found:** Integration review of pearcenc/dot-nix-darwin at `e78240dce10036e7c5259539b0f8fb82325a75a3`. [Reviewed implementation](https://github.com/pearcenc/dot-nix-darwin/blob/e78240dce10036e7c5259539b0f8fb82325a75a3/common/roger-agent-sudo.nix#L236-L268)

**Affects:** optional sudo protocol design investigation

## What happens

The current proof path requires a callback identity, a pinned SSH host key, a dedicated listener, a fixed-action shell, a launchd job and a narrow callback sudo exception. The supervisor already knows the pending attempt and pins its intent and ephemeral public key.

## Why it matters

A direct proof could remove several privileged configuration steps. Removing SSH also removes the proof of leaf-key possession that SSH currently supplies.

## What would close this

Record a design decision comparing the current flow with direct verification by the supervisor. Account for authenticated phone decisions, fresh attempt binding, possession of the ephemeral private key, concurrent requests, cancellation, expiry and replay. Identify what the broker and local requester can forge under each design. Retaining the current protocol is a valid outcome.
