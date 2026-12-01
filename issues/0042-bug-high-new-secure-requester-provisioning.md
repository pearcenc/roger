# 0042 — Secure requester provisioning during host activation

**Found:** Integration review of pearcenc/dot-nix-darwin at `e78240dce10036e7c5259539b0f8fb82325a75a3`. [Reviewed implementation](https://github.com/pearcenc/dot-nix-darwin/blob/e78240dce10036e7c5259539b0f8fb82325a75a3/common/roger-agent-sudo.nix#L487-L529)

**Affects:** downstream identity creation and registration-profile updates

## What happens

Root creates and operates on named files under a directory the requester controls. The profile update repeats this on later activations. Preflight checks and atomic publication of the final identity do not protect earlier path-based operations.

## Why it matters

A compromised service account could redirect a privileged file operation. This is a source-review finding. No live compromise was observed.

## What would close this

Fix the downstream activation. Perform requester-owned profile work under the requester UID and publish protected files from root-controlled staging. Verify first enrollment, repeated activation, preservation of an existing identity and refusal of unsafe file types and ownership. Apply the same boundary to any first-party installer.
