# 0058 — Discover the default requester profile

**Found:** Review of the agent-facing SSH status example and default profile lookup
**Affects:** Requester CLI, profile setup, recovery, command reference, and agent guidance

## What happens

Requester examples explicitly select the existing default profile, making the
flag look mandatory. The CLI uses a fixed path regardless of the agent's XDG
configuration and has no home dot-directory fallback.

## What would close this

Check the XDG user configuration location first and the home dot-directory
profile second. Use an explicit `--config` directly. Cover selection and first
registration with synthetic profiles. Omit the flag from examples that use
default lookup.

## Outcome

The requester shares profile discovery across its commands. The
[requester setup guide](../docs/install/requester.md#requester-profile-lookup)
documents both paths and how to override them.
