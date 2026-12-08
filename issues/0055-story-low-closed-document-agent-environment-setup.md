# 0055 — Document agent environment setup

**Found:** Comparison of Roger's installation guide with downstream agent instructions
**Affects:** README, agent guidance, and example instruction files

## What happens

The agent guide summarizes the workflows without a copyable hierarchy of
routing and skill files or clear ownership for managed SSH alias setup.

## What would close this

Link generic, shared routing and skills from the README. Cover SSH, sudo, and
1Password, and describe operator alias setup and when to keep a terminal open.
Keep private deployment details out of the examples.

## Outcome

The [agent configuration guide](../docs/install/agent-guidance.md) links the
shared examples and documents the handoff. The project's development
instructions require maintenance alongside agent-facing changes.
