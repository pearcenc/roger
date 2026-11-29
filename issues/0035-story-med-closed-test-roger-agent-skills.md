# 0035 — Test the Roger CLI skills with Claude Code and Codex

**Found:** Operator request to verify that agents can follow the shipped Roger skills
**Affects:** Both Roger skill sources, requester CLI workflows and testing guidance

## What happens

Roger ships reference skills for [Claude Code](../integrations/claude/roger/SKILL.md)
and [Codex](../integrations/codex/roger/SKILL.md). The examples can be checked
against CLI help, but that alone does not show whether an agent can select
the right command, gather inputs, and handle approval on its first attempt.

## Why it matters

Unclear or stale instructions can make an agent ask unnecessary questions,
submit duplicate approval requests, or choose an unintended access path.

## What would close this

- Give fresh Claude Code and Codex sessions their respective shipped skill,
  the built CLI and equivalent task prompts. Supply the intended test profile
  and task inputs without coaching on Roger command syntax. Use synthetic
  hosts, approval outcomes and vault data.
- Exercise a read-only SSH command, a pending approval that later succeeds, a
  denied or expired approval, and a secret-consuming command that confirms
  success without printing the value. Check that each agent consults CLI help,
  chooses the correct target or vault and scope, waits without submitting
  duplicate requests, and reports a failed approval without falling back to
  another access path.
- Record first-attempt success, unnecessary questions, incorrect or repeated
  commands, and any operator intervention required. Fix guidance gaps in
  both files and rerun the affected tasks in fresh sessions. Keep secrets and
  raw transcripts out of the repository.
- Keep a short repeatable procedure in the [testing guide](../docs/testing/README.md).
  Compare both skills' examples and described behavior with current CLI help.
  Include the native SSH init and credential refresh workflow when #0033 and
  #0034 ship. CLI changes update affected instructions in both skills in the
  same change, as required by [AGENTS.md](../AGENTS.md).

## Outcome

Fresh Claude Code and Codex sessions completed all four fixture cases with
the built CLI and stock OpenSSH. Each submitted two approved SSH requests,
stopped on one denial, and gave one synthetic secret to the consumer
without disclosing the value. Neither needed operator input or duplicated
an approval. Claude's restricted tool permissions rejected some compound
shell calls, and it recovered with separate calls. Both skills now explain
how to wait for the original approval command and when a native SSH failure
calls for refresh. Fresh reruns verified both changes. The repeat procedure
is in the [testing guide](../docs/testing/README.md#agent-skill-trials).
