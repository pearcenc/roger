# Configure agents to use Roger

The system administrator owns the agents’ routing instructions and skills.
Enroll the [requester](requester.md) and verify each enabled workflow
with the intended account before handing it to an agent. Follow the
[SSH](ssh.md), [sudo](sudo.md), and [1Password](1password.md) setup guides.
Phone approval authenticates access. The user's request determines what the
agent may do with it.

## Copy the instruction files

Use the same routing text and skills for Codex and Claude. Merge the example
[`AGENTS.md`](agent-examples/AGENTS.md) into the instruction file your client
already loads (`AGENTS.md` or `CLAUDE.md`). Copy the three skill files into
`~/.config/roger-agent/skills/` under the account running the client. The
routing text explicitly tells the agent which file to read for each task.
If you use a different installation path, update the references in the routing
text.

- [`AGENTS.md`](agent-examples/AGENTS.md) gives the default profile and routes tasks.
- [`skills/roger-ssh/SKILL.md`](agent-examples/skills/roger-ssh/SKILL.md) covers host discovery, refresh, and native OpenSSH.
- [`skills/roger-sudo/SKILL.md`](agent-examples/skills/roger-sudo/SKILL.md) covers account discovery, approval, and terminal reuse.
- [`skills/roger-secrets/SKILL.md`](agent-examples/skills/roger-secrets/SKILL.md) covers 1Password discovery and binding fields to a consumer.

The examples use the agent account's [default profile lookup](requester.md#requester-profile-lookup).
Run enrollment and alias setup with the same `HOME` and `XDG_CONFIG_HOME` as
the agent. For a separate profile, document its path in the agent's instructions
and pass `--config FILE` on every command that uses it,
including SSH alias setup. Replace the example SSH host IDs and accounts, sudo
policy, and the vault entry, item, field, and consumer for each enabled secret
workflow. Give agents the expected source scope for Roger SSH
if it needs to be supplied explicitly. Remove routes for workflows you haven't
enabled. Keep requester identities and secret values out of the instructions.

## Prepare SSH aliases before handoff

The administrator configures each target and verifies its host key through a
trusted channel. Running as the requester OS user with its enrolled profile,
the administrator initializes each managed alias once. For example:

```sh
roger ssh-config init automation@ops-mac
```

Init uses local configuration and needs no phone approval. The agent can
inspect and refresh the initialized alias during a task. If setup is missing
or the target or pinned key has changed, the agent asks the administrator to
resolve it.

The explicit `ssh -F CONFIG_FILE ALIAS` workflow works without installing an
Include. To enable plain `ssh ALIAS`, the administrator can use
`roger ssh-config install` for writable user configuration or
`roger ssh-config install --print-include` for declarative or read-only
configuration. Use the same requester profile as for alias initialization.
See the [managed alias reference](../reference/commands.md#using-a-managed-openssh-alias)
for OpenSSH requirements and how to isolate the existing settings.

## Choose when to keep a terminal open

- For a one-shot remote command, `roger ssh HOST -- COMMAND` can wait and exit
  in a single invocation. For native OpenSSH, keep the original
  `roger ssh-config refresh` process alive through phone approval. If the
  shell tool returns a session handle while the process is waiting, resume
  that session.
- For an interactive remote shell or sudo work that needs terminal reuse,
  use a persistent local terminal for the refresh and open a remote PTY with
  `ssh -tt -F CONFIG_FILE ALIAS`. Run the commands at that remote shell prompt
  and close it when the work is done. For local per-terminal sudo timestamps,
  keep the same local terminal across sudo calls. Opening another terminal or
  SSH connection can lose timestamp reuse.
- Keep a pending sudo or secret-release process alive until it returns. SSH
  login and sudo authentication can require separate phone approvals. On
  denial or expiry, report the outcome and stop the workflow.

## Test the handoff

Start fresh sessions with the deployed instructions. Use the
[synthetic agent test procedure](../testing/README.md#testing-downstream-agent-guidance)
with a copy of the instructions adapted to the fixture's profiles, hosts, and
vault. Check routing, approval waits, denial, and secret binding. Verify the
Mac's sudo policy and timestamp behavior separately with the
[cold approval checks](sudo.md#verify-a-cold-approval).

If you also enable [experimental AWS access](aws.md), supply its accepted
public profile file and the expected account and role. Use `roger aws exec`
to give the intended command a short-lived session.

When upgrading a Home Manager configuration that imported
`homeManagerModules.roger-skills`, remove that import and replace links into
the old package’s `share/roger/skills` directory with your deployment’s
instructions.
