# Give an agent access to Roger

System integrators own the skill files and routing instructions for their agents.
Document the command an agent should run for each configured host and account.
Phone approval authenticates access. The user's task determines which actions
the agent may take.

- **SSH.** Name the destinations that use ordinary SSH and those that require
  Roger, including the requester profile. Use `roger hosts list --json` for configured
  IDs, accounts and source scope.
  For Roger targets, a single remote command uses `roger ssh HOST -- COMMAND`.
  For tools such as `scp`, initialize the managed alias once, refresh it, and
  use the returned config file and alias after the refresh reports `ready`.
  For example, `scp -F "$configFile" ./artifact "${alias}:/destination/"`.
  Use `roger ssh-config status USER@HOST --json` to inspect local credentials
  and `roger ssh-config install` to enable ordinary `ssh ALIAS` for the profile.
  See [requester configuration](../reference/commands.md#requester-configuration-and-commands)
  and [native OpenSSH](ssh.md#use-native-openssh).
- **macOS sudo.** Name the invoking account on the target Mac so an agent can
  check it with `roger sudo status --json` there. Use `roger sudo doctor`
  for setup and authentication failures. Describe whether a cold `sudo -n` can send a
  phone request, how long approval can take and where timestamps are reusable.
  A privileged command over SSH may need separate login and sudo approvals.
  Wait for the original invocation and report a denial. See [sudo authentication](../design/sudo.md).
- **Secrets.** Identify the enrolled vault entry and intended consumer. List
  items only when discovery is needed. Release selected fields to the consumer
  with `roger secrets exec` using environment or file bindings, and keep values
  out of arguments and transcripts. See [1Password release](1password.md).
- **AWS.** Give the agent the accepted public profile file and expected account and role. Use `roger aws exec` to pass a short-lived session directly to the intended command. See [AWS setup](aws.md).

When upgrading a Home Manager configuration that imported `homeManagerModules.roger-skills`, remove that import and replace links into the old package’s `share/roger/skills` directory with your deployment’s instructions.
