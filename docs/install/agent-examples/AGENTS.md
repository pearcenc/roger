# Roger access

Use `roger` with the default requester profile for SSH and 1Password. Roger
looks under `$XDG_CONFIG_HOME/roger/` (normally `~/.config/roger/`) and then
under `~/.roger/`.
Use the installed CLI's version and command help if you need to confirm syntax.

- **SSH.** Use ordinary SSH for `build.example`. For `automation@ops-mac`,
  use Roger. Before choosing a route for a destination that may use Roger,
  read `~/.config/roger-agent/skills/roger-ssh/SKILL.md` and check the profile's
  host inventory. Ask for clarification if the destination or account is
  ambiguous.
- **macOS sudo.** For elevation as `automation` on `ops-mac`, read
  `~/.config/roger-agent/skills/roger-sudo/SKILL.md`. Check the account and
  sudo route on the Mac where the command will run. SSH transport and sudo
  authentication are separate choices.
- **1Password.** Before using the `service-demo` vault entry, read
  `~/.config/roger-agent/skills/roger-secrets/SKILL.md`. Match the requested
  credential to the documented item, field, and consumer before requesting it.

Apply this routing even when the task does not mention Roger. Phone approval
authenticates access. Use it only for actions within the user's request.
Enrollment, host and key changes, alias initialization, and SSH config
installation belong to the administrator. On denial, expiry, or access
failure, stop the workflow and report the outcome. Keep credentials out of
the transcript and avoid falling back to another credential path.
