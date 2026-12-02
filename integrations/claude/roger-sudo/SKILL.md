---
name: roger-sudo
description: Use before sudo or root commands on a macOS account configured for Roger phone approval, including sudo authentication failures and per-terminal credential reuse.
---

Roger approval authenticates access; it does not authorize deployments, restarts,
configuration changes, or other effects beyond the user's request.

Confirm the current account uses Roger PAM before applying this workflow. Other
accounts on the same Mac may use ordinary password or Touch ID authentication.

## macOS sudo

On a Mac configured for Roger-backed sudo, run `sudo <command>` in a terminal
as the configured account. Sudoers determines which commands the account may
run. When authentication is needed, PAM requests phone approval for the host,
invoking account and terminal. Wait for the original command to finish. A valid
sudo timestamp in that terminal can allow another command without a new prompt.
If authentication fails or the operator denies the request, stop and report it.

Use `sudo -v` only when you need to authenticate ahead of a command. Use
`sudo -n <command>` when the command must fail immediately if authentication
is needed. With the documented per-terminal policy, a script relying on
preauthentication must run both steps in the same terminal.
