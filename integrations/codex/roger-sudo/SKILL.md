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

When the host enables `noninteractive_auth` for the Roger account, a cold
`sudo -n <command>` can request phone approval and wait until the configured
approval deadline. Use it when the command must run without terminal input.
A warm timestamp can allow the command to run without another prompt. Use
`sudo -v` when you need to authenticate ahead of a command in the same terminal.
