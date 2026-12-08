---
name: roger-sudo
description: Check Roger sudo routing and run an authorized privileged command on a configured Mac.
---

# Use Roger sudo

The example policy applies to `automation` on `ops-mac`. It allows cold
`sudo -n` approval, waits up to 90 seconds, and uses a three-minute sliding
per-terminal timestamp. Substitute the administrator's actual policy.

On the Mac and as the account that will run the command, check `id -un` and
`roger sudo status --json`. Check the reported account, routing state and
`noninteractiveAuth` before choosing the invocation. Use `roger sudo doctor`
to investigate configuration problems. For unclear routing, ask the
administrator. A successful diagnostic exit status means the report completed.

For an already authorized command allowed by sudoers, run
`sudo -n COMMAND ARGUMENTS` once if noninteractive authentication is configured.
A cold call can send a phone request, so avoid using sudo itself to probe
whether authentication is warm. Allow the configured wait time and keep the
original process alive until it returns.

Over SSH, request a remote PTY and run related sudo commands at the same
remote shell prompt. For local commands, use the same persistent local
terminal when reusing a timestamp. Use `sudo -v` only for intentional
preauthentication in that terminal. The SSH login and sudo may prompt
separately. If approval is denied, expires, or fails, stop and report the
result. Recovery access is for the administrator.
