---
name: roger-ssh
description: Discover Roger SSH destinations, refresh an initialized alias, and connect with OpenSSH.
---

# Use Roger SSH

Read the requester profile path and routing in the agent's instructions.
Run `roger --config "$HOME/.config/roger/roger.json" hosts list --json` and
select the exact host ID and login account. Use the configured source scope or
the administrator's explicit source scope. The administrator verifies the
host key and runs `ssh-config init` as the requester user before handing off the
alias. If the alias is missing or its trust settings need repair, report it to
the administrator.

For a one-shot command, use:

```sh
roger --config "$HOME/.config/roger/roger.json" ssh automation@ops-mac \
  --reason "Check the remote account" -- id -un
```

For a native OpenSSH login or file transfer, inspect the initialized alias.
Refresh when a new credential is needed:

```sh
roger --config "$HOME/.config/roger/roger.json" ssh-config status automation@ops-mac --json
roger --config "$HOME/.config/roger/roger.json" ssh-config refresh automation@ops-mac \
  --reason "Open a session for the requested work"
```

Status describes local credentials. A completed report can exit successfully
even when the credential is missing, expired, or invalid. For interactive
work, start the refresh in the persistent local terminal you plan to use for
SSH. Keep the original refresh process running while it waits for approval
and resume the same tool session if it yields. Once refresh reports `ready`,
set `configFile` and `alias` from its JSON output:

```sh
ssh -tt -F "$configFile" "$alias"
```

Use a persistent local terminal for an interactive remote shell. Run related
commands at the remote prompt and keep that shell open for any sudo work that
needs to reuse the remote terminal. Exit when the task is done. For a transfer,
use the same configuration and alias with the native tool, for example
`scp -F "$configFile" ./report.txt "${alias}:/tmp/"`.

Wait for an outstanding request without submitting a duplicate. If the
request is denied, expires, or fails, stop and report the outcome. Preserve
host-key checking and use the credentials selected by the configured route.
