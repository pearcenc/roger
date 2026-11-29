# 0033 — Initialize a native OpenSSH alias per host and account

**Found:** Requester tooling discussion about using Roger with tools that invoke OpenSSH
**Affects:** Requester CLI, local profile, OpenSSH config, SSH design and command reference

## What happens

The requester can configure a target for `roger ssh` or export a key and
certificate with `roger cert`. A tool that invokes OpenSSH itself needs its
own destination, host trust, and credential configuration. Roger has no init
command for setting that up once.

## Why it matters

A stable SSH alias gives tools a native destination they can keep using across
phone approvals. Roger can manage the alias and credential location locally
without requiring a background process.

## What would close this

- Add a requester CLI init command under `roger ssh-config init HOST`. Resolve
  the target and login account using the selected profile and SSH account
  precedence, with an explicit account override. Give each profile, host ID,
  and account combination its own alias and stable credential location.
- Write a Roger-managed OpenSSH config entry and make it available through an
  explicit, idempotent setup action. Preserve user-owned config and includes.
  Refuse ambiguous alias collisions and verify repeated init for the same
  target does not create duplicate entries. Init works locally without
  requesting approval or issuing a credential.
- Use the target address, port, and account with strict host-key checking
  against the operator-verified key under Roger's host ID. Refuse missing
  trust inputs. Restrict the alias to the managed certificate identity and
  disable connection sharing.
- Verify the effective configuration with stock `ssh -G`, including separate
  accounts on one host, distinct requester profiles, and existing SSH config.
  Update the [SSH design](../docs/design/ssh.md) and
  [command reference](../docs/reference/commands.md#requester-configuration-and-commands)
  alongside the init command. Describe credential refresh in #0034.

## Outcome

`roger ssh-config init` returns a stable alias and dedicated OpenSSH config
for the selected profile, host, and account. Temporary configs verified
idempotence, isolation from existing SSH config, rejection of ambiguous
managed files, and effective settings under stock `ssh -G`.
