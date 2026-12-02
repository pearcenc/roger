---
name: roger-secrets
description: Use when a task needs credentials or secrets from a Roger-enrolled 1Password vault, including phone-approved item discovery and secret release to a command.
---

Roger approval authenticates access; it does not authorize deployments, restarts,
configuration changes, or other effects beyond the user's request.

## Read the installed interface first

Do not construct commands from memory. Before the first Roger CLI operation in a
session:

1. Run `roger --version` and `roger --help`.
2. Run `roger <command> --help` for the command being considered. For secrets,
   also run `roger secrets --help` and
   `roger secrets <subcommand> --help`.
3. Treat that installed help as authoritative if it differs from this skill.
4. Use `--config <file>` when the intended requester profile is not the default.
   If more than one profile could apply, identify the intended one without
   printing private keys or credentials. Do not create, replace, or re-enroll an
   identity unless the user asks.

When the user requests enrollment, use `roger --config FILE register --broker HTTPS-ORIGIN --name NAME`. Have the operator compare the printed requester fingerprint with the proposal on the phone before approving. The separate `identity init` command creates a local key only.

Roger's documented top-level exit codes are: `0` success, `1`
usage/configuration, `2` denied, `3` expired, `4` result verification or
opening failure, and `5` broker/network failure. SSH and secret-exec commands
preserve the child command's exit status, so interpret the command and its output
together rather than treating every nonzero value as the same failure.

## 1Password secrets

Choose among the installed secret subcommands after reading their help:

- `roger secrets list` requests a fresh, phone-approved private metadata list.
  Use it only when item discovery is necessary because its names and categories
  enter the agent transcript.
- `roger secrets exec` requests one exact item and gives selected fields only
  to one child process. Prefer this for secret-consuming work.

For `secrets exec`, select the operator-provided vault entry ID, item ID, exact reviewed item
name, required field identifiers or unique labels, concrete reason, and consumer
command before requesting approval. Read `roger secrets exec --help`. Bind at
least one field with repeatable `--env VAR=FIELD` or `--file VAR=FIELD`, and
put `--` before the consumer command:

```text
roger [--config FILE] secrets exec ITEM-ID \
  --vault VAULT-ID \
  --name ITEM-NAME \
  --reason REASON \
  --env VARIABLE=FIELD \
  -- COMMAND ARG...
```

Each list and each exec needs its own phone approval. `--vault` selects the entry ID enrolled in Roger on the phone.

With `--file VARIABLE=FIELD`, the child reads a temporary file whose path is in `VARIABLE`. Use this binding when the consumer accepts a credential file or the
value may contain arbitrary bytes. Use `--env` only when the consumer expects
an environment variable. Never put a released value in command arguments.

Do not ask Roger, the child process, or another tool to print a released value.
Avoid shell tracing, environment dumps, credential diagnostics, verbose client
modes, tracked output files, and prompts that may reveal inputs. Roger's output
redaction is defense in depth, not permission for the child to print a value.

A denial, expiry, provider error, missing or ambiguous field, result-opening
failure, broker failure, or uncertain submission is a stopping condition. Do not
fall back to `op`, a local token, a plaintext credential file, or another
standing provider credential. After the child exits, report the operation's
outcome without secret material.
