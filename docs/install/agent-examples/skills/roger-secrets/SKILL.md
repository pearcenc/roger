---
name: roger-secrets
description: Release selected fields from a Roger-enrolled 1Password item to an approved consumer.
---

# Use Roger secrets

Select the configured Roger vault entry, item ID, exact item name, field ID
or unique label, and intended consumer before requesting release. Use the same
requester profile for discovery and release. If the agent's instructions name
a separate requester profile, add `--config FILE` to each `roger` command.
Run `roger secrets list --vault service-demo` with that profile only when
item discovery is necessary. Item metadata goes to the transcript, and listing
and release require separate phone approvals.

For example, the `service-demo` entry contains `example-item-id`, named
`Example service credential`. The `token` field goes to the intended command
in `SERVICE_TOKEN`. Replace the example metadata and consumer at setup:

```sh
roger secrets exec example-item-id \
  --vault service-demo --name "Example service credential" \
  --reason "Check service status" --env SERVICE_TOKEN=token -- service-cli status
```

If the consumer needs a credential file, use `--file SERVICE_TOKEN_FILE=token`
and have the consumer read the path from `SERVICE_TOKEN_FILE`. Keep values out
of arguments, logs, and transcripts. Run the intended consumer directly and
avoid shell tracing and output that might contain credentials. Wait on the
original invocation through approval and consumer exit. On denial, expiry,
or failure, stop and report the outcome without exposing values.
