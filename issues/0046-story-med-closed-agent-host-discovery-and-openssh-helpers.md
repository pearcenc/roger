# 0046 — Help agents discover Roger hosts and use ordinary OpenSSH

**Found:** Operator discussion of dynamic host discovery and native SSH use.
**Affects:** Requester CLI, requester configuration, OpenSSH integration, integrator documentation.

## What happens

Roger already supports `ssh-config init` and `ssh-config refresh`, but an agent
must inspect `sshTargets` and generated files to discover hosts, select an
account, and determine whether native SSH credentials are ready. Using plain
`ssh ALIAS` also requires arranging an Include in the user's SSH configuration.
There is no maintained CLI workflow for this discovery and setup.

## Why it matters

Agents should discover explicitly configured Roger targets and use ordinary
`ssh`, `scp`, and `rsync` after phone approval. Hosts should be addable through
user-owned runtime configuration without a Nix rebuild or switch. Nix-installed
global instructions can point to stable helper commands instead of duplicating
a host inventory or requiring agents to parse private configuration.

## What would close this

Provide the following commands, or equivalent interfaces documented together:

- `roger hosts list --json`: list targets from the selected requester profile,
  configured/default accounts and source scope, and initialized OpenSSH aliases
  and config paths where available. Distinguish configuration from evidence that
  a login will succeed. This is local discovery and must not request approval.
- `roger hosts add ...`: add a target using an operator-verified host public key,
  address, account and explicit source defaults as needed; initialize the native
  alias or clearly identify the next setup step. Preserve unrelated settings,
  validate before writing, and handle duplicate targets and conflicting updates
  explicitly. Do not silently replace host trust or learn a trusted key from an
  unverified connection. Runtime additions require no Nix switch.
- `roger ssh-config status [USER@]HOST --json`: report whether native credentials
  are missing, expired, invalid, or usable, with alias, config path, expiry when
  available, and an actionable next step such as init or refresh. Define stable
  machine-readable states and exit statuses. Check the actual credential files
  and their binding to the selected target/account; do not report ready from
  cached metadata alone. Explain that local readiness does not establish remote
  reachability or current revocation state.
- `roger ssh-config install`: perform explicit, idempotent one-time setup of a
  stable Include in the user's SSH configuration so initialized aliases work
  with plain `ssh ALIAS`. Preserve existing entries, handle an existing Nix-managed
  or read-only config by providing a declarative Include alternative, and place
  the Include so the intended Roger identity and pinned host trust remain effective
  under OpenSSH's configuration precedence. New targets should not need repeated
  edits to the top-level config.

Discovery and status output must expose only the public metadata needed for the
task, never private keys, certificate contents, bearer tokens, or provider secrets.
Honor `--config` consistently and keep profiles and accounts isolated. Do not
classify an arbitrary host as Roger-managed merely because it runs Roger sudo;
a host can use Tailscale SSH or another independently configured SSH path.

Document and exercise this workflow with synthetic hosts:

```text
roger hosts list --json
roger ssh-config status USER@HOST --json
roger ssh-config refresh USER@HOST --reason "Check service health"
ssh ALIAS
```

Wait for a successful refresh result before native SSH. Preserve phone approval,
source restrictions, credential expiry, and pinned host verification; denial or
refresh failure must not cause an agent to switch credentials silently. An existing
native certificate retains only its original signed login window, and established
SSH sessions may outlive that window.

Add meaningful tests for profile isolation, add/update conflicts, credential state
transitions, repeated Include installation and OpenSSH precedence. Update CLI
help and the command reference to show integrators how to discover a target,
request approval and hand off to native SSH. Deployment-specific host inventories
belong in the integrating project's guidance.

## Outcome

Implemented profile-scoped host discovery, runtime target addition, offline credential inspection and native OpenSSH Include installation. Synthetic tests cover conflicts, credential states, multiple accounts and profiles, OpenSSH precedence and a disposable SSH login through the installed config.
