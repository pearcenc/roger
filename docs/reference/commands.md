# Broker and requester reference

## Broker configuration

Run the broker on loopback behind an operator-provided HTTPS endpoint. The
broker config is an owner-only JSON file.

```json
{
  "brokerId": "roger",
  "advertisedOrigin": "https://roger-broker.example-tailnet.ts.net",
  "listen": "127.0.0.1:8443",
  "stateDir": "/var/lib/roger",
  "limits": {"pendingPerRequester": 5, "pendingTotal": 100, "createPerMinute": 6},
  "apns": {"enabled": false},
  "log": {"level": "info"}
}
```

An enabled APNs block also includes `teamId`, `keyId`, and absolute `keyFile`.
Use `roger-broker config validate --config FILE`, `roger-broker serve --config FILE`, or
`roger-broker phone list --config FILE`. `GET /healthz` reports liveness.

| ID | Contract |
| --- | --- |
| BRK-001 | All Go code lives in one module at the repository root and builds two binaries, `roger-broker` and `roger`, for macOS and Linux without cgo. Shared implementation lives under `internal/`. `roger-broker` MUST NOT import `internal/sealed`: it has no code that can open a sealed result. No Go package imports a 1Password SDK, runs `op`, or holds a 1Password credential. Dependencies are limited to the standard library, which supplies HPKE as `crypto/hpke`, `golang.org/x/crypto`, `golang.org/x/sync`, a pure-Go SQLite driver, and Cobra v1.10.2 with pflag v1.0.9 and Windows-only mousetrap v1.1.0. Cobra supplies one command tree, scoped/interspersed flags, help, suggestions and static shell completion for both binaries; no Viper or cobra/doc is imported. Cobra and mousetrap use Apache-2.0; pflag uses BSD-3-Clause. The pinned libraries were reviewed for parsing/error behavior and dependencies; any further addition needs a recorded reason. |
| BRK-002 | Decode one owner-only configuration strictly. Reject unknown, duplicate or invalid members before serving. |
| BRK-003 | The broker serves plain HTTP on a loopback address and refuses to start with any other `listen` address. It has no flag that lifts this. It does not terminate TLS, obtain certificates, or hold TLS keys. The operator supplies HTTPS in front of it on the same host. The [broker setup guide](../install/broker.md#choose-the-broker-address) recommends Tailscale Serve or a tsnsrv sidecar forwarding to the loopback listener. |
| BRK-004 | The broker ignores `X-Forwarded-For`, `Forwarded`, and every other proxy identity header. It records no caller address and shows none to the phone: behind the proxy every peer is the loopback address. |
| BRK-005 | The broker runs under a dedicated service account, separate from every agent. At startup it sets a `0077` umask, creates its state directory as `0700` and files as `0600`, and refuses to start if its configuration, private files, state directory, or database are readable or writable by group or other, or if its executable or configuration is writable by another non-root user. |
| BRK-026 | The broker reads the APNs key once at startup from a private file. It never writes it to logs, audit events, the database, or error messages. The broker holds no 1Password credential and has no configuration for one (SEC-001). |
| BRK-006 | SQLite runs in WAL mode with foreign keys, a busy timeout, one immediate writer connection and a separate reader pool. Schema 8 starts on empty state and refuses incompatible existing schemas. Resets are operator-initiated. |
| BRK-007 | The only files the broker writes outside the database are saved phone CA public keys. Each is written to a temporary file in the same directory, synced, renamed into place, and followed by a directory sync. An existing saved phone key file is never overwritten with different content. |
| BRK-008 | Signed HTTP authentication identifies the paired phone or requester. Registration routes authenticate the supplied public key. Pending and denied requesters can only read their own enrollment. |
| BRK-009 | Access routes require an approved requester or the paired phone as appropriate. Only the originating requester can retrieve a result. The phone authorizes each operation. External systems enforce access to their resources. |
| BRK-010 | Read one broker configuration and emit its SHA-256 configDigest on startup. |
| BRK-011 | The first valid phone registration wins on empty state and permanently closes pairing. The limit survives restart. |
| BRK-012 | Persist the transport public key and CA fingerprint. Save the CA public key in phone-ca under the base64url form of its fingerprint. The operator compares it with the phone before installing it on a host. |
| BRK-013 | The paired phone receives queued work. Phone loss requires retiring the installation and fresh setup. |
| BRK-014 | Select the schema by operation and verify the signed intent. Enforce active enrollment and time, queue and body limits. Store the exact body and schedule a push after commit. |
| BRK-015 | State transitions use a single `UPDATE … WHERE state = ?` compare-and-set and treat zero affected rows as a lost race. A sweeper moves requests past their deadline to `expired`; handlers also apply expiry lazily on read so that a late sweeper cannot extend a deadline. |
| BRK-016 | Verify the fixed certificate shape, signature, paired CA, requested leaf, request ID, duration and expiry before storing an SSH result. |
| BRK-028 | On an approval upload for a secret request the broker checks the body under PRO-051 and nothing more: it cannot open a sealed result and does not try. It stores the sealed bytes, their SHA-256, and the transition to `released` in one transaction, with idempotency under PRO-029 over that digest. After commit, it attempts to emit `secret.result.stored` with the digest before writing the response (AUD-007). An upload that fails PRO-051, such as a `certificate` for a secret request, a `sealedResult` for a certificate request, both members, or a sealed result outside the size bounds, is rejected, audited as `request.result.invalid`, and leaves the request `pending`. The sweeper deletes a sealed result's bytes when the request's `expiresAt` passes and keeps the digest; handlers apply the same rule lazily on read. Sealed results appear in no log, audit event, or error message. |
| BRK-027 | On a denial upload the broker validates the denial code and the optional note under PRO-048, and stores the code, the note, and the transition to `denied` in one transaction before it answers `200`. Idempotency follows PRO-029 over the code and the exact note. After commit it emits `request.denied` with the denial code and without the note. The note is returned only to the owning requester, through `GET /v2/requests/{id}` and its long poll. The broker adds no route, state, or lifecycle for it. |
| BRK-017 | Long polls use notifications as hints and reread storage on wake. Recheck active requester ownership before responding. Repeated authorized retrieval of sealed bytes works until the request deadline. |
| BRK-018 | The broker has no code path that generates, imports, or uses an SSH CA private key of any kind, and it never receives a requester's ephemeral private key, whether a leaf key or the private half of a recipient key. A certificate request whose `publicKey` member is not a bare `ssh-ed25519` public key is rejected. |
| BRK-019 | The broker enforces the per-requester pending bound, the total pending bound, and the per-requester creation rate from configuration, answering `rate_limited`. It collapses pushes so that one phone receives at most one push per 5 seconds. It offers no bulk-approval facility. |
| BRK-020 | When APNs is enabled the broker sends the payload of PRO-042 over HTTP/2 to the APNs host matching the token's environment, with push type `alert`, the token's topic, an expiration equal to the request deadline, and a collapse identifier. It authenticates with an ES256 provider token built from the operator's own team ID, key ID, and key file, reused for at least 20 and at most 50 minutes. It marks a token invalid on `BadDeviceToken` or `Unregistered`, and retries transient failures at most three times with backoff, never past the request deadline. |
| BRK-021 | APNs is optional. With it disabled, or when a push fails, the request stays `pending` and discoverable through `GET /v2/approvals`. Push outcomes are recorded in operational logs. APNs acceptance is never recorded as display or delivery to the user. The APNs credential grants no signing or approval authority. |
| BRK-022 | SIGINT or SIGTERM stops new connections and allows a bounded drain before closing the database. Startup expires overdue requests. |
| BRK-023 | `GET /healthz` returns only `ok` or `degraded`. It returns `degraded` when the state database cannot be read. It reveals nothing else. |
| BRK-024 | Operational logs are structured JSON, one object per line, written with `log/slog` to stdout for the system logger. Plain-text diagnostics go to stderr. They cover startup, configuration validation, latency, and push errors. Request and response bodies, `Authorization` headers, tokens, denial notes, sealed results, and secret values are never logged. Types that can hold sensitive data implement redacting log values. |
| BRK-031 | Operational broker commands require a private --config file. Help and completion touch no state. |
| BRK-025 | Deterministic fault points for tests exist only in binaries built with the `faultinject` build tag. A release build contains no fault-injection code and ignores the related environment variable. |

## Requester configuration and commands

Run `roger register --broker https://roger-broker.example-tailnet.ts.net --name NAME`
and compare its fingerprint with the phone. Roger checks
`$XDG_CONFIG_HOME/roger/roger.json` first, using `~/.config/roger/roger.json`
when `XDG_CONFIG_HOME` is unset, empty, or relative. If the first profile is
missing, it checks `~/.roger/roger.json`. Initial registration creates the
first path when both are missing. Pass `--config FILE` to select a profile
directly on registration and subsequent commands. Set `sshTargets` in the
profile after registration. Each target is keyed by its unique host ID.

```json
{
  "brokerUrl": "https://roger-broker.example-tailnet.ts.net",
  "requesterId": "agent",
  "identityFile": "/private/roger/identity",
  "knownHostsFile": "/private/roger/known_hosts",
  "sshTargets": {
    "storage-01": {"address": "storage.example", "port": 22, "account": "deploy",
                   "sourceAddresses": ["192.0.2.8/32"]}
  }
}
```

Account precedence is `--account`, the user in `USER@HOST`, the target
default, then the local username. Source precedence is `--source`, the
target's `sourceAddresses`, the profile's optional `sourceAddresses` map, then
a direct IPv4 route when the target is marked `"sourcePreserving":true`.
Record the host public key under the same host ID in `knownHostsFile`.
If the profile omits `knownHostsFile`, it defaults to `known_hosts` beside the
selected profile. For a custom profile that relied on the previous shared
default, explicitly set `"knownHostsFile": "~/.config/roger/known_hosts"` to
continue using those pins.

### Discovering and adding targets

`roger hosts list --json` reads the selected requester profile locally. Each
entry includes the host ID, address, port, configured and effective default
account, source settings and initialized aliases for that profile's accounts.
An empty source list requires an explicit source or a configured
source-preserving route. Listing a target establishes neither trust in a live
server nor permission to log in. The presence of Roger PAM on a destination
does not make that destination a Roger SSH target.

For a writable, user-owned profile, obtain the host public key through a
trusted channel, then add the target at runtime. For example:

```sh
roger hosts add storage --address storage.example --account deploy \
  --source 192.0.2.1/32 --host-key "$(cat verified-host-key.pub)"
roger ssh-config init deploy@storage
```

`--port` defaults to 22. `--source` is repeatable. Supply a bare Ed25519 or
P-256 public key, optionally with its comment. The command writes the pin
before adding the target and accepts a retry with identical settings. It
rejects conflicting targets and pins. Apply deliberate host-key rotations or
target updates separately.

### Using a managed OpenSSH alias

`roger ssh-config init [USER@]HOST [--account ACCOUNT]` initializes a dedicated
OpenSSH configuration. It prints a JSON object with `alias` and `configFile`.
Pass the returned path to OpenSSH with `-F` and use the returned alias as the
destination. The generated config lives in `ssh-config/` beside the requester
profile and repeated init returns the same config for the same scope. If the
generated path is occupied by different content, init reports a conflict
instead of replacing it. Use a regular `knownHostsFile` containing literal
Roger host IDs and their keys. Init requires a pin for the target's host ID.

`roger ssh-config refresh [USER@]HOST [--account ACCOUNT]` requests a fresh
approval for the initialized profile, host and account. It accepts the same
source, duration, timeout and reason options as `roger ssh`. On success it
prints a JSON object with `alias`, `configFile`, `requestId`, `state` set to
`ready`, and `validBefore` as Unix seconds. The alias config stays stable
across refreshes. If target details or the trust-file path change, move the
old managed config aside and rerun init. To retire an alias, remove its
managed directory after checking its `configFile` path.

Run `roger ssh-config install` once per profile to make its aliases available
to ordinary OpenSSH. This requires a client supporting `Tag` and `Match tagged`.
Roger preserves an existing user-owned SSH config byte-for-byte in
`~/.ssh/config.before-roger`. The new top-level config loads the profile's
managed aliases first and includes the previous settings for untagged hosts.
Continue editing non-Roger hosts in the preserved file. This isolation also
applies to cumulative options such as `IdentityFile`. A later `init` adds the
new alias to the same Include directory. Review system-wide SSH settings
separately if they add identities or forwarding rules.

For a read-only or declarative SSH config, use
`roger ssh-config install --print-include` to obtain the profile-specific
directive without writing files. Place it first, then use
`Match !tagged roger-native` with an indented `Include` of the file containing
your existing settings. Re-run `init` for older aliases to populate the Include
directory. A writable install discovers older initialized aliases automatically.
The dedicated `ssh -F CONFIG_FILE ALIAS` path works independently of installation.

```sh
roger hosts list --json
roger ssh-config status deploy@storage --json
roger ssh-config refresh deploy@storage --reason "Check service health"
# After refresh reports ready, use its returned alias:
ssh "$alias"
```

Status inspects the actual config, private leaf, associated certificates,
signature, principal, originating publication and validity. JSON states are
`missing`, `expired`, `invalid` or `usable`. Check `next` for setup or refresh
and `validBefore` for Unix expiry when available. Older generations without a
publication record need a fresh refresh for a verifiable status. Offline
inspection cannot confirm current revocation, source reachability, server
acceptance or broker enrollment. Stop the current task on denial or failed
refresh. Listing and inspection return 0 for a completed report, including
missing or expired credentials, and 1 for a usage, profile or target error.

Use `roger acquire HOST`, `roger access [--id ID]`, `roger ssh HOST [-- COMMAND…]`,
or `roger cert HOST --out DIR`. Request commands accept `--duration` (default
20 minutes) and `--timeout` (default 300 seconds). Vault operations use
`roger secrets vaults`, `roger secrets list [--vault ENTRY]` and
`roger secrets exec ITEM [--vault ENTRY] --name NAME --env VAR=FIELD -- COMMAND`.
`--file VAR=FIELD` is also accepted. For vault discovery, tap the notification or
open Roger on the phone for an automatic response.
Use `roger help` or leaf-command help for arguments and examples.

During broker outage, `roger access` cannot confirm ready, `roger ssh`
cannot reuse cached access, and `roger ssh-config refresh` cannot publish
credentials. Direct OpenSSH can use previously published or exported
credentials while the host accepts them.

| ID | Contract |
| --- | --- |
| MNT-016 | The requester follows the shared CLI conventions below. `--config FILE` is persistent, accepted before or after subcommands, and bypasses default discovery. Otherwise the requester uses the XDG user config location, followed by the home dot-directory location described above. Errors reading or validating the selected profile stop the command. Registration uses the first path when neither exists. Flags and arguments are validated before config discovery, runtime sweeping, key generation or network access. Missing configuration names the checked paths and suggests registration or `--config`; missing identity suggests `identity init`; an unknown HOST names the missing `sshTargets` entry. Root help groups setup, SSH, secrets and AWS commands, describes fresh approvals and bounded SSH reuse, and lists MNT-011 statuses. |
| MNT-001 | `roger identity init` generates an Ed25519 identity key in a `0600` file inside a `0700` directory, refuses to overwrite an existing key, and prints the public key and fingerprint. The private key never leaves the machine. |
| MNT-002 | Config and identity files are owner-only. SSH host trust is in known_hosts. The authenticated broker supplies the current CA fingerprint. |
| MNT-003 | For each certificate request `roger` generates a new Ed25519 leaf key in a fresh `0700` directory under its private runtime directory. It uploads only the public key. |
| MNT-004 | `roger` builds and signs the intent for the request's kind under PRO-024, creates the request, and waits with long polls of at most 30 seconds, falling back to polling with jittered exponential backoff on errors. After a timeout or a dropped connection it recovers by querying the same request ID, and it re-sends an identical creation body rather than creating a second request. It stops at the request deadline. |
| MNT-005 | Verify the fixed certificate shape and signature, paired CA, leaf, request ID, host/account principal, CIDRs, duration and current validity before reporting ready, exporting or reusing. |
| MNT-006 | `roger` writes the certificate atomically as `<keyfile>-cert.pub` and as the identity's public half `<keyfile>.pub` beside the private key, then runs `ssh` with an explicit identity file, automatic loading of its adjacent `-cert.pub`, `CertificateFile=none` and `-F none` and the options `IdentitiesOnly=yes`, `IdentityAgent=none`, `PreferredAuthentications=publickey`, `PubkeyAcceptedAlgorithms=ssh-ed25519-cert-v01@openssh.com`, `BatchMode=yes`, `ControlMaster=no`, `ControlPath=none`, and `AddressFamily=inet`, using the address and port from the local target record and the requested account. `AddressFamily=inet` keeps the connection on IPv4 even when a host name also resolves to an IPv6 address, so that the source the host observes is one a certificate can carry (D40). It passes user command arguments as an argument vector and never through a shell. `-F none` excludes user and system SSH configuration, so no additional configured identity is offered. The certificate public half ensures that OpenSSH loads the identity as a certificate even when its bare-key algorithm is disabled (validated with OpenSSH 10.3). The authentication algorithm list allows only the supplied Ed25519 user certificate, not its bare leaf key; `PreferredAuthentications` excludes other authentication methods. `BatchMode=yes` disables interactive authentication and host-key confirmation. These restrictions apply to the destination login. `roger` connects directly; SSH aliases and proxy/jump configuration are not inherited. Operators needing another transport may use `roger cert` and invoke SSH themselves. `ssh` checks the target's host key against `roger`'s own known-hosts file, keyed by Roger host ID: `roger` passes `HostKeyAlias=<hostId>` for the host the request named, `UserKnownHostsFile=<knownHostsFile>`, `GlobalKnownHostsFile=none`, `StrictHostKeyChecking=yes`, and `CheckHostIP=no`. A host key is therefore accepted only when it is recorded under the host ID that the operator approved, at the configured address, even when another host key is recorded under a different host ID. `roger` passes no other option that changes host-key checking, including `NoHostAuthenticationForLocalhost`, never writes to the known-hosts file, never answers a host-key prompt, and refuses to run when the file is missing or writable by group or other. When `ssh` rejects the host key, `roger` prints no output from the session and exits with the status of `ssh`. Operator documentation states that each host's key is recorded in that file before first use, as a line `<hostId> <key-type> <base64>`, taken from the host itself and not learned from the network; that two host IDs served by one machine each need their own line; and that `roger` does not read `~/.ssh/known_hosts`. |
| MNT-007 | `roger` retains SSH request directories in its private runtime directory so another invocation can finish or reuse them. It removes private leaf and certificate files when signed validity ends and sweeps malformed records and request metadata more than 24 hours past the broker request deadline. Secret-release runtime cleanup remains immediate. Deletion is best-effort hygiene, not secure erasure. |
| MNT-008 | Retired: `roger` exposes no offline request or completion command. Certificate approvals use the authenticated network lifecycle ; CA enrollment remains separate. |
| MNT-009 | `roger secrets list` creates a secret request for a vault entry with no item (PRO-043, PRO-049), waits under MNT-004, opens the sealed result under MNT-014, and writes the list plaintext to standard output unchanged. `roger secrets exec` creates a request with the item ID and the item name from its arguments, waits and opens the result the same way, and gives the values only to the command it runs (MNT-015). No `roger` command writes a released value of its own accord to standard output, standard error, a log, or any file other than those of MNT-015, and no option makes it do so. The one path by which a value can still reach `roger`'s output is the command of MNT-015 printing it: `roger` relays that output with bound values of at least 8 bytes redacted, and a shorter value passes through. Requesters are typically LLM agents whose tool runners capture command output into a model's context; this rule keeps values out of it. `roger` exits non-zero, prints no value, and starts no command when the request is denied, expires, or yields a result that does not open. It keeps no copy of a list or an item. Both commands accept `--vault ENTRY_ID`. Omitting it requires exactly one configured entry on the phone. `roger secrets vaults` prints a JSON object with version 1 and a sorted `vaults` array of Roger entry IDs. The phone answers enrolled requesters automatically from current configuration. The `secrets` commands run no `ssh` and contact nothing but the broker. |
| MNT-015 | `roger secrets exec` takes at least one binding, each `--env VAR=FIELD` or `--file VAR=FIELD`, and checks them before it creates the request. `VAR` matches `[A-Za-z_][A-Za-z0-9_]*` and appears at most once. `FIELD` names one field of the released item (PRO-046): the field whose `id` equals it, or else the one field whose `label` equals it. After opening the result, `roger` resolves every binding; a binding that matches no field, or a label that more than one field carries, ends the command with exit `4`, and nothing runs. For `--env`, `roger` sets `VAR` to the value in the child's environment only, never in its own. For `--file`, it writes the value to a new `0600` file in a fresh `0700` directory under its private runtime directory and sets `VAR` to that file's path. A value bound with `--env` that contains a NUL byte cannot be represented in an environment entry; `roger` refuses it with exit `4` before anything runs, and never truncates a value. A `--file` binding carries any bytes. It then runs `COMMAND` as an argument vector, never through a shell, in a new process group of its own, with `roger`'s standard input, and relays the child's standard output and standard error. When `roger`'s standard input is a terminal, `roger` makes the command's process group the terminal's foreground group for as long as the command runs, so that the command can read from the terminal and receives the signals the terminal generates, and gives the terminal back to its own group before it exits. Signals that the terminal generates, such as Ctrl-C, then go to the command's group directly and behave exactly as if the command had been run from the shell; the escalation below applies to signals delivered to `roger` itself, such as an agent harness's timeout or a supervisor's `SIGTERM`. In both streams it replaces every occurrence of a bound value at least 8 bytes long with `[roger:redacted]`, buffering enough to catch an occurrence split across reads. A shorter value is not redacted, because replacing every occurrence of a few common bytes would corrupt ordinary output; for each bound field shorter than 8 bytes, `roger` warns on standard error, naming the binding and not the value, before it starts the command. It forwards `SIGINT`, `SIGTERM`, and `SIGHUP` to the command's whole process group. If, 10 seconds after the first forwarded signal, the child has not exited or either output stream has not reached end of file, or when a second signal arrives, `roger` sends `SIGKILL` to the group. After the child exits, `roger` keeps relaying until both output streams reach end of file, which happens when every process that inherited them has exited or closed them, so a background process that keeps them open keeps `roger` waiting. Only then does it remove the directory and clear its owned value byte buffers and drop string references. It does the same cleanup on every path after the directory exists, including a command that cannot be started. Its exit status is the child's exit code; `128` plus the signal number when the child was killed by a signal; `127` when the command was not found; and `126` when it was found but could not be executed. A process that leaves the group and closes the inherited streams can outlive `roger` with its values; this is part of what the documentation below calls not a boundary. Abandoned value directories are swept at startup with key directories (MNT-007). Before starting the command it writes to standard error the item ID, the item name, and the SHA-256 of the sealed result, and nothing of the values. Documentation states that this keeps values out of whatever reads `roger`'s output, a model's context included, unless the command prints them, and then only values shorter than 8 bytes or values in a form redaction does not match get through; and that it is not a boundary against the requester. The command may print or send a value in a form that redaction does not catch, and on most systems any process of the same OS user can read the child's environment and files. |
| MNT-014 | For each secret request `roger` generates a new X25519 key pair from the system random generator and sends only the public half, as `recipientKey`. The private half stays in process memory: `roger` never writes it to a file, an environment variable, or a log, and drops its references when the request ends, whatever the outcome. Owned plaintext and binding byte buffers are cleared. Standard-library private-key storage and immutable string copies are garbage collected; guaranteed erasure of those hidden copies is not provided. `roger` opens a sealed result under PRO-050 with that key and with `info` rebuilt from the request it sent, never from anything the broker returned. Before using it, it checks that the plaintext decodes strictly as the object of PRO-045 or PRO-046, and for a release that the item ID and name in it equal the ones it asked for. A result that fails to open or fails these checks is discarded, and `roger` exits `4`. These checks catch a result sealed for another request or another item. They do not authenticate the phone: `roger` holds no phone key, and a broker that seals its own result for the request's public key passes them (PRO-050). |
| MNT-011 | Exit codes are stable: `0` success; `1` usage or configuration error; `2` denied; `3` expired; `4` certificate or sealed-result check failure; `5` broker or network failure; for `roger ssh`, the exit status of `ssh` once it has started; and for `roger secrets exec`, the statuses of MNT-015 once the result has opened and the bindings have resolved. |
| MNT-012 | Use explicit CIDRs, then target or profile defaults, then a direct IPv4 route for an explicitly configured source-preserving path. Canonicalize before signing. A route lookup cannot discover NAT. |
| MNT-013 | When a waiting request is denied, `roger` exits `2` and writes nothing to standard output. It reports the denial code on standard error and, when the approver supplied a note, the note as well, labeled as text from the approver. The note is untrusted (PRO-048): `roger` replaces control characters other than line feed and tab with a visible placeholder before printing, never passes the text to a shell or interprets it, and never writes it to a certificate file, to secret output, or to a log. A secret request refused with `name_mismatch` or `item_not_found` is a denial like any other and is reported the same way. `roger access` instead emits the denial fields in its machine-readable record. |
| MNT-017 | Reuse cached access only for the same origin, active requester key, current CA, host ID, account, canonical CIDRs and duration. Contact the broker before reuse or reporting ready. Acquire persists the leaf and signed request before submission. Access validates results. Cert exports to a fresh directory. Signed validity is never extended. |
| MNT-018 | Init creates one dedicated config per requester profile path, host ID and login account. It requires an explicit pinned host key and rejects conflicting config at the managed path. The dedicated config enforces the certificate-only identity, Roger's host-key pins and direct IPv4 connection without multiplexing. Init uses no broker connection. |
| MNT-019 | Refresh checks MNT-005 and reacquires the broker's paired CA before publishing. A single in-progress refresh owns the alias. Roger syncs a complete owner-only generation before atomically switching its active link, preserving the previous credential on unsuccessful approval or interruption before the switch. Stock OpenSSH uses published credentials under the original signed host scope and validity. |

## Local sudo authentication

Invoke sudo through the host's installed `sudo` and configured policy.
`scripts/build-pam.sh` stages `pam_roger.so`, `roger-pam` and the fixed-action
`roger-callback-shell` in `build/pam/libexec/roger` on macOS.
The Darwin flake's `roger-pam` output
uses the same layout under its store path.
`roger-pam --version` reports the Roger release version. The remaining
helper entry points are invoked by PAM, the dedicated SSH listener, and the
callback's sudoers rule for the package's absolute helper path with an
empty argument list for proof. Their configuration and installation paths
are documented in [Roger-backed sudo](../design/sudo.md).

### Discovering Roger-backed sudo

Run `roger sudo status --json` on the Mac where sudo would execute. It reads
host configuration for the invoking account, independently of requester
`--config`. Inspect `state`, `configuredAccount`, `configuredForAccount`, `pamRoute` and
`noninteractiveAuth`. The report includes the configured loopback port,
approval deadline and local checks when available. Even when sudoers is unreadable,
`configuredForAccount` indicates whether the public host configuration names
the current account.

| State | Meaning |
| --- | --- |
| `configured` | The declared agent and readable local sudoers routing match. |
| `ordinary` | The account has a different observed PAM route and is outside the Roger agent configuration. |
| `misconfigured` | A checked installation or routing requirement failed. |
| `unknown` | Required evidence was unavailable or ambiguous. |
| `unsupported` | The platform does not provide Roger PAM. |

`roger sudo doctor` adds readable service-account IDs and shells, the PAM bundle
and embedded helper digest, listener configuration, launchd state, loopback TCP
and broker HTTPS probes. Doctor reads the listener’s `sshd` configuration path
from the loaded launchd job after confirming that launchd reports
`/usr/sbin/sshd` as the executable. It reports unknown listener policy when
the job, executable, or arguments cannot be verified. Where identity permissions permit
it, doctor signs a read-only broker enrollment lookup. Each check reports
`observed`, `problem` or
`unknown` and can suggest an administrator inspection. Both commands accept
`--json` and exit 0 for a completed report, including incomplete or negative
findings. Inspect the fields before taking action. CLI errors exit 1.

The policy check interprets local global and literal-user sudoers Defaults and
their readable includes. Complex bindings and restricted files require
administrator inspection. Deployments using a different policy plugin, listener
config path or launchd label should verify those with their administrator.
The report does not evaluate command authorization or prove that a live
authentication will succeed. Neither command invokes sudo or changes timestamps.

For an authorized command with verified noninteractive Roger routing, run
`sudo -n COMMAND` once and wait through the configured deadline. A cold
invocation can send a phone request. Avoid discovery probes and duplicate
submissions. On denial or expiry, stop. Use `sudo -v` only for intentional
preauthentication in the same terminal. A timestamp in one tool session may
not carry over to the next. Physical-host checks for approval, denial, expiry
and per-terminal isolation are tracked in issue #0039.
