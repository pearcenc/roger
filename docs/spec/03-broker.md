# 03 Broker and roger

The broker is a durable, authenticated queue between requesters and phones. It validates and stores requests, routes them to the right phone, verifies and stores results, sends optional wake-up pushes, and records audit events. `roger` is the requester CLI. Both are Go programs in one module and follow the [Go best practices](../go-best-practices.md). Formats are defined in [01 Protocol](01-protocol.md).

The broker never holds the privileged SSH CA private key, any requester's ephemeral private key, or a 1Password credential, and it never signs a privileged certificate. It relays a released secret only as a sealed result that it cannot open ([05 Secret release](05-secret-release.md)). It holds no certificate policy either: principals, options, and guardrails on accounts or source addresses exist only in phone policy and on the hosts.

## 1. Layout

```text
cmd/roger-broker/   broker service and local administration entry point
cmd/roger/          requester CLI entry point
internal/api/       strict JSON boundary, typed requests and responses
internal/apns/      APNs provider client
internal/awscert/   independent verification of public phone certificate fixtures
internal/awsprofile/ public AWS profile validation and revision binding; no AWS I/O
internal/broker/    config, SQLite, HTTP auth/routes, pairing, queue, audit, catalogs
internal/cli/       state-free Cobra roots, diagnostics, help and completion
internal/intents/   request validation and canonical intent construction
internal/rogercli/  identity, enrollment, SSH, secret bindings, discovery, cleanup
internal/sealed/    HPKE context and opening; never imported by the broker
internal/sshcert/   strict certificate verification using x/crypto/ssh
internal/version/   shared release version for binaries and app packaging
internal/wire/      SSH wire primitives and signed messages
```

| ID | Requirement |
| --- | --- |
| BRK-001 | All Go code lives in one module at the repository root and builds two binaries, `roger-broker` and `roger`, for macOS and Linux without cgo. Packages under `internal/` follow the layout above. `roger-broker` MUST NOT import `internal/sealed`: it has no code that can open a sealed result. No Go package imports a 1Password SDK, runs `op`, or holds a 1Password credential. Dependencies are limited to the standard library, which supplies HPKE as `crypto/hpke`, `golang.org/x/crypto`, `golang.org/x/sync`, a pure-Go SQLite driver, and Cobra v1.10.2 with pflag v1.0.9 and Windows-only mousetrap v1.1.0. Cobra supplies one command tree, scoped/interspersed flags, help, suggestions and static shell completion for both binaries; no Viper or cobra/doc is imported. Cobra and mousetrap use Apache-2.0; pflag uses BSD-3-Clause. The pinned libraries were reviewed for parsing/error behavior and dependencies; any further addition needs a recorded reason. |

## 2. Configuration

The broker reads one JSON file, given by `--config`:

```json
{
  "brokerId": "broker-01",
  "advertisedOrigin": "https://broker.example",
  "listen": "127.0.0.1:8443",
  "stateDir": "/var/lib/roger",
  "hosts": [
    {"id": "storage-01", "name": "Storage", "kind": "ssh",
     "address": "storage.example", "port": 22, "accounts": ["agent-ops"]}
  ],
  "limits": {"pendingPerRequester": 5, "pendingTotal": 100, "createPerMinute": 6},
  "discovery": {"enabled": false},
  "apns": {
    "enabled": false,
    "teamId": "<apple-team-id>",
    "keyId": "<apns-key-id>",
    "keyFile": "/etc/roger/private/apns.p8"
  },
  "log": {"level": "info"}
}
```

| ID | Requirement |
| --- | --- |
| BRK-002 | The broker decodes configuration strictly and validates it completely at startup. An unknown member, a missing required value, an `advertisedOrigin` that is not an `https` origin, an unreadable referenced file, or an invalid embedded host inventory prevents startup with a message naming the problem. No address, Apple identifier, key path, or storage path is compiled in. |
| BRK-003 | The broker serves plain HTTP on a loopback address and refuses to start with any other `listen` address. It has no flag that lifts this. It does not terminate TLS, obtain certificates, or hold TLS keys. The operator supplies HTTPS in front of it on the same host; the reference deployment is `tailscale serve` forwarding to the loopback listener. |
| BRK-004 | The broker ignores `X-Forwarded-For`, `Forwarded`, and every other proxy identity header. It records no caller address and shows none to the phone: behind the proxy every peer is the loopback address. |
| BRK-005 | The broker runs under a dedicated service account, separate from every agent. At startup it sets a `0077` umask, creates its state directory as `0700` and files as `0600`, and refuses to start if its configuration, private files, state directory, or database are readable or writable by group or other, or if its executable or configuration is writable by another non-root user. |
| BRK-026 | The broker reads the APNs key once at startup from a private file. It never writes it to logs, audit events, the database, or error messages. The broker holds no 1Password credential and has no configuration for one (SEC-001). |

## 3. Storage

State lives in `<stateDir>/roger.db`, a SQLite database in WAL mode, and in protected files beside it. This gives OS permission isolation. It is not application-level encryption and does not protect against root.

| Table | Contents |
| --- | --- |
| `aws_profile_proposals` | Signed public configuration proposals, author/phone route, deadline and immutable configuration decision (schema v7) |
| `meta` | Broker ID, permanent bootstrap closure, durable default phone ID (schema version uses SQLite `user_version`) |
| `setup_windows` | Open pairing windows: expiry, consumed flag |
| `phones` | Transport key, CA key, fingerprints, revoked flag and registration body |
| `push_tokens` | Phone, token, environment, topic, validity, replacement generation, durable collapse deadline |
| `requests` | Request ID, requester, host, routed phone, exact body, state, timestamps and decision |
| `artifacts` | Request ID, certificate/CA/serial or sealed bytes and their digest |
| `requester_enrollments` | Proposed identity/key, fingerprint, phone, exact proposal body, state, host grants and immutable decision |
| `metadata_catalogs` | Vault-entry ID, uploader phone, publication time, digest and complete ID/name/category snapshot |

| ID | Requirement |
| --- | --- |
| BRK-006 | The store uses one SQLite database in WAL mode with foreign keys on, a busy timeout, and immediate write transactions through a single writer connection. Schema changes are forward-only numbered migrations applied in a transaction at startup. The database never stores private keys, bearer tokens, or secret values in the clear. A sealed result is the one secret-bearing thing it holds: ciphertext for a key the broker never has, kept only until the request's deadline (BRK-028). |
| BRK-007 | The only files the broker writes outside the database are saved phone CA public keys. Each is written to a temporary file in the same directory, synced, renamed into place, and followed by a directory sync. An existing saved phone key file is never overwritten with different content. |

## 4. Authentication and authorization

| ID | Requirement |
| --- | --- |
| BRK-008 | Every `/v1` route except `POST /v1/phones` passes through one middleware that verifies the request signature under PRO-017 and attaches a typed caller identity, either requester or phone, to the request context. Handlers read identity only from that context. The middleware writes nothing to the database for a request that authenticates. Authentication failures are audited under the bounds of AUD-015. |
| BRK-009 | Authorization is checked in the handler's service call, not only at the route. A requester's access comes from a phone-approved durable enrollment, intersected with the manifest under PRO-039; for a vault entry it is all or nothing, with no account and no per-item permission. An `accounts` list absent on the host restricts no accounts at the broker, and the broker MUST NOT turn an absent list into a denial: on an enrolled host that restricts no account, any valid account may be requested and still needs the phone's approval. A phone's work comes from manifest entries that resolve to its CA through an explicit fingerprint or the durable first-paired default. A phone can never call requester routes, and a requester can never call phone routes. |

## 5. Host inventory and requester enrollment

| ID | Requirement |
| --- | --- |
| BRK-010 | The broker loads one config file at startup, including its required `hosts` array, validates the hosts under PRO-038, and records `config.loaded` with `configDigest`, the SHA-256 fingerprint of the complete file bytes. There is no `configDir`, separate hosts file, or bootstrap requester file. Requester identities and grants come only from durable phone-approved enrollment (PRO-039). A change takes effect when the operator restarts the broker; pending requests survive the restart. There is no reload signal. Listing a host is an operator declaration: the broker never claims that host trust is deployed, never deploys it, and never sends manifest content to phones as policy. |

## 6. Pairing and phone administration

Phone administration is a set of local CLI commands that operate on the state database. They need no network API, so only an account that can read the state directory can run them.

| Command | Effect |
| --- | --- |
| `roger-broker serve --config FILE` | Run the service |
| `roger-broker pair [--window 10m] --config FILE` | Explicitly open registration for an additional or replacement phone; print the HTTPS URL and registration result |
| `roger-broker phone list --config FILE` | List phones with fingerprints and whether each is revoked |
| `roger-broker phone revoke PHONE --config FILE` | Revoke a phone |
| `roger-broker config validate --config FILE` | Validate the single config and its hosts before a restart |

| ID | Requirement |
| --- | --- |
| BRK-011 | The permanent broker service starts in initial-registration mode on a fresh database and stays in it until the first successful phone registration. It records closure and the default phone durably and atomically under PRO-026. Existing installations remain closed on upgrade; revocation, deletion and restart do not reopen registration or change the default. For later enrollment only, `pair` opens a bounded setup window, prints the plain advertised HTTPS origin and waits for one registration. That window closes on expiry, use or command exit. No pairing QR generation or `--png` flag is required. |
| BRK-012 | On an accepted registration the broker stores the phone by fingerprint, saves the CA public key as one line of OpenSSH public-key text in `<stateDir>/phone-ca/<fingerprint>.pub`, and prints the saved path, the CA fingerprint, and instructions to install the key on intended hosts, configure host-qualified principals, and optionally name an explicit fingerprint in the config's `hosts` array to override default routing. The file name uses the URL-safe base64 form of the fingerprint. Registration is handled under PRO-026: repeats are idempotent, and nothing existing is replaced. |
| BRK-013 | Configured hosts without an explicit CA fingerprint route to the durably recorded first-paired phone. Explicit fingerprints override that default. Revoking the default leaves those hosts unavailable until an operator explicitly changes routing; a later phone never inherits it automatically. Registration installs no SSH trust; before installing a CA on a host the operator still compares its fingerprint with the phone and confirms completed registration. Revocation takes effect on the next request and atomically expires that phone's pending work. Registration and revocation emit audit events. |

Schema v3 migration keeps v1/v2 installations closed and leaves their default
unset. Their explicit host fingerprints remain authoritative; a default is never
guessed from surviving phones. Fresh databases record the initial phone's
transport ID as the default. This metadata is not deleted with the phone.
Schema v4 adds APNs token state without changing the bootstrap/default fields.
Schema v5 adds `released` and opaque sealed artifacts, retaining only their
decision digest in requests. Ciphertext is cleared at the request deadline; its
artifact digest remains. Migration preserves certificate artifacts, requester
enrollments, phones and routing without reopening registration.

Example human-readable registration instructions (from `pair`, or local phone administration after automatic first pairing; service stdout remains JSONL):

```text
Phone CA public key saved to: /var/lib/roger/phone-ca/SHA256_<fingerprint>.pub
CA fingerprint: SHA256:<fingerprint>

Compare the fingerprint above with the one shown on the phone, and check that
the phone reports it is registered. The first paired phone is the default route
for configured hosts without an explicit CA fingerprint.

Install this public key in the trusted user CA configuration on each intended host.
Configure each host/account to accept its host-qualified principals.
For explicit routing, set a host's caFingerprint in /etc/roger/broker.json
to the fingerprint above and restart the broker. Routing installs no SSH trust.
```

## 7. Request lifecycle

| ID | Requirement |
| --- | --- |
| BRK-014 | On `POST /v1/requests` the broker takes the request's kind from the `kind` of the named host in the manifest, validates the body for that kind under PRO-021 and PRO-049, verifies the matching intent under PRO-024, checks that the requester's approved enrollment lists the host and, for a certificate request, that the configured host permits the account, and resolves the target phone from the host's explicit `caFingerprint` or durable first-paired default. If no registered, unrevoked phone has that CA, it answers `forbidden`. It applies the item rule of PRO-043 to a secret request. The broker checks the source addresses for form only: whether the requested account and CIDRs are acceptable is decided on the phone. The broker does not contact 1Password, does not check the item's name, and does nothing with the recipient key but check its length and store it. It then stores the exact body bytes in a transaction, then emits `request.created` on stdout and schedules a push. |
| BRK-015 | State transitions use a single `UPDATE … WHERE state = ?` compare-and-set and treat zero affected rows as a lost race. A sweeper moves requests past their deadline to `expired`; handlers also apply expiry lazily on read so that a late sweeper cannot extend a deadline. |
| BRK-016 | On an approval upload for a certificate request the broker parses the certificate with the strict checks of PRO-011 and verifies: the leaf key equals the request's key; the signature key fingerprint equals both the uploading phone's registered CA fingerprint and the resolved CA fingerprint for the host; the signature is valid; the key ID is `roger:<requestId>`; the certificate validity span equals the signed `durationSeconds` plus the 60-second backdate; and `validBefore` is in the future. It compares the principal and the options with nothing: the broker holds no policy, and `sshd` is what enforces those fields. An artifact that fails is rejected, audited as `request.result.invalid`, and leaves the request `pending`. A valid artifact and the transition to `issued` are stored in one transaction. After commit, the broker attempts to emit `ssh.certificate.stored`, including the serial, before writing the response (AUD-007). |
| BRK-028 | On an approval upload for a secret request the broker checks the body under PRO-051 and nothing more: it cannot open a sealed result and does not try. It stores the sealed bytes, their SHA-256, and the transition to `released` in one transaction, with idempotency under PRO-029 over that digest. After commit, it attempts to emit `secret.result.stored` with the digest before writing the response (AUD-007). An upload that fails PRO-051, such as a `certificate` for a secret request, a `sealedResult` for a certificate request, both members, or a sealed result outside the size bounds, is rejected, audited as `request.result.invalid`, and leaves the request `pending`. The sweeper deletes a sealed result's bytes when the request's `expiresAt` passes and keeps the digest; handlers apply the same rule lazily on read. Sealed results appear in no log, audit event, or error message. |
| BRK-027 | On a denial upload the broker validates the denial code and the optional note under PRO-048, and stores the code, the note, and the transition to `denied` in one transaction before it answers `200`. Idempotency follows PRO-029 over the code and the exact note. After commit it emits `request.denied` with the denial code and without the note. The note is returned only to the owning requester, through `GET /v1/requests/{id}` and its long poll. The broker adds no route, state, or lifecycle for it. |
| BRK-017 | Long polls wait on an in-process notification keyed by request ID, with the request's context and the `wait` bound, and always re-read state from the database before answering. The certificate, the sealed result, or a denial's code and note, is returned only to the authenticated owner. The broker records nothing about whether or when the owner fetched it. |
| BRK-018 | The broker has no code path that generates, imports, or uses an SSH CA private key of any kind, and it never receives a requester's ephemeral private key, whether a leaf key or the private half of a recipient key. A certificate request whose `publicKey` member is not a bare `ssh-ed25519` public key is rejected. |
| BRK-019 | The broker enforces the per-requester pending bound, the total pending bound, and the per-requester creation rate from configuration, answering `rate_limited`. It collapses pushes so that one phone receives at most one push per 5 seconds. It offers no bulk-approval facility. |

### Optional metadata discovery

`discovery.enabled` is optional and defaults to false. When enabled, the broker
accepts operator-published metadata catalogs from the phone responsible for a
vault entry and retains the latest complete snapshot in SQLite. It serves those
catalogs to authenticated requesters with current approved access to that vault
without creating an approval request. The broker still holds no 1Password token
and makes no connection to 1Password. Publication, retention, authorization and
staleness follow SEC-025 through SEC-028. Schema v6 retains one snapshot per vault
entry. `roger secrets discover [--vault ENTRY-ID]` reads that last published
snapshot, reports its publication time, and never falls back to a private list
request. Settings offers explicit publication, refresh and status. The authenticated
removal API is retained for administrative cleanup; Settings has no removal button.


## 8. Notifications

| ID | Requirement |
| --- | --- |
| BRK-020 | When APNs is enabled the broker sends the payload of PRO-042 over HTTP/2 to the APNs host matching the token's environment, with push type `alert`, the token's topic, an expiration equal to the request deadline, and a collapse identifier. It authenticates with an ES256 provider token built from the operator's own team ID, key ID, and key file, reused for at least 20 and at most 50 minutes. It marks a token invalid on `BadDeviceToken` or `Unregistered`, and retries transient failures at most three times with backoff, never past the request deadline. |
| BRK-021 | APNs is optional. With it disabled, or when a push fails, the request stays `pending` and discoverable through `GET /v1/approvals`. Push outcomes are recorded in operational logs. APNs acceptance is never recorded as display or delivery to the user. The APNs credential grants no signing or approval authority. |

## 9. Operation

| ID | Requirement |
| --- | --- |
| BRK-022 | On `SIGINT` or `SIGTERM` the broker stops accepting connections, lets in-flight requests finish within a bounded grace period, and closes the database. On startup it runs migrations and expires overdue requests. No acknowledged result is lost across a crash. Audit output has the delivery limits of AUD-005 through AUD-008. |
| BRK-023 | `GET /healthz` returns only `ok` or `degraded`. It returns `degraded` when the state database cannot be read. It reveals nothing else. |
| BRK-024 | Operational logs are structured JSON, one object per line, written with `log/slog` to stdout for the system logger. Plain-text diagnostics go to stderr. They cover startup, configuration validation, latency, and push errors. Request and response bodies, `Authorization` headers, tokens, denial notes, sealed results, and secret values are never logged. Types that can hold sensitive data implement redacting log values. |
| BRK-031 | Both binaries use the CLI conventions below. Broker flags are local to the leaf command: every operational command requires `--config FILE`, and only `pair` accepts `--window` (1s–1h). Argument, fingerprint and window validation completes before config, executable, push or database access. |
| BRK-025 | Deterministic fault points for tests exist only in binaries built with the `faultinject` build tag. A release build contains no fault-injection code and ignores the related environment variable. |

## 10. roger

`roger` reads `~/.config/roger/roger.json`, or the file given by `--config`. Commands that create a request accept `--timeout`, the request lifetime, from 30 to 300 seconds with a default of 300.
The SSH commands `roger acquire`, `roger ssh` and `roger cert` also accept `--duration`,
the login window after approval, in whole seconds from `5m` to `6h` with
a default of `20m`. The CLI rejects invalid durations before contacting the
broker and signs the effective duration in every certificate request (PRO-024).

```json
{
  "brokerUrl": "https://broker.example",
  "requesterId": "agent-host-03",
  "identityFile": "~/.config/roger/identity_ed25519",
  "sourceAddresses": {"storage-01": ["100.64.0.10/32"]},
  "knownHostsFile": "~/.config/roger/known_hosts"
}
```

`sourceAddresses` is optional. It maps a host ID to the CIDRs that `roger` requests when the command line gives none (MNT-012). `knownHostsFile` defaults to `~/.config/roger/known_hosts` and records each host key under its Roger host ID (MNT-006). There is no offline manifest or file exchange mode.

| Command | Effect |
| --- | --- |
| `roger register [--broker URL --name NAME]` | Create or reuse a requester identity and wait for phone enrollment |
| `roger identity init` | Create the requester identity key; print its public key and fingerprint for enrollment |
| `roger hosts [--json]` | List available entries, or emit the authenticated discovery response as JSON |
| `roger acquire HOST [--account A] [--reason TEXT]` | Submit a certificate request, retain its leaf key, and return pending JSON without waiting |
| `roger access [--id REQUEST-ID]` | Refresh and emit one or all cached SSH access scopes as JSON |
| `roger ssh HOST [--account A] [--reason TEXT] [-- COMMAND...]` | Reuse exact matching unexpired access, or obtain a certificate, and run `ssh` |
| `roger cert HOST [--account A] [--reason TEXT] --out DIR` | Obtain a certificate and leave key and certificate in `DIR` |
| `roger secrets discover [--vault VAULT]` | Read the last explicitly published metadata snapshot without a new approval |
| `roger secrets list [--vault VAULT] [--reason TEXT]` | Request the list from a vault entry, wait for approval, open the sealed result, and print item IDs, names, and categories |
| `roger secrets exec ITEM-ID --name NAME (--env VAR=FIELD \| --file VAR=FIELD)... [--vault VAULT] [--reason TEXT] -- COMMAND...` | Request one item from a vault entry, wait for approval, open the sealed result, and run `COMMAND` with the bound fields in its environment or in private files; print no value |

The `roger aws propose-profile`, `submit-profile`, `profile-status` and `exec` commands follow the [AWS contracts](07-aws-intent.md).

`--account` may be omitted when discovery lists exactly one account for the host. Every command that creates a certificate request also accepts `--source CIDR`, which may be repeated (MNT-012). `roger` fills in nothing else: every certificate request it sends names its account and its source addresses. The `secrets` commands take neither: a release involves no login. No command prints a released value of its own accord (MNT-009); an operator who wants to read an item reads it in 1Password.

| ID | Requirement |
| --- | --- |
| MNT-016 | The requester follows the shared CLI conventions below. `--config FILE` is persistent and accepted before or after subcommands. Flags and arguments are validated before config loading, runtime sweeping, key generation or network access. Missing configuration names its path and suggests registration or `--config`; missing identity suggests `identity init`; missing HOST suggests `hosts`. Root help groups setup, SSH, secrets and AWS commands, describes fresh approvals and bounded SSH reuse, and lists MNT-011 statuses. |
| MNT-001 | `roger identity init` generates an Ed25519 identity key in a `0600` file inside a `0700` directory, refuses to overwrite an existing key, and prints the public key and fingerprint. The private key never leaves the machine. |
| MNT-002 | `roger` refuses to run when its configuration or identity file is readable by group or other. It holds no CA public key and no other key of the phone, and does not verify a certificate's CA signature. The target's `sshd` is the verifier: a certificate that the phone did not sign for this leaf key fails there, and nothing the broker returns can make the login succeed. |
| MNT-003 | For each certificate request `roger` generates a new Ed25519 leaf key in a fresh `0700` directory under its private runtime directory. It uploads only the public key. |
| MNT-004 | `roger` builds and signs the intent for the request's kind under PRO-024, creates the request, and waits with long polls of at most 30 seconds, falling back to polling with jittered exponential backoff on errors. After a timeout or a dropped connection it recovers by querying the same request ID, and it re-sends an identical creation body rather than creating a second request. It stops at the request deadline. |
| MNT-005 | Before using a certificate, `roger` checks that it parses as a user certificate, that its public key is the leaf key of this request, that its key ID is `roger:<requestId>`, and that the current time is inside its validity window. These checks give a clear error in place of a failed login; they are not a security boundary. On any failure `roger` deletes the key, reports the reason, and exits non-zero. |
| MNT-006 | `roger` writes the certificate atomically as `<keyfile>-cert.pub` and as the identity's public half `<keyfile>.pub` beside the private key, then runs `ssh` with an explicit identity file and certificate file and `-F none` and the options `IdentitiesOnly=yes`, `IdentityAgent=none`, `PreferredAuthentications=publickey`, `PubkeyAcceptedAlgorithms=ssh-ed25519-cert-v01@openssh.com`, `BatchMode=yes`, `ControlMaster=no`, `ControlPath=none`, and `AddressFamily=inet`, using the address and port from the manifest entry and the requested account. `AddressFamily=inet` keeps the connection on IPv4 even when a host name also resolves to an IPv6 address, so that the source the host observes is one a certificate can carry (D40). It passes user command arguments as an argument vector and never through a shell. `-F none` excludes user and system SSH configuration, so no additional configured identity is offered. The certificate public half ensures that OpenSSH loads the identity as a certificate even when its bare-key algorithm is disabled (validated with OpenSSH 10.3). The authentication algorithm list allows only the supplied Ed25519 user certificate, not its bare leaf key; `PreferredAuthentications` excludes other authentication methods. `BatchMode=yes` disables interactive authentication and host-key confirmation. These restrictions apply to the destination login. v1 `roger` connects directly; SSH aliases and proxy/jump configuration are not inherited. Operators needing another transport may use `roger cert` and invoke SSH themselves. `ssh` checks the target's host key against `roger`'s own known-hosts file, keyed by Roger host ID: `roger` passes `HostKeyAlias=<hostId>` for the host the request named, `UserKnownHostsFile=<knownHostsFile>`, `GlobalKnownHostsFile=none`, `StrictHostKeyChecking=yes`, and `CheckHostIP=no`. A host key is therefore accepted only when it is recorded under the host ID that the operator approved, whatever address the broker supplied, so a broker cannot redirect the connection to another host, even one whose key is recorded under another host ID. `roger` passes no other option that changes host-key checking, including `NoHostAuthenticationForLocalhost`, never writes to the known-hosts file, never answers a host-key prompt, and refuses to run when the file is missing or writable by group or other. When `ssh` rejects the host key, `roger` prints no output from the session and exits with the status of `ssh`. Operator documentation states that each host's key is recorded in that file before first use, as a line `<hostId> <key-type> <base64>`, taken from the host itself and not learned from the network; that two host IDs served by one machine each need their own line; and that `roger` does not read `~/.ssh/known_hosts`. |
| MNT-007 | `roger` retains SSH request directories in its private runtime directory so another invocation can finish or reuse them. It removes private leaf and certificate files when signed validity ends and sweeps malformed records and request metadata more than 24 hours past the broker request deadline. Secret-release runtime cleanup remains immediate. Deletion is best-effort hygiene, not secure erasure. |
| MNT-008 | Retired: `roger` exposes no offline request or completion command. Certificate approvals use the authenticated network lifecycle and host discovery; CA enrollment remains separate. |
| MNT-009 | `roger secrets list` creates a secret request for a vault entry with no item (PRO-043, PRO-049), waits under MNT-004, opens the sealed result under MNT-014, and writes the list plaintext to standard output unchanged. `roger secrets exec` creates a request with the item ID and the item name from its arguments, waits and opens the result the same way, and gives the values only to the command it runs (MNT-015). No `roger` command writes a released value of its own accord to standard output, standard error, a log, or any file other than those of MNT-015, and no option makes it do so. The one path by which a value can still reach `roger`'s output is the command of MNT-015 printing it: `roger` relays that output with bound values of at least 8 bytes redacted, and a shorter value passes through. Requesters are typically LLM agents whose tool runners capture command output into a model's context; this rule keeps values out of it. `roger` exits non-zero, prints no value, and starts no command when the request is denied, expires, or yields a result that does not open. It keeps no copy of a list or an item. When discovery lists more than one vault entry, `--vault` is required. The `secrets` commands run no `ssh` and contact nothing but the broker. |
| MNT-015 | `roger secrets exec` takes at least one binding, each `--env VAR=FIELD` or `--file VAR=FIELD`, and checks them before it creates the request. `VAR` matches `[A-Za-z_][A-Za-z0-9_]*` and appears at most once. `FIELD` names one field of the released item (PRO-046): the field whose `id` equals it, or else the one field whose `label` equals it. After opening the result, `roger` resolves every binding; a binding that matches no field, or a label that more than one field carries, ends the command with exit `4`, and nothing runs. For `--env`, `roger` sets `VAR` to the value in the child's environment only, never in its own. For `--file`, it writes the value to a new `0600` file in a fresh `0700` directory under its private runtime directory and sets `VAR` to that file's path. A value bound with `--env` that contains a NUL byte cannot be represented in an environment entry; `roger` refuses it with exit `4` before anything runs, and never truncates a value. A `--file` binding carries any bytes. It then runs `COMMAND` as an argument vector, never through a shell, in a new process group of its own, with `roger`'s standard input, and relays the child's standard output and standard error. When `roger`'s standard input is a terminal, `roger` makes the command's process group the terminal's foreground group for as long as the command runs, so that the command can read from the terminal and receives the signals the terminal generates, and gives the terminal back to its own group before it exits. Signals that the terminal generates, such as Ctrl-C, then go to the command's group directly and behave exactly as if the command had been run from the shell; the escalation below applies to signals delivered to `roger` itself, such as an agent harness's timeout or a supervisor's `SIGTERM`. In both streams it replaces every occurrence of a bound value at least 8 bytes long with `[roger:redacted]`, buffering enough to catch an occurrence split across reads. A shorter value is not redacted, because replacing every occurrence of a few common bytes would corrupt ordinary output; for each bound field shorter than 8 bytes, `roger` warns on standard error, naming the binding and not the value, before it starts the command. It forwards `SIGINT`, `SIGTERM`, and `SIGHUP` to the command's whole process group. If, 10 seconds after the first forwarded signal, the child has not exited or either output stream has not reached end of file, or when a second signal arrives, `roger` sends `SIGKILL` to the group. After the child exits, `roger` keeps relaying until both output streams reach end of file, which happens when every process that inherited them has exited or closed them, so a background process that keeps them open keeps `roger` waiting. Only then does it remove the directory and clear its owned value byte buffers and drop string references. It does the same cleanup on every path after the directory exists, including a command that cannot be started. Its exit status is the child's exit code; `128` plus the signal number when the child was killed by a signal; `127` when the command was not found; and `126` when it was found but could not be executed. A process that leaves the group and closes the inherited streams can outlive `roger` with its values; this is part of what the documentation below calls not a boundary. Abandoned value directories are swept at startup with key directories (MNT-007). Before starting the command it writes to standard error the item ID, the item name, and the SHA-256 of the sealed result, and nothing of the values. Documentation states that this keeps values out of whatever reads `roger`'s output, a model's context included, unless the command prints them, and then only values shorter than 8 bytes or values in a form redaction does not match get through; and that it is not a boundary against the requester. The command may print or send a value in a form that redaction does not catch, and on most systems any process of the same OS user can read the child's environment and files. |
| MNT-014 | For each secret request `roger` generates a new X25519 key pair from the system random generator and sends only the public half, as `recipientKey`. The private half stays in process memory: `roger` never writes it to a file, an environment variable, or a log, and drops its references when the request ends, whatever the outcome. Owned plaintext and binding byte buffers are cleared. Standard-library private-key storage and immutable string copies are garbage collected; guaranteed erasure of those hidden copies is not provided. `roger` opens a sealed result under PRO-050 with that key and with `info` rebuilt from the request it sent, never from anything the broker returned. Before using it, it checks that the plaintext decodes strictly as the object of PRO-045 or PRO-046, and for a release that the item ID and name in it equal the ones it asked for. A result that fails to open or fails these checks is discarded, and `roger` exits `4`. These checks catch a result sealed for another request or another item. They do not authenticate the phone: `roger` holds no phone key, and a broker that seals its own result for the request's public key passes them (PRO-050). |
| MNT-011 | Exit codes are stable: `0` success; `1` usage or configuration error; `2` denied; `3` expired; `4` certificate or sealed-result check failure; `5` broker or network failure; for `roger ssh`, the exit status of `ssh` once it has started; and for `roger secrets exec`, the statuses of MNT-015 once the result has opened and the bindings have resolved. |
| MNT-012 | Every certificate request names the source addresses its certificate is limited to: the CIDRs that the target's `sshd` observes for this requester. `roger` takes them from `--source`, or else from the `sourceAddresses` entry for the host in its configuration, and exits `1` without contacting the broker when neither gives one. It validates each CIDR under PRO-004 and rejects a non-canonical one instead of correcting it. Before signing, it puts the set in the order PRO-047 requires and drops exact repeats. It requests `0.0.0.0/0` only when that CIDR was given explicitly. |
| MNT-013 | When a waiting request is denied, `roger` exits `2` and writes nothing to standard output. It reports the denial code on standard error and, when the approver supplied a note, the note as well, labeled as text from the approver. The note is untrusted (PRO-048): `roger` replaces control characters other than line feed and tab with a visible placeholder before printing, never passes the text to a shell or interprets it, and never writes it to a certificate file, to secret output, or to a log. A secret request refused with `name_mismatch` or `item_not_found` is a denial like any other and is reported the same way. `roger access` instead emits the denial fields in its machine-readable record. |
| MNT-017 | `roger acquire` first returns matching ready access with its original expiry; otherwise it stores the exact signed request, broker origin, requester public identity and private leaf under the request ID before submission, returns immediately after the broker acknowledges `pending`, and prints JSON. `roger access` resumes only records matching the current broker and requester key, validates an issued certificate under MNT-005, writes it atomically, and reports `pending`, `ready`, `denied`, or `expired` with the account, canonical source scope and original certificate expiry. `roger ssh` reuses a ready credential only for the same broker origin, requester key and ID, host, account, and byte-identical canonical source array, and retains its original signed expiry. It otherwise requests fresh approval. Every connection retains MNT-006 host-key checking. |

### Shared command-line conventions

Both binaries use Cobra with exact command names: no prefix matching or
abbreviations. `--help`, `-h`, and `help [COMMAND]` print descriptions, syntax
and synthetic leaf examples to stdout and exit 0. Group levels also support
`help COMMAND`. `--version` prints exactly the binary name and release version.
`completion` shows help; `completion bash|zsh|fish` writes a script and exits 0.
These paths read no config or identity, create no directories or keys, sweep no
runtime state, and access no broker, database or push provider. Completion is
static, covers commands/flags, disables filename completion for identifiers,
and never reads state or signs a request.

Usage errors exit 1 with empty stdout. Stderr has one binary-prefixed diagnostic
line and a pointer to the relevant `--help`; unknown commands suggest nearby
valid commands without running them. Runtime and child statuses retain MNT-011.
Each leaf accepts only its own flags, before or after positional arguments.
Long flags require two dashes; old single-dash long spellings are rejected.
Flags never read environment variables; no configuration framework is used.

`ssh`, `secrets exec`, and `aws exec` accept a child only after `--`. Everything
after that separator is passed verbatim, including `--help`, `--config` and
`-la`. Repeatable `--source`, `--grant`, `--env` and `--file` use StringArray
semantics: commas remain within one value. `--out` is local to `cert` and AWS
profile export; source flags are local to SSH/cert, request timeouts to commands
creating approval requests, and secret binding flags to `secrets exec`.
AWS profile proposal flags named in the AWS spec are all required, with exactly
one of `--out` or `--submit`. No flag accepts a provider secret.

## 11. Dynamic requester enrollment

`roger register --broker https://HOST:PORT --name NAME` creates a local Ed25519
identity and config if absent. The default config is `~/.config/roger/roger.json`;
its default identity is the sibling `identity` (0600, private 0700 directory).
`--config FILE` selects another identity/config. Repeating registration reuses
that identity. Enrollment needs no invitation or token in the controlled tailnet.

`POST /v1/requesters` takes `{v:1,id,label,publicKey,caFingerprint?}` and is signed
with the proposed Ed25519 key using ordinary Roger HTTP authentication. The CA
fingerprint selects an already paired phone; it is public, not a credential.
It can be omitted only when exactly one unrevoked phone exists. The immutable
ID/key proposal enters SQLite as pending. ID/key replacement is refused, including
identity/key collisions with existing durable enrollments. Pending and denied keys can only read their
own enrollment through `GET /v1/requesters/me`; they cannot list hosts or create
login requests. The pending enrollment count is bounded by `pendingTotal`.

Paired phones poll `GET /v1/enrollments`. An explicit local decision is uploaded
to `POST /v1/enrollments/{id}/result` as
`{v:1,decision:"approved"|"denied",hosts:[...]}`. Approved host IDs must be sorted,
unique, nonempty and routed to that phone's CA; denial requires an empty list.
The broker commits a single immutable decision. Exact retries return the same
state after restart or a lost acknowledgment; conflicting retries fail.
The phone first stores local trust, then sends the grant. Broker enrollment does
not by itself create phone trust. Each SSH intent is independently verified with
the locally approved key. Dynamic grants authorize asking for a host, with the
manifest's account restrictions still applied; account and source choices are
reviewed in each biometric approval. Host routing changes cannot transfer a
dynamic grant to another phone. There is no bootstrap requester configuration.

The CLI waits for approval, returns 2 for denial, and can resume pending enrollment
by rerunning the same command. Registration names are self-proposed until the
operator accepts them. Enrollment is intentionally open on the controlled tailnet;
public-service anti-spam controls and self-service host onboarding are out of scope.

AWS profile proposal routing, queue limits, retention and decisions follow the
[current AWS contracts](07-aws-intent.md#broker-proposal-delivery-and-durable-phone-decisions).
They create no requester grant and involve no provider call.
