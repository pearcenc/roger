# 03 Broker and mint

The broker is a durable, authenticated queue between requesters and phones. It validates and stores requests, routes them to the right phone, verifies and stores results, sends optional wake-up pushes, and publishes audit events. `mint` is the requester CLI. Both are Go programs in one module and follow the [Go best practices](../go-best-practices.md). The same module builds a third program, the vault gate `rogers-vault`, which is specified in [05 Secret release](05-secret-release.md). Formats are defined in [01 Protocol](01-protocol.md).

The broker never holds the privileged SSH CA private key, any requester's ephemeral private key, or a 1Password credential, and it never signs a privileged certificate.

## 1. Layout

```text
go.mod
cmd/rogers-broker/         main: flag parsing and wiring only
cmd/mint/                  main: flag parsing and wiring only
cmd/rogers-vault/          main: flag parsing and wiring only
internal/wire/             SSH wire primitives; canonical messages; digests
internal/sshcert/          strict certificate checks over golang.org/x/crypto/ssh; fingerprints
internal/api/              JSON request and response types; error codes
internal/config/           broker configuration loading and validation
internal/manifest/         hosts.json and requesters.json loading, validation, reload
internal/store/            SQLite schema, migrations, repositories, compare-and-set transitions
internal/auth/             request-signature verification; nonce cache; caller identity
internal/httpserver/       routing, middleware, handlers
internal/requests/         request lifecycle for both kinds
internal/pairing/          setup window; terminal QR rendering
internal/apns/             APNs provider client
internal/onepassword/      op CLI adapter; used by the vault gate only
internal/vaultgate/        vault gate: metadata server, release socket, release command
internal/audit/            event types; outbox exporter; capacity guard
internal/mintcli/          mint commands: keys, verification, ssh execution, cleanup
internal/testutil/         fake phone, fake op, sshd harness, fault points
```

| ID | Requirement |
| --- | --- |
| BRK-001 | All Go code lives in one module at the repository root and builds three binaries, `rogers-broker`, `mint`, and `rogers-vault`, for macOS and Linux without cgo. Packages under `internal/` follow the layout above. `rogers-broker` and `mint` MUST NOT import `internal/onepassword` or `internal/vaultgate`. Dependencies are limited to the standard library, `golang.org/x/crypto`, `golang.org/x/sync`, a pure-Go SQLite driver, and a QR encoder; any addition needs a recorded reason. |

## 2. Configuration

The broker reads one JSON file, given by `--config`:

```json
{
  "brokerId": "broker-01",
  "advertisedOrigin": "https://broker.example",
  "listen": "127.0.0.1:8443",
  "stateDir": "/var/lib/rogers",
  "configDir": "/etc/rogers",
  "limits": {"pendingPerRequester": 5, "pendingTotal": 100, "createPerMinute": 6},
  "apns": {
    "enabled": false,
    "teamId": "<apple-team-id>",
    "keyId": "<apns-key-id>",
    "keyFile": "/etc/rogers/private/apns.p8"
  },
  "audit": {
    "dir": "/var/log/rogers/audit",
    "maxFileBytes": 16777216,
    "retainFiles": 30,
    "maxBacklogEvents": 10000,
    "minFreeBytes": 268435456,
    "includeLabels": false,
    "includeReasons": false,
    "collectorGroup": ""
  },
  "log": {"level": "info"}
}
```

| ID | Requirement |
| --- | --- |
| BRK-002 | The broker decodes configuration strictly and validates it completely at startup. An unknown member, a missing required value, an `advertisedOrigin` that is not an `https` origin, an unreadable referenced file, or an invalid manifest prevents startup with a message naming the problem. No address, Apple identifier, key path, or storage path is compiled in. |
| BRK-003 | The broker serves plain HTTP and binds to a loopback address by default. It refuses a non-loopback `listen` address unless started with `--allow-non-loopback`. It does not terminate TLS, obtain certificates, or hold TLS keys. The operator supplies HTTPS in front of it; the reference deployment is `tailscale serve` forwarding to the loopback listener. |
| BRK-004 | The broker ignores `X-Forwarded-For`, `Forwarded`, and every other proxy identity header for authentication and authorization. The peer address it records in `brokerObserved` is informational only. |
| BRK-005 | The broker runs under a dedicated service account, separate from every agent. At startup it sets a `0077` umask, creates its state directory as `0700` and files as `0600`, and refuses to start if its configuration, private files, state directory, or database are readable or writable by group or other, or if its executable or configuration is writable by another non-root user. The audit export directory is the one exception (AUD-011). |
| BRK-026 | The broker reads the APNs key once at startup from a private file. It never writes it to logs, audit events, the database, or error messages. The broker holds no 1Password credential and has no configuration for one (SEC-001). |

The proxy and the broker share a host, and the hop between them is unencrypted loopback HTTP. An operator who puts the proxy on another host is responsible for securing that connection.

## 3. Storage

State lives in `<stateDir>/rogers.db`, a SQLite database in WAL mode, and in protected files beside it. This gives OS permission isolation. It is not application-level encryption and does not protect against root.

| Table | Contents |
| --- | --- |
| `meta` | Schema version, broker ID, audit sequence counter |
| `setup_windows` | Open pairing windows: expiry, pre-granted scopes, consumed flag |
| `phones` | Transport key, CA key, fingerprints, label, state, scopes, registration body hash |
| `push_tokens` | Phone, token, environment, topic, validity |
| `requests` | Request ID, kind, requester, body bytes, body hash, request digest, state, timestamps, target phone |
| `artifacts` | Request ID, artifact bytes, artifact hash, CA fingerprint, serial, leaf fingerprint |
| `auth_nonces` | Key fingerprint, nonce, seen time |
| `audit_outbox` | Sequence, event ID, event JSON, exported flag |

| ID | Requirement |
| --- | --- |
| BRK-006 | The store uses one SQLite database in WAL mode with foreign keys on, a busy timeout, and immediate write transactions through a single writer connection. Schema changes are forward-only numbered migrations applied in a transaction at startup. The database never stores private keys, bearer tokens, or secret values. |
| BRK-007 | Files the broker writes outside the database, including saved phone public keys and enrollment bundles, are written to a temporary file in the same directory, synced, renamed into place, and followed by a directory sync. An existing saved phone key file is never overwritten with different content. |

## 4. Authentication and authorization

| ID | Requirement |
| --- | --- |
| BRK-008 | Every `/v1` route except `POST /v1/phones` passes through one middleware that verifies the request signature under PRO-017 and attaches a typed caller identity, either requester or phone, to the request context. Handlers read identity only from that context. Nonces are stored durably enough to survive a restart within the replay window. Authentication failures are audited under the bounds of AUD-015. |
| BRK-009 | Authorization is checked in the handler's service call, not only at the route. Requester discovery and request permissions come from `requesters.json` and are independent. Phone scopes come from the `phones` table. A phone can never call requester routes, and a requester can never call phone routes. |

## 5. Manifest and requester registry

| ID | Requirement |
| --- | --- |
| BRK-010 | The broker loads `hosts.json` and `requesters.json` at startup and reloads them on `SIGHUP`. A reload validates the new files under PRO-038 and PRO-039 first; on any error it keeps serving the previous version and logs the reason. Each reload attempt emits an audit event with the digest and the result. Listing a host is an operator declaration: the broker never claims that host trust is deployed, never deploys it, and never sends manifest content to phones as policy. |

## 6. Pairing and phone administration

Phone administration is a set of local CLI commands that operate on the state database. They need no network API, so only an account that can read the state directory can run them.

| Command | Effect |
| --- | --- |
| `rogers-broker serve --config FILE` | Run the service |
| `rogers-broker pair [--window 10m] [--grant approvals] [--png FILE]` | Open a setup window, print the pairing QR code, wait for one registration, print the result |
| `rogers-broker bundle verify FILE [--out KEY.pub]` | Check an enrollment bundle under PRO-037, print its fingerprint, and optionally write the public key file |
| `rogers-broker phone list` | List phones with state, scopes, and fingerprints |
| `rogers-broker phone grant PHONE --scope approvals` | Grant a scope and mark the phone active |
| `rogers-broker phone revoke PHONE` | Revoke a phone |
| `rogers-broker manifest validate [DIR]` | Validate `hosts.json` and `requesters.json` |
| `rogers-broker policy digest FILE` | Validate a phone policy file and print its version and digest |
| `rogers-broker status [--json]` | Report queue depth, audit backlog, capacity, and last export error |

| ID | Requirement |
| --- | --- |
| BRK-011 | `pair` records a setup window with an expiry, then prints the payload of PRO-036 as a terminal QR code drawn with Unicode half-block characters and a quiet border of at least four modules. `--png` also writes the QR code as an image file. The command prints the plain URL beneath the code. The window closes when it expires, when one registration is accepted, or when the command exits. |
| BRK-012 | On an accepted registration the broker stores the phone by fingerprint, saves the CA public key to `<stateDir>/phone-ca/<fingerprint>.pub` with its enrollment bundle, and prints the saved path, the CA fingerprint, and instructions to install the key on intended hosts, configure host-qualified principals, and edit `hosts.json`. The file name uses the URL-safe base64 form of the fingerprint. Registration is handled under PRO-026: repeats are idempotent, and nothing existing is replaced. |
| BRK-013 | A registered phone has no scope until the operator grants one, either with `phone grant` or by passing `--grant` to the `pair` command that opened the window. `revoke` takes effect on the next request and expires that phone's pending work as undeliverable. Each of these commands emits an audit event. |

Example `pair` output after a registration:

```text
Phone CA public key saved to: /var/lib/rogers/phone-ca/SHA256_<fingerprint>.pub
CA fingerprint: SHA256:<fingerprint>

Install this public key in the trusted user CA configuration on each intended host.
Configure each host/account to accept its host-qualified principals.
Edit /etc/rogers/hosts.json to list the available hosts and their access profiles.
Hosts listed in that manifest will be discoverable by authorized agents.

This phone has no API scope yet. To let it approve SSH requests, compare the
fingerprint above with the one shown on the phone, then run:
  rogers-broker phone grant SHA256:<transport-fingerprint> --scope approvals
```

## 7. Request lifecycle

| ID | Requirement |
| --- | --- |
| BRK-014 | On `POST /v1/requests` the broker validates the body under PRO-021, verifies the intent under PRO-024, checks the requester's request permission against the manifest entry, and resolves the target phone from the host's `caFingerprint`. If no active phone with the needed scope exists, it answers `forbidden`. It applies the item rule of PRO-043: a request for a vault host names an item, and no other request does. The broker does not contact the vault gate and does not check the item's name. It then stores the exact body bytes, the request digest, and the `request.created` audit event in one transaction, and only afterwards schedules a push. |
| BRK-015 | State transitions use a single `UPDATE … WHERE state = ?` compare-and-set and treat zero affected rows as a lost race. A sweeper moves requests past their deadline to `expired`; handlers also apply expiry lazily on read so that a late sweeper cannot extend a deadline. |
| BRK-016 | On an SSH result upload the broker parses the certificate with the strict checks of PRO-011 and verifies: the leaf key equals the request's key; the signature key fingerprint equals both the uploading phone's registered CA fingerprint and the manifest's `caFingerprint` for the host; the signature is valid; the key ID is `rogers:<requestId>`; the single principal equals the manifest principal for the requested access; `validBefore` is in the future; and, for a request that names an item, the forced command ends with that item's ID and encoded name (PRO-044). An artifact that fails is rejected, audited as `request.result.invalid`, and leaves the request `pending`. A valid artifact is stored with the transition to `issued` and its audit event in one transaction before the response is written. |
| BRK-017 | Long polls wait on an in-process notification keyed by request ID, with the request's context and the `wait` bound, and always re-read state from the database before answering. The certificate is returned only to the authenticated owner. The first completed response that carries it moves the request to `retrieved`. |
| BRK-018 | The broker has no code path that generates, imports, or uses a privileged SSH CA private key, and it never receives a requester's ephemeral private key. A request whose `publicKey` member is not a bare `ssh-ed25519` public key is rejected. |
| BRK-019 | The broker enforces the per-requester pending bound, the total pending bound, and the per-requester creation rate from configuration, answering `rate_limited`. It collapses pushes so that one phone receives at most one push per 5 seconds. It offers no bulk-approval facility. |

## 8. Notifications

| ID | Requirement |
| --- | --- |
| BRK-020 | When APNs is enabled the broker sends the payload of PRO-042 over HTTP/2 to the APNs host matching the token's environment, with push type `alert`, the token's topic, an expiration equal to the request deadline, and a collapse identifier. It authenticates with an ES256 provider token built from the operator's own team ID, key ID, and key file, reused for at least 20 and at most 50 minutes. It marks a token invalid on `BadDeviceToken` or `Unregistered`, and retries transient failures at most three times with backoff, never past the request deadline. |
| BRK-021 | APNs is optional. With it disabled, or when a push fails, the request stays `pending` and discoverable through `GET /v1/approvals`. Push outcomes are recorded in operational logs. APNs acceptance is never recorded as display or delivery to the user. The APNs credential grants no signing or approval authority. |

## 9. Operation

| ID | Requirement |
| --- | --- |
| BRK-022 | On `SIGINT` or `SIGTERM` the broker stops accepting connections, lets in-flight requests finish within a bounded grace period, flushes the audit exporter, and closes the database. On startup it runs migrations, expires overdue requests, and resumes audit export. No acknowledged result or committed audit event is lost across a crash. |
| BRK-023 | `GET /healthz` returns only `ok` or `degraded`. `rogers-broker status` reads the state directory and reports pending count, audit backlog count, oldest unexported event age, free capacity against thresholds, the last export error, and whether the broker is failing closed. Status does not depend on the audit destination being healthy. |
| BRK-024 | Operational logs are structured JSON written with `log/slog` to stderr. They cover startup, configuration validation, latency, and push errors. Request and response bodies, `Authorization` headers, tokens, and secret values are never logged. Types that can hold sensitive data implement redacting log values. |
| BRK-025 | Deterministic fault points for tests exist only in binaries built with the `faultinject` build tag. A release build contains no fault-injection code and ignores the related environment variable. |

## 10. mint

`mint` reads `~/.config/rogers/mint.json`, or the file given by `--config`. Commands that create a request accept `--timeout`, the request lifetime, from 30 to 600 seconds with a default of 300.

```json
{
  "brokerUrl": "https://broker.example",
  "requesterId": "agent-host-03",
  "identityFile": "~/.config/rogers/identity_ed25519",
  "trustedCAs": ["ecdsa-sha2-nistp256 AAAA... rogers-ca"],
  "defaultRoute": "overlay",
  "offlineManifest": "~/.config/rogers/hosts.json"
}
```

`offlineManifest` is optional. It names a local file in the host manifest format of PRO-038 that offline mode uses in place of `GET /v1/hosts`.

| Command | Effect |
| --- | --- |
| `mint identity init` | Create the requester identity key; print its public key and fingerprint for enrollment |
| `mint hosts` | List discoverable hosts, accounts, and profiles |
| `mint ssh HOST [--account A] [--profile P] [--route R] [--reason TEXT] [-- COMMAND...]` | Obtain a certificate and run `ssh` |
| `mint cert HOST ... [--item ID] --out DIR` | Obtain a certificate and leave key and certificate in `DIR` |
| `mint offline request HOST ... --out FILE` | Write an offline request file and keep the key for completion |
| `mint offline complete REQUEST-ID CERT-FILE [-- COMMAND...]` | Verify an offline certificate and run `ssh` |
| `mint cancel REQUEST-ID` | Cancel a pending request |
| `mint secrets list [--host HOST]` | Print the item IDs, names, and categories of a vault |
| `mint secrets get ITEM-ID [--host HOST] [--reason TEXT] [--show]` | Request a release certificate, wait for approval, log in to the vault host, and print the item |

| ID | Requirement |
| --- | --- |
| MNT-001 | `mint identity init` generates an Ed25519 identity key in a `0600` file inside a `0700` directory, refuses to overwrite an existing key, and prints the public key and fingerprint. The private key never leaves the machine. |
| MNT-002 | `mint` pins CA public keys in its own configuration. It never learns a trusted CA from the broker. It refuses to run when its configuration or identity file is readable by group or other. |
| MNT-003 | For each request `mint` generates a new Ed25519 leaf key in a fresh `0700` directory under its private runtime directory. It uploads only the public key. |
| MNT-004 | `mint` builds and signs the intent under PRO-024, creates the request, and waits with long polls of at most 30 seconds, falling back to polling with jittered exponential backoff on errors. After a timeout or a dropped connection it recovers by querying the same request ID, and it re-sends an identical creation body rather than creating a second request. It stops at the request deadline. |
| MNT-005 | Before using a certificate, `mint` verifies: the signature key is one of its pinned CAs and matches the manifest's fingerprint for the host; the signature is valid; the leaf key is its own; the type is user; the key ID is `rogers:<requestId>`; there is exactly one principal and it equals the expected one; the critical options and extensions are within the set of PRO-009; for a request that names an item, the forced command ends with that item's ID and encoded name (PRO-044); and the current time is inside the validity window. On any failure it deletes the key, reports the reason, and exits non-zero. |
| MNT-006 | `mint` writes the certificate atomically beside the private key, then runs `ssh` with an explicit identity file and certificate file and the options `IdentitiesOnly=yes`, `IdentityAgent=none`, `ControlMaster=no`, and `ControlPath=none`, using the address, port, and account from the manifest entry. It passes user command arguments as an argument vector and never through a shell. `mint` relies on the requester machine's own `ssh` host-key checking to identify the target. It MUST NOT pass any option that changes that checking, including `StrictHostKeyChecking`, `UserKnownHostsFile`, `GlobalKnownHostsFile`, and `NoHostAuthenticationForLocalhost`, and MUST NOT answer a host-key prompt. When `ssh` rejects the host key, `mint` prints no output from the session and exits with the status of `ssh`. Operator documentation states that each target's host key, including the vault host's, must be in `known_hosts` on the requester machine before first use, taken from the host itself and not learned from the network. |
| MNT-007 | `mint` removes the key directory on normal exit and on `SIGINT`, `SIGTERM`, and `SIGHUP`, and sweeps abandoned key directories older than one hour at startup. Its documentation states that deletion is best-effort hygiene, not secure erasure, and does not stop a compromised requester from reusing a valid certificate. |
| MNT-008 | Offline mode writes a request file under PRO-041 with audience `offline`, keeps the leaf key in the private runtime directory, and on `complete` applies the checks of MNT-005 using pinned CAs and the host entry from `offlineManifest`. It contacts no broker. |
| MNT-009 | `mint secrets list` reads `GET /v1/items` from the `metadataUrl` of a vault host in the manifest and prints item IDs, names, and categories only. `mint secrets get` looks the item ID up in that list to obtain its name, requests a certificate for the vault host with both, verifies it under MNT-005, and runs `ssh` under MNT-006 with no remote command. It passes the vault gate's standard output through unchanged, writes values only to standard output, never to standard error or logs, and refuses to write them to a terminal unless `--show` is given. It exits non-zero and prints no value when the item is not in the list or the release fails. When the manifest lists more than one vault host, `--host` is required. |
| MNT-010 | When interrupted while a request is pending, `mint` sends a cancel for that request before exiting, bounded to 3 seconds. |
| MNT-011 | Exit codes are stable: `0` success; `1` usage or configuration error; `2` denied; `3` expired or cancelled; `4` verification failure; `5` broker or network failure; and for `mint ssh`, the exit status of `ssh` once it has started. |
