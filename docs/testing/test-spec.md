# Test specification

This document defines how Rogers is tested: the levels, the harnesses, the fixtures, and a catalog of test cases. Every requirement in the [specification](../spec/00-overview.md) is covered by at least one case here or in the [device E2E scenario](e2e-device.md). The "Covers" column gives the traceability.

No test in this catalog has been run. A spike tried some of these ideas with throwaway code ([overview, Spike findings](../spec/00-overview.md#spike-findings)); that is evidence for the design, not a pass of any case here. The design is unproven until these pass, and the decisive tests are real `sshd` authentication on a real phone, not certificate output that looks right.

## 1. Levels

| Group | Level | Runs on | Command |
| --- | --- | --- | --- |
| SWT | Swift unit tests of `RogersCore` with a software signer | macOS | `swift test` |
| GOT | Go unit tests, including fuzz seeds | macOS, Linux | `go test -race -shuffle=on ./...` |
| IOP | Interoperability with OpenSSH and between Swift and Go | macOS with Docker | `ROGERS_INTEROP=1 swift test` and `ROGERS_INTEROP=1 go test ./...` |
| INT | Broker and vault gate integration: in-process servers, real SQLite, fake phone, fake `op` | macOS, Linux | `go test -race ./internal/...` |
| FLT | Fault injection | macOS, Linux | `go test -race -tags faultinject ./...` |
| STA | Static and documentation checks | macOS, Linux | `./scripts/check-static.sh` |
| E2E | Physical iPhone, real broker, disposable `sshd` | Developer's phone and Mac | [Device E2E scenario](e2e-device.md) |

The simulator proves nothing about the Secure Enclave. Every claim about enclave keys, biometrics, or push is settled only by an E2E case.

## 2. Harnesses

| Harness | Location | Purpose |
| --- | --- | --- |
| Software signer | `Tests/RogersCoreTests/Support` | CryptoKit P-256 implementation of `P256MessageSigner`; injectable failures |
| Fake phone | `internal/testutil/fakephone` | Speaks the phone protocol with software P-256 keys; builds certificates with `golang.org/x/crypto/ssh`, independently of the Swift encoder |
| Fake `op` | `internal/testutil/fakeop` | An executable driven by a scenario file; records its argument vector and environment; can hang, fail, or flood output |
| Disposable `sshd` | `test/sshd/` | Docker image with OpenSSH server, `TrustedUserCAKeys`, principals files, a KRL, and verbose auth logging |
| Disposable vault host | `test/vault/` | Docker image with OpenSSH server, a gate account running `rogers-vault serve`, a release account configured as in 05 section 8, and the fake `op`; the device scenario swaps in the real `op` |
| Fake APNs | `internal/testutil/fakeapns` | HTTP/2 test server that records requests and returns scripted APNs responses |
| Fault points | `internal/testutil/fault`, tag `faultinject` | Named points that crash, delay, or fail the process on demand |
| Device scenario driver | `scripts/e2e.sh` | One command each to start the disposable containers, create requests through `mint`, wait for each decision, and collect per-request evidence, so that the person at the phone only opens the notification, reviews, and decides. It drives the real broker and `mint` and reimplements neither |

Fault points are selected with `ROGERS_FAULT=<name>[:count]` in a binary built with the `faultinject` tag (BRK-025):

| Fault point | Effect |
| --- | --- |
| `result.after-commit.crash` | Exit immediately after a phone result commits, before the response |
| `result.after-commit.drop-response` | Close the connection after a phone result commits, without a response |
| `audit.write.fail` | Fail the stdout log write after a state transaction commits |

## 3. Fixtures and vectors

`fixtures/generate.sh` regenerates all fixtures with the installed `ssh-keygen`. It creates throwaway CA and leaf keys in the git-ignored directory `fixtures/.keys/` and commits only public material.

| Fixture set | Contents |
| --- | --- |
| `fixtures/certs/valid/` | Certificates issued by `ssh-keygen` from a software P-256 CA for an Ed25519 leaf, starting from `-O clear`, one per certificate shape |
| `fixtures/certs/malformed/` | Mutations: truncated lengths, length overruns, trailing bytes, duplicate and unsorted options, a forwarding extension, empty principals, host type, zero serial, non-empty reserved field, wrong CA key type, altered signature |
| `fixtures/der/` | ECDSA DER signatures with high-bit `r` and `s`, short `r` and `s`, and malformed encodings, each with the expected mpint bytes or rejection |
| `fixtures/vectors/` | Canonical-message vectors as JSON: typed inputs, expected message bytes, and a signature with its public key, for both domain tags, with intents that carry one and several source addresses; valid and invalid `sourceAddresses` arrays; forced-command vectors for release and list |
| `fixtures/policy/` | Valid and invalid phone policy files, each valid one with its expected digest, including guardrails that are absent, `null`, empty, and populated with several entries |
| `fixtures/manifest/` | Valid and invalid host manifests and requester registries, with `accounts` lists absent, empty, and populated |
| `fixtures/op/` | Synthetic `op` output, including extra properties, one-time-password fields, attachments, duplicate item names, and canary values |

Rules:

- No fixture contains a real CA private key, a real token, or real vault data.
- Canonical-message vectors are generated by the Go implementation and consumed by Swift, and a second set is generated by Swift and consumed by Go. Each side must reproduce the other's bytes.
- Secret-bearing tests use canary values of the form `ROGERS-CANARY-<random>`. Leak scans search for the raw value, its base64 and hex forms, its SHA-256 in hex, and any 8-byte fragment.
- Denial-note tests use the same canary form for the note text, so that the same leak scans cover logs, audit events, and push payloads.
- A simulated request, such as a mock secret approval used to try a screen, is labeled as a simulation wherever it appears, runs outside the app's request path, cannot cause a certificate to be signed or a vault to be read, and is evidence for no case here. Secret release is tested only through the forced-command certificate and the vault gate.
- Deterministic software tests stay separate from the checks that need a person and a device. Biometrics, APNs delivery, and notification appearance are E2E cases.

## 4. Swift unit tests (SWT)

| ID | Test | Covers |
| --- | --- | --- |
| SWT-001 | Wire primitives round-trip; decoder rejects truncation, overrun, trailing bytes, and negative, zero, or non-minimal mpints | PRO-006 |
| SWT-002 | Public-key blobs: both algorithms round-trip; compressed or off-curve points, wrong lengths, other algorithms, and trailing data are rejected | PRO-007 |
| SWT-003 | Fingerprints equal `ssh-keygen -l` output for fixture keys; base64 fields use standard padding | PRO-002 |
| SWT-004 | With injected nonce, serial, and times, the encoder's prefix equals the expected bytes for each of the three shapes; key ID and single principal are as specified; every certificate carries `source-address`; no option appears that the shape does not define, whatever the policy file contains | PRO-008, PRO-013, SSH-001, SSH-002 |
| SWT-005 | Options are sorted and unique; valued options nest correctly; the decoder rejects unknown names, the OpenSSH forwarding and `permit-user-rc` extensions, custom names such as `max-uses`, flags with data, and bad nesting; the encoder has no way to emit them | PRO-009, SSH-005 |
| SWT-006 | DER-to-mpint conversion matches `fixtures/der/`; long-form lengths, trailing bytes, negative, zero, non-minimal, and oversize integers are rejected | PRO-010 |
| SWT-007 | The strict decoder accepts every valid fixture and rejects every malformed fixture with the expected reason | PRO-011 |
| SWT-008 | Certificate text form round-trips; a blob over 4096 bytes is rejected | PRO-012 |
| SWT-009 | Each message builder emits its domain tag; a signature made for one tag fails verification under the other | PRO-014 |
| SWT-010 | Application signature parsing accepts 64 bytes and rejects other lengths, zero components, and components not below the group order | PRO-015 |
| SWT-011 | Intent messages with and without an item, and with one and several source addresses, equal the Go-generated vectors; the account, every source address, the item ID, and the item name are all covered | PRO-024, PRO-043, PRO-047 |
| SWT-013 | Intake rejects oversized input, unknown and duplicate members, unsupported `v`, non-Ed25519 leaf keys, private-key text, invalid identifiers, a missing or invalid account, missing source addresses, invalid item names, and reasons with control characters; no missing member is defaulted | PRO-001, PRO-004, PRO-005, IOS-009 |
| SWT-014 | A requester absent from policy, or a bad intent signature, yields a review state that offers only Deny and shows "Unknown requester"; so does a signed request whose account was changed, or whose source addresses were changed, added to, removed from, or reordered; the result is the same whether or not the policy has guardrails | IOS-010, PRO-024 |
| SWT-015 | The account and the source addresses come only from the verified request, and the principal only from the policy prefix and that account; a host absent from policy, or a requester not listed for the host, is rejected; an item on an `ssh` host and half an item are rejected; a vault-host request with no item resolves to the list shape | IOS-011, PRO-043 |
| SWT-016 | Every shape emits `source-address` with exactly the requested CIDRs in the requested order; the encoder never adds, drops, widens, or narrows one; a request for `0.0.0.0/0` encodes `0.0.0.0/0`, and nothing else produces it | SSH-003 |
| SWT-017 | Time rules: clock skew, a passed deadline, a `createdAt` in the future, and a lifetime outside 30 to 300 seconds each refuse approval; validity is 300 seconds for an `ssh` host and 60 for a `vault` host, backdated 60 seconds from approval time; no request member changes it | IOS-012 |
| SWT-018 | Nonce and serial come from the injected random source; a zero serial is regenerated | IOS-013 |
| SWT-019 | The review model is built from the values that will be encoded; a request member outside the intent, or display text that disagrees with them, never changes what the model shows | IOS-014 |
| SWT-020 | On approval the prefix is encoded once and decoded; an injected encoder fault that alters any field, or a validity window of the wrong duration, aborts before the signer is called | IOS-015 |
| SWT-021 | A signer that returns a signature from another key, a malformed signature, or a signature over other bytes produces no artifact | IOS-016 |
| SWT-022 | A stored signed artifact is re-sent unchanged on retry and the signer is not called again; a cancelled prompt stores nothing and a later approval of the same request succeeds | IOS-017 |
| SWT-023 | Deny calls no signer and decides nothing until the dialog confirms; validation and policy failures map to the specified denial codes | IOS-018 |
| SWT-024 | The review state machine follows the diagram in 02 section 12, including biometric cancel, key invalidation, lockout, the denial dialog and its cancel, withdrawal on refresh, and upload rejection after signing | IOS-008, IOS-021 |
| SWT-025 | Control characters and bidirectional overrides are replaced with a placeholder; long values report that they are truncated and expose their full content | IOS-022 |
| SWT-026 | The shell review model contains every item IOS-019 lists, with the login user and each source CIDR in the primary section and never behind a disclosure; a list of 32 CIDRs is shown whole; `0.0.0.0/0` is labeled as any source address and the model never calls that certificate source-restricted; the reason is labeled requester-supplied; no member originates from the broker; Approve needs no acknowledgment; duplicates are flagged | IOS-019, IOS-020 |
| SWT-027 | The release review model has the title, vault host, item name, item ID, requester, login user, source CIDRs, and reason, with the name and ID equal to those in the encoded forced command; it has no field data; the note string equals “for cert only. 1P secrets probably remain valid” exactly | IOS-023, SEC-011 |
| SWT-028 | For a vault host the forced command equals the vectors: for a release, the `gateCommand`, `release`, the item ID, and the unpadded URL-safe base64 of the name, for names with spaces, quotes, shell metacharacters, and non-ASCII text; for a list, the `gateCommand` and `list`; the certificate has no extension; the review path makes no network request | IOS-024, PRO-044, SEC-009, SEC-010, SSH-004 |
| SWT-029 | QR payload validation: accepts the canonical payload; rejects oversize, unknown members, unsupported version, non-HTTPS, user info, paths, queries, and fragments | PRO-036, IOS-025 |
| SWT-030 | The CA public key export is one line of OpenSSH public-key text whose fingerprint equals `ssh-keygen -lf` on it; the export type has no private-key member | IOS-027 |
| SWT-031 | Policy validation rejects every invalid fixture, including a missing `principalPrefix`, a prefix shared by two hosts, a guardrail CIDR that is non-canonical or repeated, an invalid or repeated guardrail account, a host naming an undefined requester, a `vault` host without a `gateCommand`, an `ssh` host with one, a `gateCommand` with a space or shell character, and any profile, validity, or option member; guardrails that are absent, `null`, and empty all validate; each valid fixture's digest equals the recorded one; the policy store exposes no import, edit, or replace operation | PRO-040, IOS-032 |
| SWT-032 | An offline request with audience `offline` runs the full pipeline and never calls the broker client; an online audience in an offline file is rejected | PRO-041, IOS-033 |
| SWT-033 | The HTTP authentication message equals the vectors for requests with and without a body or query | PRO-017 |
| SWT-034 | History records distinguish never signed, signed but not delivered, and delivered, and a denial recorded from a denial delivered; a record holds the account, source addresses, and any denial note; the record type cannot hold a secret value; the main-screen model reads no history | IOS-031 |
| SWT-035 | A script confirms `RogersCore` sources import only Foundation and CryptoKit | IOS-001 |
| SWT-036 | The list review model has the title **List 1Password item names**, the vault host, requester, login user, source CIDRs, and reason, the statement that every item name is revealed and no value is released, and no item | IOS-036 |
| SWT-037 | Source-address validation accepts canonical IPv4 CIDRs in canonical order, including overlapping ones; it rejects a missing or empty array, more than 32 entries, a repeat, a wrong order, leading zeros, set host bits, a prefix over 32, a missing prefix, and an IPv6 CIDR; nothing is sorted or repaired; results equal the shared vectors | PRO-047, PRO-004 |
| SWT-038 | Guardrails: absent and `null` permit every valid account or CIDR and still require a decision; an empty list refuses everything; accounts match exactly; a requested CIDR passes when equal to or inside an allowed range and fails when wider or only overlapping; one failing CIDR refuses the whole request; several allowed entries are honored; a guardrail never changes an encoded value, shape, or validity | SSH-016, IOS-011 |
| SWT-039 | The principal equals the host's `principalPrefix`, a colon, and the account, for every shape; the request type has no principal member; two hosts' principals for the same account differ | SSH-017, SSH-001 |
| SWT-040 | The queue model presents the empty state for no request, the review itself for one, and a list for several, for shell, release, and list requests alike; selecting opens a review and back returns to the list; after each completion the presentation is the one for the remaining count; no presentation includes history or a result step | IOS-038, IOS-039 |
| SWT-041 | Refresh reconciles by request ID: a reordered list keeps the selection; a selected request that is gone, decided, or expired leaves the review with a reason; a refresh during `Authorizing` or with the denial dialog open changes no value of the request being decided, and the outcome is reported when that operation ends | IOS-040 |
| SWT-042 | Denial dialog: opening it decides nothing; cancel returns to `Reviewing` with Approve available; an empty or whitespace-only note is omitted from the upload body; a note with non-ASCII text and line breaks is sent byte for byte; a note of 4097 bytes cannot be confirmed; the decision and note are persisted before the upload; no signer is called; the same holds for shell, release, and list requests | IOS-041, PRO-005, PRO-048 |
| SWT-043 | After a confirmed denial Approve is never offered again; a failed upload keeps the recorded note and a retry sends the identical body; expiry or a decision elsewhere while the dialog is open closes off confirmation and sends nothing; a `conflict` answer shows the broker's state and keeps the local record; no path from the denial states reaches `Authorizing` or `Signed` | IOS-042 |
| SWT-044 | The delivery model keeps signed, persisted, and acknowledged apart; no state or user-facing string says that a login or a release happened; a request is complete only on acknowledgment; a failed delivery keeps the artifact in a retry state and a retry calls no signer | IOS-021, IOS-017 |
| SWT-045 | The settings model reports a connection only after a successful request and clears it on a failure; an untested broker is not connected; notification permission, APNs token, broker acceptance, and APNs environment are separate values; guardrails are reported per host and requester, with an explicit unrestricted statement; the model exposes no private key, credential, or device token | IOS-043 |

## 5. Go unit tests (GOT)

| ID | Test | Covers |
| --- | --- | --- |
| GOT-001 | Wire primitives round-trip and reject malformed input; fuzz test with seed corpus | PRO-006 |
| GOT-002 | Key blob parsing and fingerprints match fixtures; unsupported algorithms rejected | PRO-002, PRO-007 |
| GOT-003 | Each identifier type's parser enforces its grammar at the boundaries, including `gateCommand` | PRO-004 |
| GOT-004 | Strict JSON decoding rejects unknown members, duplicate members, trailing data, oversize bodies, and unsupported versions | PRO-001 |
| GOT-005 | Reason and item-name bounds; control characters rejected; a denial note is accepted with line breaks and non-ASCII text up to 4096 bytes and rejected when empty, whitespace-only, longer, or not valid UTF-8 | PRO-005, PRO-048 |
| GOT-006 | API types encode times as integers and serials and sequences as decimal strings | PRO-003 |
| GOT-007 | `sshcert` accepts valid fixtures and rejects each malformed fixture, including ones the underlying library accepts | PRO-009, PRO-010, PRO-011, PRO-012 |
| GOT-008 | Canonical messages for both domain tags match the vectors; verification under the wrong tag fails | PRO-014, PRO-024 |
| GOT-009 | Raw P-256 signature verification rejects wrong lengths and out-of-range components | PRO-015 |
| GOT-010 | `Authorization` header parser with fuzzing; a header with a fourth parameter is rejected; checks run in the specified order; skew is enforced | PRO-017 |
| GOT-011 | Domain errors map to the specified codes and statuses; messages never contain bodies | PRO-018 |
| GOT-012 | Manifest validation rejects every invalid fixture, including an unknown `kind`; an absent or `null` `accounts` list permits any valid account and an empty one permits none; digest is over exact bytes | PRO-038 |
| GOT-013 | Requester registry validation; a requester discovers exactly the hosts in `access`; an account is permitted only when both the manifest and the registry entry permit it, and an absent list at either layer restricts nothing there; an absent or empty `access` grants nothing; an entry naming an undefined host, or an account the manifest excludes, is rejected | PRO-039, BRK-009 |
| GOT-014 | Configuration loading fails on unknown members, including a leftover `audit` block, on missing values, a non-HTTPS origin, and unreadable files, naming the field | BRK-002 |
| GOT-015 | A non-loopback listen address is refused, and no flag lifts the refusal | BRK-003 |
| GOT-016 | Startup refuses group- or world-accessible state, configuration, and private files; created files are `0600` and directories `0700` | BRK-005 |
| GOT-017 | Secret-holding types redact under `slog` and `%v`; the APNs key is read once and appears in no log, audit event, or error; the vault gate takes its token only from the token file and ignores `OP_SERVICE_ACCOUNT_TOKEN` in its own environment | BRK-024, BRK-026, SEC-004 |
| GOT-018 | Store migrations apply once; WAL and foreign keys are active; each transition's compare-and-set returns a conflict when the state has moved | BRK-006, BRK-015, PRO-030 |
| GOT-019 | Atomic file writes leave no partial file after a simulated crash; an existing phone key file with different content is not overwritten | BRK-007 |
| GOT-020 | The QR renderer encodes the exact payload, uses half-block characters with a four-module quiet border, and its PNG decodes to the same payload | BRK-011, PRO-036 |
| GOT-021 | The APNs client sends the exact payload and headers, reuses its provider token within the allowed window, marks invalid tokens, and stops retrying at three attempts or the deadline | BRK-020, PRO-042 |
| GOT-022 | The `op` adapter uses the exact argument vectors with the configured vault ID and a from-scratch environment; enforces time and output limits; returns only error categories | SEC-005, SEC-003 |
| GOT-023 | The item-list projection of fixture output with extra properties and canary values contains only allowlisted members; it is built from `op item list` alone; each list call runs `op` once and nothing is retained or written to disk afterwards | SEC-006, PRO-045 |
| GOT-024 | The release projection holds every field of the fixture item with its value, omits one-time-password fields, never includes attachments or document contents, and returns an empty list for an item with no releasable field | SEC-016, PRO-046 |
| GOT-025 | Audit events carry the full envelope; builders accept only allowlisted typed fields; untrusted strings are escaped and bounded | AUD-002, AUD-013 |
| GOT-026 | No event builder accepts a display name, label, item name, reason, or denial note, and no configuration member adds one | AUD-014 |
| GOT-027 | Services emit complete JSON objects on stdout through a serialized writer; process IDs differ across restarts and sequences increase within a process; no audit table, spool, cursor, stream/prune command, or log file exists | AUD-001, AUD-002, AUD-006 |
| GOT-028 | Rejected-request events are suppressed to one per window with a repeat count, verified under `synctest` | AUD-015 |
| GOT-029 | Audit events are emitted at every log level; structured operational logs go to stdout and plain-text diagnostics to stderr; release/list response stdout contains only response data and no daemon logs | AUD-001, AUD-016, SEC-019 |
| GOT-030 | `mint identity init` creates a `0600` key in a `0700` directory and refuses to overwrite | MNT-001 |
| GOT-031 | `mint` refuses an over-permissive configuration or identity file; its configuration rejects a `trustedCAs` member, and no `mint` package verifies a CA signature | MNT-002 |
| GOT-032 | Each request gets a new leaf key in a new `0700` directory; the creation body contains only the public key | MNT-003 |
| GOT-033 | The certificate check in `mint` rejects an unparseable certificate, a host certificate, a foreign leaf key, a wrong key ID, and an out-of-window time, and deletes the key each time; it does not inspect the principal, options, or forced command | MNT-005 |
| GOT-034 | The `ssh` argument vector contains the identity, certificate, `-F none`, `IdentitiesOnly=yes`, `IdentityAgent=none`, `PreferredAuthentications=publickey`, `PubkeyAcceptedAlgorithms=ssh-ed25519-cert-v01@openssh.com`, `BatchMode=yes`, `ControlMaster=no`, and `ControlPath=none`, and no option that changes host-key checking; user arguments are passed as separate elements; the certificate is written atomically | MNT-006, SSH-015 |
| GOT-035 | Key directories are removed on exit and on each handled signal; directories older than one hour are swept at startup | MNT-007 |
| GOT-036 | Each outcome produces its specified exit code | MNT-011 |
| GOT-037 | `mint secrets list` prints IDs, names, and categories only; `get` requires `--name`, writes values only to standard output, refuses a terminal without `--show`, and requires `--host` when two vault hosts are listed; `mint` writes no list to disk | MNT-009 |
| GOT-038 | A release build contains no fault-point symbols and ignores the fault environment variable; the `faultinject` build compiles | BRK-025 |
| GOT-039 | `go.mod` requires only approved dependencies; all three binaries build with `CGO_ENABLED=0` for each target platform; `rogers-broker` and `mint` import neither `internal/onepassword` nor `internal/vaultgate` | BRK-001, SEC-001 |
| GOT-040 | No broker package calls a certificate-signing function or holds a CA private key type; a request whose key member is not a bare `ssh-ed25519` public key is rejected | BRK-018 |
| GOT-041 | Vault gate configuration loading fails on unknown members, including `listen`, and on missing values; startup refuses a group- or world-accessible configuration or token file; no `rogers-vault` package opens a TCP or HTTP listener | SEC-004 |
| GOT-042 | `rogers-vault release` rejects zero, one, or three arguments, an invalid item ID, and a name that is not valid unpadded URL-safe base64 or fails the name rules; `rogers-vault list` rejects any argument; both ignore standard input and `SSH_ORIGINAL_COMMAND`; every failure writes only a category line to standard error, nothing to standard output, and exits `1` | SEC-014, SEC-017, PRO-046 |
| GOT-043 | Source-address validation equals the shared vectors of SWT-037 case for case | PRO-047, PRO-004 |
| GOT-044 | `mint` takes source addresses from `--source`, then from its configuration for the host, and exits `1` without a network call when neither gives one; it rejects a non-canonical CIDR without correcting it, orders the set and drops exact repeats before signing, and never adds `0.0.0.0/0` | MNT-012 |
| GOT-045 | On a denial `mint` exits `2` with empty standard output; standard error carries the denial code and, when present, the note, labeled and byte-exact apart from control characters; an escape sequence in the note is printed as a placeholder; the note reaches no shell, file, or log | MNT-013, MNT-011 |

## 6. Interoperability tests (IOP)

| ID | Test | Covers |
| --- | --- | --- |
| IOP-001 | A Swift-encoded certificate signed by the software CA is listed by `ssh-keygen -L` with fields equal to an `ssh-keygen`-issued reference | PRO-008, PRO-009 |
| IOP-002 | The same certificate authenticates to the disposable `sshd`; a modified signature and a different CA both fail | PRO-010, SSH-001 |
| IOP-003 | One thousand signatures from `SecKeyCreateSignature` on a software P-256 `SecKey` convert to mpints that `ssh-keygen` and `sshd` accept, including high-bit and short values | PRO-010, IOS-016 |
| IOP-004 | Go accepts every Swift-produced certificate and rejects every malformed fixture; Swift's strict decoder accepts every `ssh-keygen` fixture | PRO-011 |
| IOP-005 | Go and Swift reproduce each other's canonical-message bytes and verify each other's signatures for intents, with one and several source addresses, and for HTTP authentication, and Swift's forced commands for a release and for a list equal the vectors | PRO-014, PRO-015, PRO-024, PRO-044, PRO-047 |
| IOP-006 | Scope matrix on `sshd` with a shell certificate: the intended host, account, and source succeed and get a PTY; a certificate with two CIDRs authenticates from each and from nowhere else; a different host principal, account, or source fails, as does an account with no principals entry for the derived principal; so do an expired certificate, altered options, the wrong private key, and an unknown critical option; port, agent, and X11 forwarding are each refused | SSH-001, SSH-003, SSH-005, SSH-008, SSH-017 |
| IOP-008 | A leaf revoked by serial in the KRL cannot log in; `sshd -t` rejects an empty `RevokedKeys` file; `sshd -T -C` shows the intended directives | SSH-007, SSH-012 |
| IOP-009 | A session opened before certificate expiry survives it, and the same certificate authenticates twice within its validity; both are recorded as known limits | SSH-006 |
| IOP-010 | Two consecutive `mint ssh` runs produce two authentications in the `sshd` log and no control socket | SSH-015, MNT-006 |
| IOP-011 | On the disposable vault host, a release certificate for item A prints item A with no command, with an arbitrary command, with a command naming item B, and with the `list` command; it never prints item B or the list; a list certificate prints the names and no value whatever command is sent; a PTY and every forwarding mode are refused; password and plain-key logins to the release account are refused; a certificate from a CA not listed for the account is refused; a second login within the validity succeeds and is recorded as a known limit | PRO-044, SEC-010, SEC-011, SEC-012, SEC-013, SSH-004 |
| IOP-012 | A release certificate whose name does not equal the item's name prints nothing and reports `name-mismatch`; renaming the item after issuance has the same result | PRO-046, SEC-009, SEC-014 |
| IOP-013 | On the disposable vault host, the release account cannot read the token file or the gate configuration and cannot run `op` with the gate's credentials; an account outside the socket group cannot open the release socket; the host listens on no port but `sshd`'s | SEC-002, SEC-004, SEC-015 |
| IOP-014 | With the target's host key absent from `known_hosts` and no terminal, and again with a different key recorded for it, `mint ssh` and `mint secrets get` fail before authentication, print no session output, and exit with the status of `ssh`; the target's log shows no accepted login | MNT-006 |
| IOP-015 | A broker that returns a well-formed certificate for `mint`'s leaf key signed by a CA the target does not trust: `mint`'s checks pass, `sshd` refuses the login, and `mint` exits with the status of `ssh`. Repeat with a usable unrelated identity in the user's SSH configuration, a reachable agent containing a usable key, the bare ephemeral key authorized at the server, and password/keyboard-interactive authentication enabled: no fallback succeeds and no prompt appears | MNT-002, MNT-006 |

## 7. Broker integration tests (INT)

| ID | Test | Covers |
| --- | --- | --- |
| INT-001 | Unsigned, mis-signed, unknown-key, revoked-key, skewed, body-tampered, and wrong-audience requests all receive the same `unauthenticated` response; a valid request replayed inside the window is accepted and changes no state; authenticating writes nothing to the database | PRO-017, BRK-008 |
| INT-002 | Forged proxy identity headers change neither authentication nor authorization, and no caller address appears in any response or stored row | BRK-004 |
| INT-003 | A phone cannot call requester routes and a requester cannot call phone routes; access is enforced inside services | BRK-009 |
| INT-004 | `GET /v1/hosts` returns only the hosts in the caller's registry entry, with the specified members, the accounts the caller may request or no `accounts` member when nothing restricts them, and the manifest digest | PRO-020 |
| INT-005 | Request creation rejects a mismatched requester ID, out-of-range times, a lifetime over 300 seconds, an invalid key, a missing account, missing or non-canonical source addresses, a host outside the caller's registry entry, an account that the manifest or the registry excludes, a bad intent, an intent that does not cover the submitted account or source addresses, a host whose CA no registered phone holds, an item on an `ssh` host, half an item, and an invalid item name; a vault-host request with no item is accepted as a list request | PRO-021, BRK-014, BRK-018, PRO-043, PRO-047, PRO-024 |
| INT-006 | An identical creation replay returns `200` and the current state; a different body under the same ID returns `conflict` | PRO-021 |
| INT-007 | A request is readable only by its owner; another requester gets `not_found`; a long poll returns when the state changes and no later than its bound | PRO-022, PRO-018, BRK-017 |
| INT-009 | Registration succeeds only in an open window, once; an identical repeat returns the record at any time; key reuse conflicts; the key file is saved as one line of public-key text and the instructions are printed | PRO-026, BRK-012 |
| INT-010 | A setup window closes on expiry, on use, and when `pair` exits | BRK-011 |
| INT-011 | `GET /v1/phones/me` reports the phone ID, CA fingerprint, and server time; the push token is stored and replaced; a revoked phone is `unauthenticated` | PRO-027 |
| INT-012 | A registered phone whose CA no manifest entry names lists no approvals, and creating a request for a host that names an unregistered CA returns `forbidden`; once the manifest names the phone's CA and the broker restarts, the phone receives that host's requests; revocation takes effect on the next request and expires that phone's pending work | BRK-013, PRO-028 |
| INT-013 | A request is visible only to the phone whose CA fingerprint the manifest names for its host | PRO-028 |
| INT-014 | The approval detail returns the exact submitted body, from which the fake phone rebuilds and verifies the intent; the response has no member the broker added about the request | PRO-024 |
| INT-015 | Result uploads with a wrong leaf, wrong CA, bad signature, wrong key ID, past expiry, or host type are rejected, audited, and leave the request pending; an otherwise valid certificate is stored whatever its principal, options, or forced command | BRK-016 |
| INT-016 | An identical result retry returns `200`; a different artifact returns `conflict`; an upload after expiry returns `conflict` with the state and stores nothing | PRO-029 |
| INT-017 | Full SSH path with the fake phone: `pending`, then `issued`; only the owner receives the certificate; reading it repeatedly changes no state and records no event | PRO-030, BRK-017 |
| INT-018 | A denial with each code moves the request to `denied` and reaches the requester; a denial with no note yields a response with no `denialReason` member | PRO-029, PRO-030 |
| INT-019 | Requests expire through the sweeper and lazily on read when the sweeper is stopped | BRK-015 |
| INT-020 | Per-requester and total pending bounds and the creation rate return `rate_limited` with `Retry-After`; pushes collapse to one per window | PRO-019, BRK-019 |
| INT-021 | The manifest and registry are read only at startup: a file changed while the broker runs has no effect, the broker installs no reload signal handler, and a restart applies the change, records `config.loaded` with the new digests, and keeps pending requests | BRK-010 |
| INT-022 | With APNs disabled or failing, requests remain discoverable; the push is scheduled only after the request commits | BRK-021, BRK-014 |
| INT-023 | `/healthz` returns only a status word, and `degraded` when the database cannot be read | BRK-023 |
| INT-024 | On shutdown, in-flight long polls end, and a restart loses no acknowledged result; logs retain only what the external logger captured | BRK-022 |
| INT-025 | Operational logs captured across a full run are one JSON object per line and contain no body, `Authorization` header, token, or canary value | BRK-024 |
| INT-026 | Driving every flow emits each required audit event exactly when its action occurs, with the required fields and precise outcomes | AUD-003, AUD-004 |
| INT-027 | `mint` completes an online request against the in-process broker; after a dropped connection it recovers with the same request ID and creates no second request | MNT-004 |
| INT-028 | Interrupting `mint` while a request is pending sends nothing to the broker; the request stays pending and then expires | MNT-007 |
| INT-029 | Offline mode: request file to fake phone to `mint offline complete`, with networking disabled | MNT-008, PRO-041 |
| INT-030 | Every response carries `Cache-Control: no-store`; no route accepts authentication material in a URL; clients refuse a redirect | PRO-016 |
| INT-031 | A service logger captures JSONL directly from stdout; concurrent handlers produce no interleaved or malformed lines; no broker-side replay or retention is needed; state-changing local CLI commands emit JSONL on stdout and human-readable output on stderr | AUD-001, AUD-006 |
| INT-032 | A result commits before `ssh.certificate.stored` is emitted, emission is attempted before the response, rollback emits no success event, and fetching an existing result emits no issuance event | AUD-005, AUD-007 |
| INT-040 | With no vault host in the manifest, a request that names an item is rejected and SSH issuance still passes; across every broker flow the broker starts no `op` process and opens no connection to a vault gate | SEC-001, SEC-008 |
| INT-041 | A list through the socket with the fake `op` returns only the projection; two items with the same name are separate entries; the vault ID comes only from configuration; the fake `op` records exactly one `item list` and no `item get`; a provider failure yields a category and no output | SEC-003, SEC-006, PRO-045 |
| INT-042 | A release through the socket with the fake `op` returns the whole item; the fake `op` records exactly one `item get` and no other command; a mismatched name returns `name-mismatch` and no value | SEC-014, SEC-016, PRO-046 |
| INT-043 | Full vault path with the fake phone, in-process broker, vault gate, and disposable vault host: `mint secrets list`, then `mint secrets get` with an ID and name from that list, prints the canary item; a requester without access to the vault host is refused; a permitted requester can request any listed item | SEC-008, MNT-009, PRO-039 |
| INT-044 | Each release or list attempt writes one gate log line with the event, the item ID for a release, the category, and the client address, and no value, hash, or item name | SEC-019 |
| INT-049 | After release flows, a scan of the broker database, WAL, captured service stdout, broker logs, and vault gate logs finds no canary value in any encoding | SEC-018, AUD-013 |
| INT-050 | With no `accounts` list in the manifest or the registry, a request for any valid account on an enrolled host is accepted and reaches the fake phone as pending; with a list at either layer only its accounts are accepted; an empty list accepts none; the broker rejects no request for its source addresses when they are well formed | BRK-009, BRK-014, PRO-038, PRO-039 |
| INT-051 | A denial with a multi-line, non-ASCII canary note is stored with the transition and returned byte for byte to the owner by a poll and by a long poll; another requester gets `not_found`; an identical retry returns `200`; a changed, added, or removed note, or an approval after the denial, returns `conflict` and changes nothing; a note with an approval, an empty note, and an over-long note are `bad_request`; the canary appears in no audit event, operational log, push payload, or error message | PRO-029, PRO-048, PRO-022, BRK-027, BRK-017, BRK-024, AUD-014, PRO-042 |

## 8. Fault-injection tests (FLT)

| ID | Test | Covers |
| --- | --- | --- |
| FLT-001 | Crash after a result commits and before the response: after restart an identical retry returns `200` and exactly one artifact exists. Place the crash before and after stdout emission: a missing event in the former case is an explicit delivery limitation, and retry does not reconstruct it | BRK-022, PRO-029, AUD-005, AUD-007 |
| FLT-003 | When stdout writing fails, committed state remains valid and stderr receives a bounded diagnostic. Block the sink under sustained activity: buffering and write waits stay bounded, issuance is not blocked indefinitely, and dropped-line counts are reported. No disk spool or audit replay appears | AUD-006, AUD-008 |
| FLT-011 | A hanging `op`, oversized output, an authentication failure, and a stopped gate during a release or a list each end with a sanitized category, empty standard output, and exit `1`; a retry with the same certificate succeeds once the fault clears | SEC-005, SEC-017 |
| FLT-014 | A result uploaded after the request expired during review returns `conflict` with state `expired` and stores nothing, for a certificate and for a denial with a note | PRO-029, PRO-030 |
| FLT-015 | Crash, and separately drop the response, after a denial with a note commits: an identical retry returns `200`, exactly one decision exists, and the owner reads the original note | PRO-029, BRK-027, BRK-022 |

## 9. Static and documentation checks (STA)

| ID | Check | Covers |
| --- | --- | --- |
| STA-001 | `Package.swift` declares Swift 6 language mode and iOS 18; the repository contains no Xcode project | IOS-001, IOS-003 |
| STA-002 | `build.sh` contains no team ID, bundle ID, or identity literal, prints the policy digest, and exits non-zero with a clear message when inputs are missing | IOS-002 |
| STA-003 | Operator and product documentation contain the required statements on certificate limits, what a shell certificate grants, multiplexing, key deletion in `mint`, the vault gate trust boundary, the rule against running the vault gate where agents can obtain root-equivalent access, repeat use and secret expiry, the independent recovery path and the release account, accepted shell persistence, principal prefixes and host principals files, requester-chosen source addresses and what `0.0.0.0/0` means, that a principal is not a login user and the host decides which accounts exist, that an absent guardrail is not automatic approval, and broker-supplied destination limitations (including already-known attacker-controlled hosts and fabricated output), system-logger retention, possible audit loss between commit and stdout emission, and evidence limits | SSH-002, SSH-006, SSH-015, SSH-016, SSH-017, MNT-007, SEC-002, SEC-011, SEC-013, AUD-005, AUD-008, AUD-017 |
| STA-004 | The operator guide covers fingerprint comparison with `ssh-keygen -lf`, rollout order, rotation, independent recovery using a protected key or console, the separation of host certificates, and host-key provisioning on requester machines | SSH-009, SSH-010, SSH-011, SSH-013, SSH-014, MNT-006 |
| STA-005 | App sources export key material only from public keys, and no logger call interpolates a reason, denial note, label, signature, body, or token type | IOS-006, IOS-034 |
| STA-006 | The built bundle's display name is Roger with no suffix; its bundle identifier and the keychain tag constants equal the configured and specified values and contain no display-name text; every icon asset is generated from `Resources/Logo.svg`; `build.sh` and the scripts it calls invoke no third-party renderer | IOS-037, IOS-002 |

## 10. Device tests (E2E)

The cases are specified in the [device E2E scenario](e2e-device.md). They cover what only hardware can show:

| Stage | Cases | Subject |
| --- | --- | --- |
| 1 | E2E-101 to E2E-116 | Build and install, name and icon, enclave keys, biometrics, offline issuance, host enrollment, guardrails, policy change by rebuild |
| 2 | E2E-201 to E2E-218 | Pairing, online issuance, the main screen, denial notes, Settings, lifecycle faults, audit correlation |
| 3 | E2E-301 to E2E-307 | Push notifications and their appearance |
| 4 | E2E-401 to E2E-405 | Secret release through the vault gate |
| 5 | E2E-501 to E2E-505 | Rotation, revocation, recovery |

## 11. Continuous integration

| Job | Runs | Blocks merge |
| --- | --- | --- |
| Swift | `swift build`, `swift test` | Yes |
| Go | Format check, `go vet`, static analysis, vulnerability check, `go test -race -shuffle=on ./...` | Yes |
| Fault | `go test -race -tags faultinject ./...` | Yes |
| Interop | Fixture regeneration with no diff; IOP group with Docker | Yes |
| Static | STA group | Yes |
| Fuzz | Each fuzz target for a fixed budget on a schedule | Reports only |
| Device | E2E scenario, run by hand | Required at each milestone exit |

CI never has access to a real APNs key, a real 1Password token, or a phone. Jobs that need them are manual and use the developer's own test credentials.

## 12. Evidence

Each E2E run and each milestone exit records: the commit, tool versions (`swift --version`, `go version`, `ssh -V`, iOS version, phone model), the case IDs run, pass or fail for each, and the supporting output. Latency figures from push tests are reported as the median and the worst observed value. Rogers advertises no guaranteed bound.

Evidence is kept per request: the request, the decision, the certificate or the denial note the agent received, and the host's log lines for it. A broker response or an on-screen success message is not evidence of a login; the host's log is. The spike's recorded runs are not milestone evidence.
