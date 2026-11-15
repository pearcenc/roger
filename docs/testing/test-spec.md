# Test specification

This document defines how Roger is tested: the levels, the harnesses, the fixtures, and a catalog of test cases. Every requirement in the [specification](../spec/00-overview.md) is covered by at least one case here or in the [device E2E scenario](e2e-device.md). The "Covers" column gives the traceability.

This catalog specifies target assertions across milestones; it is not itself a
passing-evidence claim. M1/M2 evidence is linked from the overview, and the
[M3 software exit and case map](m3-evidence-2026-11-14.md) record the implemented
SSH, broker and APNs portions. M5 secret cases and M6 lifecycle drills retain
their own gates. Spike findings remain design evidence only. The decisive
checks include real `sshd` authentication and, for M5, a real 1Password read on
a real phone.

## 1. Levels

| Group | Level | Runs on | Command |
| --- | --- | --- | --- |
| SWT | Swift unit tests of `RogerCore` with a software signer and a fake vault reader, and of the `OnePasswordCore` host with a stub core | macOS | `swift test` |
| GOT | Go unit tests, including fuzz seeds | macOS, Linux | `go test -race -shuffle=on ./...` |
| IOP | Interoperability with OpenSSH and between Swift and Go | macOS with Docker | `ROGER_INTEROP=1 swift test` and `ROGER_INTEROP=1 go test ./...` |
| INT | Broker integration: in-process server, real SQLite, fake phone | macOS, Linux | `go test -race ./internal/...` |
| FLT | Fault injection | macOS, Linux | `go test -race -tags faultinject ./...` |
| STA | Static and documentation checks | macOS, Linux | `./scripts/check-static.sh` |
| E2E | Physical iPhone, real broker, disposable `sshd`, a real 1Password test vault | Developer's phone and Mac | [Device E2E scenario](e2e-device.md) |

The simulator proves nothing about the Secure Enclave. Every claim about enclave keys, biometrics, token custody, the real 1Password core on a phone, or push is settled only by an E2E case.

## 2. Harnesses

| Harness | Location | Purpose |
| --- | --- | --- |
| Software signer | `Tests/RogerCoreTests/Support` | CryptoKit P-256 implementation of `P256MessageSigner`; injectable failures |
| Fake vault reader | `Tests/RogerCoreTests/Support` | A `VaultReading` implementation that answers from fixture items and overviews, counts its reads, and can fail with every error category |
| Stub core | `Tests/OnePasswordCoreTests/Support` | A small WebAssembly module, assembled by the test from text, with the entry points and imports of the 1Password core; it records the calls it receives, asks the host for scripted HTTP requests, and can trap, hang, or flood output. The pinned real core is used as well where a case says so; no test gives it a real token |
| Fake phone | `internal/testutil/fakephone` | Speaks the phone protocol with software P-256 keys; builds certificates with `golang.org/x/crypto/ssh` and seals results with `crypto/hpke`, independently of the Swift encoder and the Swift sealing |
| Disposable `sshd` | `test/sshd/` | Docker image with OpenSSH server, `TrustedUserCAKeys`, principals files, a KRL, and verbose auth logging |
| Fake APNs | `internal/testutil/fakeapns` | HTTP/2 test server that records requests and returns scripted APNs responses |
| Fault points | `internal/testutil/fault`, tag `faultinject` | Named points that crash, delay, or fail the process on demand |
| Device scenario driver | `scripts/e2e.sh` | One command each to start the disposable containers, create requests through `roger`, wait for each decision, and collect per-request evidence, so that the person at the phone only opens the notification, reviews, and decides. It drives the real broker and `roger` and reimplements neither |

Fault points are selected with `ROGER_FAULT=<name>[:count]` in a binary built with the `faultinject` tag (BRK-025):

| Fault point | Effect |
| --- | --- |
| `result.after-commit.crash` | Exit immediately after a phone result commits, before the response |
| `result.after-commit.drop-response` | Close the connection after a phone result commits, without a response |
| `audit.write.fail` | Fail the stdout log write after a state transaction commits |

## 3. Fixtures and vectors

`fixtures/generate.sh` regenerates all fixtures with the installed `ssh-keygen`. It creates throwaway CA and leaf keys in the git-ignored directory `fixtures/.keys/` and commits only public material.

| Fixture set | Contents |
| --- | --- |
| `fixtures/certs/valid/` | Certificates issued by `ssh-keygen` from a software P-256 CA for an Ed25519 leaf, starting from `-O clear`, in the shell shape with one and with several source addresses |
| `fixtures/certs/malformed/` | Mutations: truncated lengths, length overruns, trailing bytes, duplicate and unsorted options, a forwarding extension, a `force-command` option, empty principals, host type, zero serial, non-empty reserved field, wrong CA key type, altered signature |
| `fixtures/der/` | ECDSA DER signatures with high-bit `r` and `s`, short `r` and `s`, and malformed encodings, each with the expected mpint bytes or rejection |
| `fixtures/vectors/` | Canonical-message vectors as JSON: typed inputs, expected message bytes, and a signature with its public key, for the three signed domain tags, with certificate intents that carry one and several source addresses and secret intents with and without an item; valid and invalid `sourceAddresses` arrays; sealing vectors for a release and a list, each with a throwaway recipient key pair, the request fields, the expected `info` bytes, a sealed result, and its plaintext |
| `fixtures/policy/` | Valid and invalid phone policy files, each valid one with its expected digest, including guardrails that are absent, `null`, empty, and populated with several entries, and policies with no, one, and two vault entries |
| `fixtures/manifest/` | Valid and invalid host manifests and requester registries, with `accounts` lists absent, empty, and populated, and with vault entries |
| `fixtures/onepassword/` | Synthetic items and item overviews in the JSON form the 1Password core returns, including extra properties, notes, sections, one-time-password fields, file attributes, duplicate item names, an item over the size limit, and canary values |

Rules:

- No fixture contains a real CA private key, a real 1Password token, or real vault data. Token-shaped strings in tests are synthetic and open nothing.
- Canonical-message vectors are generated by the Go implementation and consumed by Swift, and a second set is generated by Swift and consumed by Go. Each side must reproduce the other's bytes.
- Secret-bearing tests use canary values of the form `ROGER-CANARY-<random>`. Leak scans search for the raw value, its base64 and hex forms, its SHA-256 in hex, and any 8-byte fragment.
- Denial-note tests use the same canary form for the note text, so that the same leak scans cover logs, audit events, and push payloads.
- A simulated request, such as a mock secret approval used to try a screen, is labeled as a simulation wherever it appears, runs outside the app's request path, cannot cause a certificate to be signed or a vault to be read, and is evidence for no case here. Secret release is tested only through the release pipeline: with the fake vault reader below the device level, and with the real core, a real token, and a synthetic test vault in the device scenario.
- Deterministic software tests stay separate from the checks that need a person and a device. Biometrics, token custody, a real 1Password read, APNs delivery, and notification appearance are E2E cases. No test below the device level contacts 1Password.

## 4. Swift unit tests (SWT)

| ID | Test | Covers |
| --- | --- | --- |
| SWT-001 | Wire primitives round-trip; decoder rejects truncation, overrun, trailing bytes, and negative, zero, or non-minimal mpints | PRO-006 |
| SWT-002 | Public-key blobs: both algorithms round-trip; compressed or off-curve points, wrong lengths, other algorithms, and trailing data are rejected | PRO-007 |
| SWT-003 | Fingerprints equal `ssh-keygen -l` output for fixture keys; base64 fields use standard padding | PRO-002 |
| SWT-004 | With injected nonce, serial, and times, the encoder's prefix equals the expected bytes for the shell shape; key ID and single principal are as specified; every certificate carries `source-address` and `permit-pty`; no other option appears, whatever the policy file contains | PRO-008, PRO-013, SSH-001, SSH-002 |
| SWT-005 | Options are sorted and unique; valued options nest correctly; the decoder rejects unknown names, `force-command`, the OpenSSH forwarding and `permit-user-rc` extensions, custom names such as `max-uses`, flags with data, and bad nesting; the encoder has no way to emit them | PRO-009, SSH-005 |
| SWT-006 | DER-to-mpint conversion matches `fixtures/der/`; long-form lengths, trailing bytes, negative, zero, non-minimal, and oversize integers are rejected | PRO-010 |
| SWT-007 | The strict decoder accepts every valid fixture and rejects every malformed fixture with the expected reason | PRO-011 |
| SWT-008 | Certificate text form round-trips; a blob over 4096 bytes is rejected | PRO-012 |
| SWT-009 | Each message builder emits its domain tag; a signature made for one tag fails verification under each of the others; a certificate intent does not verify as a secret intent, nor the reverse | PRO-014 |
| SWT-010 | Application signature parsing accepts 64 bytes and rejects other lengths, zero components, and components not below the group order | PRO-015 |
| SWT-011 | Certificate intents with one and several source addresses, and secret intents with and without an item, equal the Go-generated vectors; the account and every source address are covered in the one, and the recipient key, the item ID, and the item name in the other | PRO-024, PRO-043, PRO-047, PRO-049 |
| SWT-013 | Intake rejects oversized input, unknown and duplicate members, unsupported `v`, private-key text, invalid identifiers, and reasons with control characters; for a certificate request, non-Ed25519 leaf keys, a missing or invalid account, and missing source addresses; for a secret request, a recipient key that is not 32 bytes, half an item, and invalid item names; a member of the other kind of request is rejected; no missing member is defaulted | PRO-001, PRO-004, PRO-005, PRO-049, IOS-009 |
| SWT-014 | A requester absent from policy, or a bad intent signature, yields a review state that offers only Deny and shows "Unknown requester"; so does a signed request whose account was changed, or whose source addresses were changed, added to, removed from, or reordered; the result is the same whether or not the policy has guardrails | IOS-010, PRO-024 |
| SWT-015 | The account and the source addresses come only from the verified request, and the principal only from the policy prefix and that account; a host absent from policy, or a requester not listed for the host or vault entry, is rejected; a request for a `vault` entry never reaches the certificate encoder or the signer; a secret request with no item resolves to a list, and one with half an item is rejected | IOS-011, PRO-043 |
| SWT-016 | Every certificate emits `source-address` with exactly the requested CIDRs in the requested order; the encoder never adds, drops, widens, or narrows one; a request for `0.0.0.0/0` encodes `0.0.0.0/0`, and nothing else produces it | SSH-003 |
| SWT-017 | Time rules: clock skew, a passed deadline, a `createdAt` in the future, and a lifetime outside 30 to 300 seconds each refuse approval, for a certificate request and a secret request alike; certificate validity is 300 seconds, backdated 60 seconds from approval time; no request member changes it | IOS-012 |
| SWT-018 | Nonce and serial come from the injected random source; a zero serial is regenerated | IOS-013 |
| SWT-019 | The review model is built from the values that will be encoded; a request member outside the intent, or display text that disagrees with them, never changes what the model shows | IOS-014 |
| SWT-020 | On approval the prefix is encoded once and decoded; an injected encoder fault that alters any field, or a validity window of the wrong duration, aborts before the signer is called | IOS-015 |
| SWT-021 | A signer that returns a signature from another key, a malformed signature, or a signature over other bytes produces no artifact | IOS-016 |
| SWT-022 | A stored signed artifact is re-sent unchanged on retry and the signer is not called again; a cancelled prompt stores nothing and a later approval of the same request succeeds | IOS-017 |
| SWT-023 | Deny calls no signer and decides nothing until the dialog confirms; validation and policy failures map to the specified denial codes | IOS-018 |
| SWT-024 | The review state machine follows the diagram in 02 section 12, including biometric cancel, key invalidation, lockout, the denial dialog and its cancel, withdrawal on refresh, upload rejection after signing, and, for a secret request, the read, its failure back to review, its denials, and the sealed states, including a deadline that passes unacknowledged | IOS-008, IOS-021 |
| SWT-025 | Control characters and bidirectional overrides are replaced with a placeholder; long values report that they are truncated and expose their full content | IOS-022 |
| SWT-026 | The shell review model contains every item IOS-019 lists, with the login user and each source CIDR in the primary section and never behind a disclosure; a list of 32 CIDRs is shown whole; `0.0.0.0/0` is labeled as any source address and the model never calls that certificate source-restricted; the reason is labeled requester-supplied; no member originates from the broker; Approve needs no acknowledgment; duplicates are flagged | IOS-019, IOS-020 |
| SWT-027 | The release review model has the title, vault entry, item name, item ID, requester, and reason, the statement that approving reads the item on this phone and sends it encrypted, and the statement that released values stay valid until changed in 1Password; it has no field data, no expiry other than the request's time remaining, and no login user, source address, principal, or certificate detail | IOS-023, SEC-011 |
| SWT-028 | Building and showing a secret review calls no vault reader, no token store, and no network; after approval the fake reader is called exactly once, with the vault ID from policy and the item ID from the request, whatever other text the request holds; a request cannot change the vault ID; a second approval path for a request with a stored sealed result calls nothing | IOS-024, IOS-046, SEC-003, SEC-009, SEC-010 |
| SWT-029 | Typed broker URL validation: accepts an HTTPS origin and normalizes a lone trailing slash; rejects oversize, non-HTTPS, user info, paths, queries and fragments | PRO-036, IOS-025 |
| SWT-030 | The CA public key export is one line of OpenSSH public-key text whose fingerprint equals `ssh-keygen -lf` on it; the export type has no private-key member | IOS-027 |
| SWT-031 | Policy validation rejects every invalid fixture, including a guardrail CIDR that is non-canonical or repeated, an invalid or repeated guardrail account, a host naming an undefined requester, a `vault` entry without a `vaultId`, a legacy `principalPrefix` member or a `vault` entry with a guardrail, an `ssh` host with a `vaultId`, a token-like member, and any profile, validity, or option member; guardrails that are absent, `null`, and empty all validate; each valid fixture's digest equals the recorded one; bundled guardrails cannot be replaced by an enrollment; new requester trust is created only by explicit phone approval | PRO-040, IOS-032 |
| SWT-032 | The certificate intent is verified in the configured HTTPS audience. Approval-file import and certificate-return share sheets are absent; legacy wire fixtures never enable an app workflow | PRO-041, IOS-033 |
| SWT-033 | The HTTP authentication message equals the vectors for requests with and without a body or query | PRO-017 |
| SWT-034 | History records distinguish never signed, signed but not delivered, and delivered, and a denial recorded from a denial delivered; a record holds the account, source addresses, and any denial note, and for a secret request the vault entry, the item ID and name, each read's outcome or category, and the sealed result's digest; the record type cannot hold a secret value, a list, a sealed result, or a token; the main-screen model reads no history | IOS-031, SEC-019 |
| SWT-035 | A script confirms that `RogerCore` sources import only Foundation and CryptoKit and that `OnePasswordCore` sources import only Foundation, WasmKit, CryptoKit (module digest) and Security (system random bytes); neither library imports the other | IOS-001 |
| SWT-036 | The list review model has the title **List 1Password item names**, the vault entry, requester, and reason, the statement that every item name is read and sent encrypted and that no value is released, and no item; no model that the views read can hold an item name from a list | IOS-036, SEC-006 |
| SWT-037 | Source-address validation accepts canonical IPv4 CIDRs in canonical order, including overlapping ones; it rejects a missing or empty array, more than 32 entries, a repeat, a wrong order, leading zeros, set host bits, a prefix over 32, a missing prefix, and an IPv6 CIDR; nothing is sorted or repaired; results equal the shared vectors | PRO-047, PRO-004 |
| SWT-038 | Guardrails: absent and `null` permit every valid account or CIDR and still require a decision; an empty list refuses everything; accounts match exactly; a requested CIDR passes when equal to or inside an allowed range and fails when wider or only overlapping; one failing CIDR refuses the whole request; several allowed entries are honored; a guardrail never changes an encoded value, shape, or validity | SSH-016, IOS-011 |
| SWT-039 | The principal equals the host's unique `id`, a colon, and the account; the request type has no principal member; two hosts' principals for the same account differ | SSH-017, SSH-001 |
| SWT-040 | The queue model presents the empty state for no request, the review itself for one, and a list for several, for shell, release, and list requests alike; selecting opens a review and back returns to the list; after each completion the presentation is the one for the remaining count; no presentation includes history or a result step | IOS-038, IOS-039 |
| SWT-041 | Refresh reconciles by request ID: a reordered list keeps the selection; a selected request that is gone, decided, or expired leaves the review with a reason; a refresh during `Authorizing` or `Reading`, or with the denial dialog open, changes no value of the request being decided, and the outcome is reported when that operation ends | IOS-040 |
| SWT-042 | Denial dialog: opening it decides nothing; cancel returns to `Reviewing` with Approve available; an empty or whitespace-only note is omitted from the upload body; a note with non-ASCII text and line breaks is sent byte for byte; a note of 4097 bytes cannot be confirmed; the decision and note are persisted before the upload; no signer is called; the same holds for shell, release, and list requests | IOS-041, PRO-005, PRO-048 |
| SWT-043 | After a confirmed denial Approve is never offered again; a failed upload keeps the recorded note and a retry sends the identical body; expiry or a decision elsewhere while the dialog is open closes off confirmation and sends nothing; a `conflict` answer shows the broker's state and keeps the local record; no path from the denial states reaches `Authorizing` or `Signed` | IOS-042 |
| SWT-044 | The delivery model keeps signed or sealed, persisted, and acknowledged apart; no state or user-facing string says that a login happened or that a requester received a secret; a request is complete only on acknowledgment; a failed delivery keeps the artifact in a retry state, and a retry calls no signer and no vault reader | IOS-021, IOS-017 |
| SWT-045 | The settings model reports a connection only after a successful request and clears it on a failure; an untested broker is not connected; broker push configuration, notification permission, APNs token, broker acceptance, and APNs environment are separate values; pairing readiness requires all configured conditions, and denied permission or token failure leaves registration usable with foreground guidance; guardrails are reported per host and requester, with an explicit unrestricted statement; each vault entry reports its vault ID and whether a token is enrolled, when, and whether it is invalidated; the pinned core's version and digest are reported; the model exposes no private key, credential, 1Password token, or device token | IOS-043 |
| SWT-046 | Sealing: the `info` bytes equal the vectors for a release and a list; a sealed result opens with the vector's recipient key to the exact plaintext; two seals of one plaintext differ; a result does not open under another request ID, vault entry, item ID, or item name; a recipient key of the wrong length is refused | PRO-050 |
| SWT-047 | Release pipeline with the fake reader: the deadline is checked again, then one read, the name comparison, the projection, the size check, the seal, a durable write, and the upload, in that order; a fault at each step stops everything after it; nothing is uploaded before the sealed result is stored; a transport retry sends the stored bytes and calls no reader; the stored sealed result is deleted on acknowledgment, on a reported expiry, and at the deadline, and its digest stays in history; a result unacknowledged at the deadline leaves the queue recorded as read and not delivered; the plaintext is written to no store | IOS-047, SEC-010, SEC-018 |
| SWT-048 | The release projection of a fixture item with extra properties holds the item's ID, name, and category, its notes, and every field with its title, type, section title, and value, in provider order; it omits one-time-password fields and never includes file attributes or document contents; an item with no releasable field yields an empty list; the list projection holds only IDs, names, and categories, with duplicate names as separate entries; a projection over 32 KiB ends with `output-limit` and seals nothing | SEC-016, SEC-006, PRO-045, PRO-046 |
| SWT-049 | After approval: a differing name records the denial `name_mismatch` and a missing item `item_not_found`, each with no seal and no further prompt, and neither code is ever produced without a read; a failed list never produces a denial code; every other error category returns to the review with the category, uploads nothing, and is not retried automatically, and a new approval calls the reader again; a cancelled authorization reads nothing; a request that expires during the read seals nothing; no failure falls back to another vault, token, or item | SEC-014, SEC-017, IOS-048, PRO-046 |
| SWT-050 | Token entry accepts a string that begins with `ops_`, has no whitespace, and is 20 to 8192 bytes, and rejects every other; the enrollment model offers paste and scan and no file, URL, or broker source, clears its field after a save, and has no member that returns a stored token; a vault entry with no token, or an invalidated one, yields a review that offers only Deny and says why, and is not denied automatically; Replace and Forget each require a successful biometric evaluation with no passcode fallback, and a cancelled or failed evaluation changes nothing; forgetting a token removes that entry's token and key and nothing else; at launch a token whose `hostId` and `vaultId` pair is no longer in policy is removed, and one whose pair is unchanged is kept; a policy with no `vault` entry yields no 1Password section | SEC-020, IOS-045, IOS-046, IOS-049 |
| SWT-051 | The core host provides exactly the kernel, HTTP, random, time, and UTC-offset imports; a module that imports anything else, including a WASI function, fails to instantiate. The HTTP import refuses plain HTTP, a host outside the allowlist, look-alikes such as `evil1password.com` and `my.1password.com.example`, and every redirect, and bounds the response. A trap, a refused request, and a call past its time limit each end with an error category | SEC-023 |
| SWT-052 | Against a stub core, first use loads one interpreter and signs in once per vault entry/token generation. A second read reuses the authenticated client but requires another biometric authorization; failed or cancelled authorization invokes nothing even on a warm session. Entries cannot share clients. Token replacement/forgetting evicts the corresponding client; an authentication failure evicts without an automatic retry. A network failure may retain the client but a retry needs fresh authorization. Cleanup failure blocks further use. Invocations are only `ItemsGet` with the given vault/item IDs or `ItemsList` with the vault ID, and the client reports `darwin`. Core errors expose only categories. The pinned real core rejects a malformed token as `auth` | SEC-005, SEC-021 |
| SWT-053 | An explicit connection check calls only `overviews`, once per invocation, with the configured vault and a fixed biometric reason, and returns no provider data. An empty accessible vault succeeds. Invalid vault syntax invokes no reader; a response for another vault fails. Reader failure is propagated with no automatic retry. Existing SDK authorization tests ensure a cancelled gate invokes nothing even on cached sessions. UI/device checks cover per-tap biometrics, sanitized status, replacement/forget clearing and no publication. | IOS-052, SEC-021 |

## 5. Go unit tests (GOT)

| ID | Test | Covers |
| --- | --- | --- |
| GOT-001 | Wire primitives round-trip and reject malformed input; fuzz test with seed corpus | PRO-006 |
| GOT-002 | Key blob parsing and fingerprints match fixtures; unsupported algorithms rejected | PRO-002, PRO-007 |
| GOT-003 | Each identifier type's parser enforces its grammar at the boundaries | PRO-004 |
| GOT-004 | Strict JSON decoding rejects unknown members, duplicate members, trailing data, oversize bodies, and unsupported versions | PRO-001 |
| GOT-005 | Reason and item-name bounds; control characters rejected; a denial note is accepted with line breaks and non-ASCII text up to 4096 bytes and rejected when empty, whitespace-only, longer, or not valid UTF-8 | PRO-005, PRO-048 |
| GOT-006 | API types encode times as integers and serials and sequences as decimal strings | PRO-003 |
| GOT-007 | `sshcert` accepts valid fixtures and rejects each malformed fixture, including ones the underlying library accepts | PRO-009, PRO-010, PRO-011, PRO-012 |
| GOT-008 | Canonical messages for the three signed domain tags match the vectors; verification under a wrong tag fails, and a certificate intent does not verify as a secret intent | PRO-014, PRO-024 |
| GOT-009 | Raw P-256 signature verification rejects wrong lengths and out-of-range components | PRO-015 |
| GOT-010 | `Authorization` header parser with fuzzing; a header with a fourth parameter is rejected; checks run in the specified order; skew is enforced | PRO-017 |
| GOT-011 | Domain errors map to the specified codes and statuses; messages never contain bodies | PRO-018 |
| GOT-012 | Manifest validation rejects every invalid fixture, including an unknown `kind`, an `ssh` host without an address, and a `vault` entry with an address, a port, or an `accounts` list; an absent or `null` `accounts` list permits any valid account and an empty one permits none; digest is over exact bytes | PRO-038 |
| GOT-013 | Single config validation rejects legacy `configDir`, a `requesters` member, missing/null hosts, unknown host fields, invalid host fields and duplicate IDs; no sibling file is required; requester access comes only from approved durable enrollment and host account restrictions | PRO-038, PRO-039, BRK-002, BRK-009 |
| GOT-014 | Configuration loading fails on unknown members, including a leftover `audit` block, on missing values, a non-HTTPS origin, and unreadable files, naming the field | BRK-002 |
| GOT-015 | A non-loopback listen address is refused, and no flag lifts the refusal | BRK-003 |
| GOT-016 | Startup refuses group- or world-accessible state, configuration, and private files; created files are `0600` and directories `0700` | BRK-005 |
| GOT-017 | Secret-holding types redact under `slog` and `%v`; the APNs key is read once and appears in no log, audit event, or error; broker configuration rejects any member for a 1Password credential | BRK-024, BRK-026 |
| GOT-018 | Store migrations apply once; WAL and foreign keys are active; each transition's compare-and-set returns a conflict when the state has moved | BRK-006, BRK-015, PRO-030 |
| GOT-019 | Atomic file writes leave no partial file after a simulated crash; an existing phone key file with different content is not overwritten | BRK-007 |
| GOT-020 | First-phone bootstrap and its default route persist across restart; an existing installation stays closed on upgrade; revoking or deleting the phone never reopens bootstrap or selects another default | BRK-011, PRO-026, PRO-028 |
| GOT-021 | The APNs client sends the exact payload and headers, reuses its provider token within the allowed window, marks invalid tokens, and stops retrying at three attempts or the deadline | BRK-020, PRO-042 |
| GOT-025 | Audit events carry the full envelope; builders accept only allowlisted typed fields; untrusted strings are escaped and bounded | AUD-002, AUD-013 |
| GOT-026 | No event builder accepts a display name, label, item name, reason, or denial note, and no configuration member adds one | AUD-014 |
| GOT-027 | Services emit complete JSON objects on stdout through a serialized writer; process IDs differ across restarts and sequences increase within a process; no audit table, spool, cursor, stream/prune command, or log file exists | AUD-001, AUD-002, AUD-006 |
| GOT-028 | Rejected-request events are suppressed to one per window with a repeat count, verified under `synctest` | AUD-015 |
| GOT-029 | Audit events are emitted at every log level; structured operational logs go to stdout and plain-text diagnostics to stderr; the standard output of `roger secrets list` contains only the list plaintext, and `roger secrets exec` writes no value of its own accord; a value it relays from the command is redacted when 8 bytes or longer | AUD-001, AUD-016 |
| GOT-030 | `roger identity init` creates a `0600` key in a `0700` directory and refuses to overwrite | MNT-001 |
| GOT-031 | `roger` refuses an over-permissive configuration or identity file; its configuration rejects a `trustedCAs` member, and no `roger` package verifies a CA signature | MNT-002 |
| GOT-032 | Each request gets a new leaf key in a new `0700` directory; the creation body contains only the public key | MNT-003 |
| GOT-033 | The certificate check in `roger` rejects an unparseable certificate, a host certificate, a foreign leaf key, a wrong key ID, and an out-of-window time, and deletes the key each time; it does not inspect the principal or the options | MNT-005 |
| GOT-034 | The `ssh` argument vector contains the identity, certificate, `-F none`, `IdentitiesOnly=yes`, `IdentityAgent=none`, `PreferredAuthentications=publickey`, `PubkeyAcceptedAlgorithms=ssh-ed25519-cert-v01@openssh.com`, `BatchMode=yes`, `ControlMaster=no`, `ControlPath=none`, `AddressFamily=inet`, `HostKeyAlias=<hostId>` for the requested host, `UserKnownHostsFile=` the configured file, `GlobalKnownHostsFile=none`, `StrictHostKeyChecking=yes`, and `CheckHostIP=no`, and no other option that changes host-key checking; the requested host ID is the alias; `roger` refuses to run when the known-hosts file is missing or writable by group or other, and never writes to it; user arguments are passed as separate elements; the certificate is written atomically to both `<keyfile>-cert.pub` and the identity public half `<keyfile>.pub`, so certificate-only authentication can still load the corresponding private key | MNT-006, MNT-008, SSH-015, PRO-047 |
| GOT-035 | Key directories are removed on exit and on each handled signal; directories older than one hour are swept at startup | MNT-007 |
| GOT-036 | Each outcome produces its specified exit code | MNT-011 |
| GOT-037 | `roger secrets list` prints IDs, names, and categories only; `exec` requires `--name`, at least one binding, and a command, and requires `--vault` when two vault entries are listed; no command or option prints a released value of its own accord, to a terminal or otherwise; neither command starts `ssh` or writes a list, an item, or a key to disk outside MNT-015's value directory; a denial, an expiry, and a result that does not open each print no value, start no command, and exit non-zero | MNT-009 |
| GOT-048 | `exec` bindings: an invalid or repeated `VAR` is refused before any request is created; `FIELD` resolves by `id`, then by a unique label; an unknown field or an ambiguous label ends with exit `4` and runs nothing. A test child sees each `--env` value in its environment and each `--file` path holding exactly the value with mode `0600` in a `0700` directory; `roger`'s own environment holds no value. The child's argument vector reaches it unchanged, with no shell. A child that prints a bound value of 8 bytes or more, including one split across two writes, has it replaced with `[roger:redacted]` on both streams; a shorter value passes through, after a warning on standard error that names the binding and not the value. An `--env` value containing a NUL byte is refused with exit `4` and nothing runs; the same value through `--file` arrives intact. `roger`'s standard error before the child starts holds the item ID, the name, and the sealed result's digest and no value. The child runs in its own process group: a forwarded `SIGTERM` reaches a grandchild too; a child that ignores it is killed 10 seconds later, or at once on a second signal, and so is a grandchild that ignores it and holds the output open after the child has exited, and a child that closes both output streams and ignores it. Under a pseudo-terminal as standard input, a child that reads a line from the terminal receives it and is not stopped, and the terminal's foreground group is `roger`'s again after `roger` exits. A background grandchild that keeps the output open keeps `roger` waiting until it exits. Exit statuses: the child's code on normal exit, `128` plus the signal number when it is killed, `127` for a missing command, `126` for one that cannot be executed. On every one of these paths the value directory is gone when `roger` exits; abandoned directories are swept at startup | MNT-015, MNT-011, MNT-007 |
| GOT-038 | A release build contains no fault-point symbols and ignores the fault environment variable; the `faultinject` build compiles | BRK-025 |
| GOT-039 | `go.mod` requires only approved dependencies; both binaries build with `CGO_ENABLED=0` for each target platform; `roger-broker` does not import `internal/sealed`; no package imports a 1Password SDK, runs `op`, or defines a 1Password credential type | BRK-001, SEC-001 |
| GOT-040 | No broker package calls a certificate-signing function, holds a CA private key type, or holds an X25519 private key type; a certificate request whose key member is not a bare `ssh-ed25519` public key is rejected | BRK-018 |
| GOT-043 | Source-address validation equals the shared vectors of SWT-037 case for case | PRO-047, PRO-004 |
| GOT-044 | `roger` takes source addresses from `--source`, then from its configuration for the host, and exits `1` without a network call when neither gives one; it rejects a non-canonical CIDR without correcting it, orders the set and drops exact repeats before signing, and never adds `0.0.0.0/0` | MNT-012 |
| GOT-045 | On a denial `roger` exits `2` with empty standard output; standard error carries the denial code and, when present, the note, labeled and byte-exact apart from control characters; an escape sequence in the note is printed as a placeholder; the note reaches no shell, file, or log | MNT-013, MNT-011 |
| GOT-046 | Opening a sealed result: the `info` bytes equal the vectors; the vector results open to their plaintexts; a wrong key, a changed request ID, vault entry, item ID, or item name, a truncated result, and an altered byte each fail | PRO-050, MNT-014 |
| GOT-047 | Each secret request gets a new X25519 key pair; the creation body holds only the public half, as `recipientKey`, and no leaf key, account, or source address; the private half is written to no file and is overwritten when the request ends in success, denial, expiry, or interruption; `info` is built from the request `roger` sent; a plaintext with an unknown member, or with an item ID or name other than the ones requested, is discarded with exit `4` and no output | MNT-014, MNT-011, PRO-049 |

## 6. Interoperability tests (IOP)

| ID | Test | Covers |
| --- | --- | --- |
| IOP-001 | A Swift-encoded certificate signed by the software CA is listed by `ssh-keygen -L` with fields equal to an `ssh-keygen`-issued reference | PRO-008, PRO-009 |
| IOP-002 | The same certificate authenticates to the disposable `sshd`; a modified signature and a different CA both fail | PRO-010, SSH-001 |
| IOP-003 | One thousand signatures from `SecKeyCreateSignature` on a software P-256 `SecKey` convert to mpints that `ssh-keygen` and `sshd` accept, including high-bit and short values | PRO-010, IOS-016 |
| IOP-004 | Go accepts every Swift-produced certificate and rejects every malformed fixture; Swift's strict decoder accepts every `ssh-keygen` fixture | PRO-011 |
| IOP-005 | Go and Swift reproduce each other's canonical-message bytes and verify each other's signatures for both kinds of intent, with one and several source addresses and with and without an item, and for HTTP authentication; each side builds the same sealing `info` bytes | PRO-014, PRO-015, PRO-024, PRO-047, PRO-049, PRO-050 |
| IOP-006 | Scope matrix on `sshd` with a shell certificate: the intended host, account, and source succeed and get a PTY; a certificate with two CIDRs authenticates from each and from nowhere else; a different host principal, account, or source fails, as does an account with no principals entry for the derived principal; so do an expired certificate, altered options, the wrong private key, and an unknown critical option; port, agent, and X11 forwarding are each refused | SSH-001, SSH-003, SSH-005, SSH-008, SSH-017 |
| IOP-008 | A leaf revoked by serial in the KRL cannot log in; a KRL preflight (`ssh-keygen -Q -l -f`) rejects an empty `RevokedKeys` file (OpenSSH `sshd -t` alone accepts it); `sshd -T -C` shows the intended directives | SSH-007, SSH-012 |
| IOP-009 | A session opened before certificate expiry survives it, and the same certificate authenticates twice within its validity; both are recorded as known limits | SSH-006 |
| IOP-010 | Two consecutive `roger ssh` runs produce two authentications in the `sshd` log and no control socket | SSH-015, MNT-006 |
| IOP-011 | A result sealed by Swift with CryptoKit opens in Go with `crypto/hpke`, and a result sealed by the Go fake phone opens in Swift, for a release and a list, at the smallest and the largest plaintext sizes; each side rejects the other's result under a changed `info` | PRO-050, MNT-014 |
| IOP-014 | With the target's host key absent from `roger`'s known-hosts file and no terminal, again with a different key recorded under its host ID, and again with the correct key present only in `~/.ssh/known_hosts`, `roger ssh` fails before authentication, prints no session output, and exits with the status of `ssh`; the target's log shows no accepted login | MNT-006 |
| IOP-016 | Two `sshd` instances with different host keys, each recorded under its own host ID. A broker that gives host A's address for a request naming host B makes `roger ssh` fail before authentication with a host-key error; the instance at A's address logs no accepted login and receives no session input. A broker that gives a changed address for host B, at which B's own key answers, succeeds | MNT-006 |
| IOP-015 | A broker that returns a well-formed certificate for `roger`'s leaf key signed by a CA the target does not trust: `roger`'s checks pass, `sshd` refuses the login, and `roger` exits with the status of `ssh`. Repeat with a usable unrelated identity in the user's SSH configuration, a reachable agent containing a usable key, the bare ephemeral key authorized at the server, and password/keyboard-interactive authentication enabled: no fallback succeeds and no prompt appears | MNT-002, MNT-006 |

## 7. Broker integration tests (INT)

| ID | Test | Covers |
| --- | --- | --- |
| INT-001 | Unsigned, mis-signed, unknown-key, revoked-key, skewed, body-tampered, and wrong-audience requests all receive the same `unauthenticated` response; a valid request replayed inside the window is accepted and changes no state; authenticating writes nothing to the database | PRO-017, BRK-008 |
| INT-002 | Forged proxy identity headers change neither authentication nor authorization, and no caller address appears in any response or stored row | BRK-004 |
| INT-003 | A phone cannot call requester routes and a requester cannot call phone routes; access is enforced inside services | BRK-009 |
| INT-004 | `GET /v1/hosts` returns only the hosts in the caller's approved enrollment, with the specified members for each kind, the accounts the caller may request or no `accounts` member when nothing restricts them, only `id`, `name`, and `kind` for a vault entry, and the manifest digest | PRO-020 |
| INT-005 | Request creation rejects a mismatched requester ID, out-of-range times, a lifetime over 300 seconds, a host outside the caller's registry entry, a bad intent, and a host whose CA no registered phone holds; for a certificate request, an invalid key, a missing account, missing or non-canonical source addresses, an account that the host configuration excludes, an intent that does not cover the submitted account or source addresses, and an item or a recipient key; for a secret request, a recipient key that is not 32 bytes, a leaf key, an account, or source addresses, half an item, and an invalid item name; a certificate intent for a vault entry, and a secret intent for an `ssh` host, fail verification; a secret request with no item is accepted as a list request | PRO-021, BRK-014, BRK-018, PRO-043, PRO-047, PRO-049, PRO-024 |
| INT-006 | An identical creation replay returns `200` and the current state; a different body under the same ID returns `conflict` | PRO-021 |
| INT-007 | A request is readable only by its owner; another requester gets `not_found`; a long poll returns when the state changes and no later than its bound | PRO-022, PRO-018, BRK-017 |
| INT-009 | Fresh service accepts the first registration without a setup command; concurrent registrations produce one winner and one durable default; retries are idempotent and key reuse conflicts; CA public-key export matches the phone | PRO-026, BRK-012 |
| INT-010 | After initial pairing, new phones require an explicit setup window; windows close on expiry, use and command exit; bootstrap never reopens on restart, upgrade, revocation or deletion | BRK-011 |
| INT-011 | `GET /v1/phones/me` reports the phone ID, CA fingerprint, and server time; the push token is stored and replaced; a revoked phone is `unauthenticated` | PRO-027 |
| INT-012 | An omitted manifest CA routes to the first-paired default; an explicit CA overrides it; unavailable or revoked targets fail closed without fallback; revocation expires pending work; default routing never changes phone policy or SSH host trust | BRK-013, PRO-028 |
| INT-013 | A request is visible only to the phone whose CA fingerprint the manifest names for its host | PRO-028 |
| INT-014 | The approval detail returns the exact submitted body, from which the fake phone rebuilds and verifies the intent; the response has no member the broker added about the request | PRO-024 |
| INT-015 | Result uploads with a wrong leaf, wrong CA, bad signature, wrong key ID, past expiry, or host type are rejected, audited, and leave the request pending; an otherwise valid certificate is stored whatever its principal or options | BRK-016 |
| INT-016 | An identical result retry returns `200`, for a certificate and for a sealed result; a different artifact returns `conflict`; an upload after expiry returns `conflict` with the state and stores nothing | PRO-029 |
| INT-017 | Full SSH path with the fake phone: `pending`, then `issued`; only the owner receives the certificate; reading it repeatedly changes no state and records no event | PRO-030, BRK-017 |
| INT-018 | A denial with each code moves the request to `denied` and reaches the requester; a denial with no note yields a response with no `denialReason` member | PRO-029, PRO-030 |
| INT-019 | Requests expire through the sweeper and lazily on read when the sweeper is stopped | BRK-015 |
| INT-020 | Per-requester and total pending bounds and the creation rate return `rate_limited` with `Retry-After`; pushes collapse to one per window | PRO-019, BRK-019 |
| INT-021 | The single config and its host array are read at startup; an edit has no effect until restart, which emits `config.loaded` with the complete file config digest and preserves pending requests and requester enrollments | BRK-010 |
| INT-022 | With APNs disabled or failing, requests remain discoverable; the push is scheduled only after the request commits | BRK-021, BRK-014 |
| INT-023 | `/healthz` returns only a status word, and `degraded` when the database cannot be read | BRK-023 |
| INT-024 | On shutdown, in-flight long polls end, and a restart loses no acknowledged result; logs retain only what the external logger captured | BRK-022 |
| INT-025 | Operational logs captured across a full run are one JSON object per line and contain no body, `Authorization` header, token, or canary value | BRK-024 |
| INT-026 | Driving every flow emits each required audit event exactly when its action occurs, with the required fields and precise outcomes | AUD-003, AUD-004 |
| INT-027 | `roger` completes an online request against the in-process broker; after a dropped connection it recovers with the same request ID and creates no second request | MNT-004 |
| INT-028 | Interrupting `roger` while a request is pending sends nothing to the broker; the request stays pending and then expires | MNT-007 |
| INT-029 | Online certificate path: real `roger` through authenticated HTTPS broker to Swift fake phone, then automatic result return and pinned real `sshd` login, with key cleanup | MNT-004, MNT-006, PRO-017, PRO-024, PRO-029 |
| INT-030 | Every response carries `Cache-Control: no-store`; no route accepts authentication material in a URL; clients refuse a redirect | PRO-016 |
| INT-031 | A service logger captures JSONL directly from stdout; concurrent handlers produce no interleaved or malformed lines; no broker-side replay or retention is needed; state-changing local CLI commands emit JSONL on stdout and human-readable output on stderr | AUD-001, AUD-006 |
| INT-032 | A result commits before `ssh.certificate.stored` is emitted, emission is attempted before the response, rollback emits no success event, and fetching an existing result emits no issuance event | AUD-005, AUD-007 |
| INT-040 | With no vault entry in the manifest, a secret request is rejected and SSH issuance still passes; across every broker flow, secret requests included, the broker starts no subprocess and opens no outbound connection except to APNs | SEC-001, SEC-008 |
| INT-043 | Full secret path with the fake phone and the in-process broker: `roger secrets list`, then `roger secrets exec` with an ID and name from that list and one `--env` and one `--file` binding, runs a checker that finds the canary in both, while `roger`'s own standard output and standard error hold no canary; a child that echoes the canary prints the placeholder; a requester without access to the vault entry is refused; a permitted requester can request any listed item; a `name_mismatch` denial and an `item_not_found` denial each end `roger` with exit `2` and no value; a result that the test broker replaces with one sealed for another request ends `roger` with exit `4` | SEC-008, MNT-009, MNT-014, MNT-011, PRO-039, PRO-046 |
| INT-044 | A sealed-result upload is accepted only for a secret request and only as `sealedResult`: a certificate for a secret request, a sealed result for a certificate request, both members at once, and a result under 49 or over 32,816 bytes are rejected, audited, and leave the request pending. An accepted result moves the request to `released`, and `secret.result.stored` carries the request ID, the vault entry, the item ID for a release, and the digest, and nothing else. Only the owner reads the result. After `expiresAt` the bytes are gone from the database, the digest remains, and the owner's read returns the state without `sealedResult` | PRO-051, PRO-030, PRO-022, BRK-028, BRK-017, SEC-019, AUD-003 |
| INT-049 | After release flows, a scan of the broker database, its WAL, captured service stdout, and broker logs finds no canary value in any encoding, and finds sealed results in the artifacts table only and in no log, audit event, or error; no broker package can open a stored result | SEC-018, AUD-013, BRK-006, BRK-028 |
| INT-050 | With no `accounts` list in the manifest or the registry, a request for any valid account on an enrolled host is accepted and reaches the fake phone as pending; with a list at either layer only its accounts are accepted; an empty list accepts none; the broker rejects no request for its source addresses when they are well formed | BRK-009, BRK-014, PRO-038, PRO-039 |
| INT-051 | A denial with a multi-line, non-ASCII canary note is stored with the transition and returned byte for byte to the owner by a poll and by a long poll; another requester gets `not_found`; an identical retry returns `200`; a changed, added, or removed note, or an approval after the denial, returns `conflict` and changes nothing; a note with an approval, an empty note, and an over-long note are `bad_request`; the canary appears in no audit event, operational log, push payload, or error message | PRO-029, PRO-048, PRO-022, BRK-027, BRK-017, BRK-024, AUD-014, PRO-042 |
| INT-052 | Pairing reports broker push configuration, accepts a device token and replaces changed tokens; failed uploads retry; missing push configuration leaves foreground registration usable | PRO-027, IOS-026, IOS-030 |
| INT-053 | Metadata discovery defaults off; an enabled broker accepts a complete catalog only from the active phone routed to the vault and atomically retains it across restart; invalid or incomplete publication leaves the previous snapshot intact | SEC-025, SEC-026 |
| INT-054 | A currently authorized requester reads the published catalog without an approval request, notification or vault read; unknown, pending, denied, wrong-vault and revoked-routing callers cannot read it; disabled discovery rejects reads and writes | SEC-026, SEC-027 |
| INT-055 | Catalog replacement removes entries absent from the new snapshot; responses report publication time; missing or stale metadata never causes automatic approval or 1Password access; disabled catalogs are retained but inaccessible | SEC-026, SEC-027 |
| INT-056 | Catalog publication/reads contain only the agreed metadata projection, never item values or notes; actual release still requires approval and rejects renamed/deleted items under the existing rules; logs, audit and push contain no catalog body | SEC-025, SEC-028 |

## 8. Fault-injection tests (FLT)

| ID | Test | Covers |
| --- | --- | --- |
| FLT-001 | Crash after a result commits and before the response, for a certificate and for a sealed result: after restart an identical retry returns `200` and exactly one artifact exists. Place the crash before and after stdout emission: a missing event in the former case is an explicit delivery limitation, and retry does not reconstruct it | BRK-022, PRO-029, AUD-005, AUD-007 |
| FLT-003 | When stdout writing fails, committed state remains valid and stderr receives a bounded diagnostic. Block the sink under sustained activity: buffering and write waits stay bounded, issuance is not blocked indefinitely, and dropped-line counts are reported. No disk spool or audit replay appears | AUD-006, AUD-008 |
| FLT-014 | A result uploaded after the request expired during review returns `conflict` with state `expired` and stores nothing, for a certificate, for a sealed result, and for a denial with a note | PRO-029, PRO-030 |
| FLT-015 | Crash, and separately drop the response, after a denial with a note commits: an identical retry returns `200`, exactly one decision exists, and the owner reads the original note | PRO-029, BRK-027, BRK-022 |

## 9. Static and documentation checks (STA)

| ID | Check | Covers |
| --- | --- | --- |
| STA-001 | `Package.swift` declares Swift 6 language mode and iOS 18, and pins WasmKit to an exact version as its only third-party dependency; the repository contains no Xcode project | IOS-001, IOS-003 |
| STA-002 | `build.sh` contains no team ID, bundle ID, identity, device, or profile literal; it resolves each input from the environment before `signing/local.config`; it prints the policy digest; and it exits non-zero with a message naming each missing key when inputs are missing | IOS-002 |
| STA-008 | Signing: `signing/local.config`, `signing/installed`, and downloaded profiles are git-ignored and absent from the repository; `signing/local.config.example` lists every key of IOS-002; `setup.sh` runs under `/bin/bash` 3.2, refuses to overwrite `local.config` without `--force`, and with a stubbed keychain and `devicectl` writes the team ID from the certificate subject and the bundle ID `<prefix>.roger`; `Roger.entitlements.in` holds placeholders and no identifier; the built app's signed entitlements contain exactly one keychain access group, equal to `<TEAM_ID>.<BUNDLE_ID>`; a template with a second group or an unfilled placeholder fails the build; a profile whose application identifier prefix is not the team ID is refused with the stated message; an install whose identifiers differ from the device's record is refused without `--new-identity`, before any build or profile check runs | IOS-050, IOS-051, IOS-002 |
| STA-003 | Operator and product documentation contain the required statements on certificate limits, what a shell certificate grants, multiplexing, key deletion in `roger`, the secret-release trust statement and that an extracted token works without the phone, the scope and expiry of the service account, that 1Password shows a token once, what each token enrollment path exposes, that a QR code for a token is never made with a web service, that revoking the phone, forgetting the token, or removing the app does not revoke the token and that a lost phone is answered by deleting the service account, that a new service account is wanted after a biometric change, refreshing the pinned core, that a sealed result does not prove its sender, that released values do not expire, the independent recovery path, accepted shell persistence, unique host IDs and host principals files, requester-chosen source addresses and what `0.0.0.0/0` means, that a principal is not a login user and the host decides which accounts exist, that an absent guardrail is not automatic approval, that `roger` checks host keys by host ID and that an address which does not match the host ID fails, that `roger secrets exec` keeps values out of what reads `roger`'s output unless the command prints them, that values shorter than 8 bytes or printed in another encoding are then not redacted, and that it is no boundary against the requester itself, system-logger retention, possible audit loss between commit and stdout emission, and evidence limits | SSH-002, SSH-006, SSH-015, SSH-016, SSH-017, MNT-007, SEC-002, SEC-011, SEC-024, AUD-005, AUD-008, AUD-017 |
| STA-004 | The operator guide covers fingerprint comparison with `ssh-keygen -lf`, rollout order, rotation, independent recovery using a protected key or console, the separation of host certificates, and host-key provisioning on requester machines: one line per host ID in `roger`'s known-hosts file, taken from the host itself | SSH-009, SSH-010, SSH-011, SSH-013, SSH-014, MNT-006 |
| STA-005 | App sources export key material only from public keys; no logger call interpolates a reason, denial note, label, signature, body, item value, core output, or token type; no source writes a token, a release plaintext, or a trace of the core's HTTP exchanges to a file, the pasteboard, or the screen | IOS-006, IOS-034, SEC-018 |
| STA-006 | The built bundle's display name is Roger with no suffix; its bundle identifier and the keychain tag constants equal the configured and specified values and contain no display-name text; every icon asset is generated from `Resources/Logo.svg`; `build.sh` and the scripts it calls invoke no third-party renderer | IOS-037, IOS-002 |
| STA-007 | The repository contains the pinned public 1Password core module, its upstream license and provenance under `third_party/onepassword/`, and no token. `build.sh` pins the SDK version and the module's SHA-256, fails when the vendored or staged module's digest differs, performs no SDK download, bundles the core and its license only when the policy has a `vault` entry, builds in the release configuration, prints the core's version and digest, and reads no token from its inputs. The app has no code that downloads or replaces the core at run time | SEC-022, SEC-002, SEC-001, IOS-002 |

## 10. Device tests (E2E)

The cases are specified in the [device E2E scenario](e2e-device.md). They cover what only hardware can show:

| Stage | Cases | Subject |
| --- | --- | --- |
| 1 | E2E-101 to E2E-116 | Build and install, name and icon, enclave keys, biometrics, online issuance, host enrollment, guardrails, policy change by rebuild |
| 2 | E2E-201 to E2E-218 | Pairing, online issuance, the main screen, denial notes, Settings, lifecycle faults, audit correlation |
| 3 | E2E-301 to E2E-307 | Push notifications and their appearance |
| 4 | E2E-401 to E2E-407 | Token enrollment and secret release by the phone |
| 5 | E2E-501 to E2E-505 | Rotation, revocation, recovery |

**M3 operator decision, 2026-11-14:** the recorded physical walkthrough is accepted.
All remaining stage-2/3 device checks are nice-to-have, nonblocking follow-ups,
including E2E-301 timing, E2E-307 screenshots and remaining E2E-201 variants.
Keep missing evidence labeled optional/unrun; do not report it as a pass.
M3 software hardening and GOT/INT/FLT coverage remain required. See the
[milestone decision](../spec/00-overview.md#milestones) and
[device record](m3-device-evidence-2026-11-14.md).

## 11. Continuous integration

The M0 workflow implements the initial Go and Swift gates on the self-hosted
NAS and Tart pools (the same labels as `pearce_home_money`). It builds both
languages, cross-compiles an unsigned iPhone release binary, runs synthetic
provisioning/signing checks, and verifies the initial public fixtures. The jobs
and case groups below describe the complete target suite; protocol, interop,
fuzz and device coverage arrive with their implementing milestones. See
[`fixtures/README.md`](../../fixtures/README.md) for the fixture stages. The
runner controllers and GitHub App installations must enroll this repository
before GitHub can dispatch these jobs.

| Job | Runs | Blocks merge |
| --- | --- | --- |
| Swift | `swift build`, `swift test`, with the vendored 1Password core verified first | Yes |
| Go | Format check, `go vet`, static analysis, vulnerability check, `go test -race -shuffle=on ./...` | Yes |
| Fault | `go test -race -tags faultinject ./...` | Yes |
| Interop | Fixture regeneration with no diff; IOP group with Docker | Yes |
| Static | STA group | Yes |
| Fuzz | Each fuzz target for a fixed budget on a schedule | Reports only |
| Device | E2E scenario, run by hand | Required at milestone exit, except remaining M3 stage-2/3 checks waived by the operator above |

CI never has access to a real APNs key, a real 1Password token, or a phone, and no CI job connects to 1Password. Jobs that need them are manual and use the developer's own test credentials.

## 12. Evidence

Each E2E run and each milestone exit records: the commit, tool versions (`swift --version`, `go version`, `ssh -V`, iOS version, phone model), the case IDs run, pass or fail for each, and the supporting output. Latency figures from push tests are reported as the median and the worst observed value. Roger advertises no guaranteed bound.

Evidence is kept per request: the request, the decision, the certificate or the denial note the agent received, and the host's log lines for it. For a secret request it is the request, the decision, what `roger` printed, and the phone's history entry. A broker response or an on-screen success message is not evidence of a login; the host's log is. The spikes' recorded runs are not milestone evidence.
