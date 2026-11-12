# Test specification

This document defines how Rogers is tested: the levels, the harnesses, the fixtures, and a catalog of test cases. Every requirement in the [specification](../spec/00-overview.md) is covered by at least one case here or in the [device E2E scenario](e2e-device.md). The "Covers" column gives the traceability.

No test here has been run. The design is unproven until these pass, and the decisive tests are real `sshd` authentication on a real phone, not certificate output that looks right.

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
| Disposable `sshd` | `test/sshd/` | Docker image with OpenSSH server, `TrustedUserCAKeys`, principals files, a KRL, a dispatcher script, and verbose auth logging |
| Disposable vault host | `test/vault/` | Docker image with OpenSSH server, a gate account running `rogers-vault serve`, a release account configured as in 05 section 8, and the fake `op`; the device scenario swaps in the real `op` |
| Fake APNs | `internal/testutil/fakeapns` | HTTP/2 test server that records requests and returns scripted APNs responses |
| Fault points | `internal/testutil/fault`, tag `faultinject` | Named points that crash, delay, or fail the process on demand |
| Tailing reader | `internal/testutil/tailer` | Follows audit files across rotation the way a collector does |

Fault points are selected with `ROGERS_FAULT=<name>[:count]` in a binary built with the `faultinject` tag (BRK-025):

| Fault point | Effect |
| --- | --- |
| `result.after-commit.crash` | Exit immediately after a phone result commits, before the response |
| `result.after-commit.drop-response` | Close the connection after a phone result commits, without a response |
| `audit.insert.fail` | Fail the audit outbox insert inside the transaction |
| `audit.after-append.crash` | Exit after appending to the audit file, before marking rows exported |
| `audit.dir.unwritable` | Make every audit file write fail |
| `audit.disk.full` | Report free space below the configured minimum |
| `retrieve.response.disconnect` | Close the connection while writing a response that carries a certificate |

## 3. Fixtures and vectors

`fixtures/generate.sh` regenerates all fixtures with the installed `ssh-keygen`. It creates throwaway CA and leaf keys in the git-ignored directory `fixtures/.keys/` and commits only public material.

| Fixture set | Contents |
| --- | --- |
| `fixtures/certs/valid/` | Certificates issued by `ssh-keygen` from a software P-256 CA for an Ed25519 leaf, starting from `-O clear`, one per option combination |
| `fixtures/certs/malformed/` | Mutations: truncated lengths, length overruns, trailing bytes, duplicate and unsorted options, empty principals, host type, zero serial, non-empty reserved field, wrong CA key type, altered signature |
| `fixtures/der/` | ECDSA DER signatures with high-bit `r` and `s`, short `r` and `s`, and malformed encodings, each with the expected mpint bytes or rejection |
| `fixtures/vectors/` | Canonical-message vectors as JSON: typed inputs, expected message bytes, expected digest, and a signature with its public key, for every domain tag |
| `fixtures/policy/` | Valid and invalid phone policy files |
| `fixtures/manifest/` | Valid and invalid host manifests and requester registries |
| `fixtures/op/` | Synthetic `op` output, including extra properties, one-time-password fields, attachments, duplicate item names, and canary values |

Rules:

- No fixture contains a real CA private key, a real token, or real vault data.
- Canonical-message vectors are generated by the Go implementation and consumed by Swift, and a second set is generated by Swift and consumed by Go. Each side must reproduce the other's bytes.
- Secret-bearing tests use canary values of the form `ROGERS-CANARY-<random>`. Leak scans search for the raw value, its base64 and hex forms, its SHA-256 in hex, and any 8-byte fragment.

## 4. Swift unit tests (SWT)

| ID | Test | Covers |
| --- | --- | --- |
| SWT-001 | Wire primitives round-trip; decoder rejects truncation, overrun, trailing bytes, and negative, zero, or non-minimal mpints | PRO-006 |
| SWT-002 | Public-key blobs: both algorithms round-trip; compressed or off-curve points, wrong lengths, other algorithms, and trailing data are rejected | PRO-007 |
| SWT-003 | Fingerprints equal `ssh-keygen -l` output for fixture keys; base64 fields use standard padding | PRO-002 |
| SWT-004 | With injected nonce, serial, and times, the encoder's prefix equals the expected bytes; key ID and single principal are as specified; no permission appears unless the profile lists it | PRO-008, PRO-013, SSH-001 |
| SWT-005 | Options are sorted and unique; valued options nest correctly; the decoder rejects unknown names, custom names such as `max-uses`, flags with data, and bad nesting | PRO-009, SSH-005 |
| SWT-006 | DER-to-mpint conversion matches `fixtures/der/`; long-form lengths, trailing bytes, negative, zero, non-minimal, and oversize integers are rejected | PRO-010 |
| SWT-007 | The strict decoder accepts every valid fixture and rejects every malformed fixture with the expected reason | PRO-011 |
| SWT-008 | Certificate text form round-trips; a blob over 4096 bytes is rejected | PRO-012 |
| SWT-009 | Each message builder emits its domain tag; a signature made for one tag fails verification under every other tag | PRO-014 |
| SWT-010 | Application signature parsing accepts 64 bytes and rejects other lengths, zero components, and components not below the group order | PRO-015 |
| SWT-011 | Intent messages with and without an item equal the Go-generated vectors; the item ID and item name are both covered | PRO-024, PRO-043 |
| SWT-012 | Request digests equal the vectors; a one-bit change in any input changes the digest; a mismatched digest stops the pipeline | PRO-025 |
| SWT-013 | Intake rejects oversized input, unknown and duplicate members, unsupported `v` and `kind`, non-Ed25519 leaf keys, private-key text, invalid identifiers, invalid item names, and reasons with control characters | PRO-001, PRO-004, PRO-005, IOS-009 |
| SWT-014 | A requester absent from policy, or a bad intent signature, yields a review state that offers only Deny and shows "Unknown requester" | IOS-010 |
| SWT-015 | Principals and options come only from policy; an unmapped host, account, profile, or unlisted requester is rejected; an item on an ordinary profile and a missing item on an item-release profile are rejected; an `operator-session` entry listing an agent requester fails policy validation | IOS-011, SSH-002, PRO-043 |
| SWT-016 | A profile that requires a source address rejects a missing or unknown route and never emits a certificate without `source-address` | SSH-003 |
| SWT-017 | Time rules: clock skew, deadline, pending age, and lifetime limits each refuse approval; validity and backdating are computed from approval time; zero requested validity takes the profile default | IOS-012 |
| SWT-018 | A zero serial and a serial already in history are both regenerated | IOS-013 |
| SWT-019 | The review model is built from decoded draft bytes: substituting different bytes between encode and decode changes what the model shows | IOS-014 |
| SWT-020 | On approval only the time fields differ from the draft; any other difference aborts; the attempt record is written before the signer is called | IOS-015 |
| SWT-021 | A signer that returns a signature from another key, a malformed signature, or a signature over other bytes produces no artifact | IOS-016 |
| SWT-022 | A stored signed artifact is re-sent unchanged on retry and the signer is not called again; an attempt record without an artifact is abandoned and a new review uses a new serial | IOS-017 |
| SWT-023 | Deny calls no signer; validation and policy failures map to the specified denial codes | IOS-018 |
| SWT-024 | The review state machine follows the diagram in 02 section 12, including biometric cancel, key invalidation, lockout, and upload rejection after signing | IOS-008, IOS-021 |
| SWT-025 | Control characters and bidirectional overrides are replaced with a placeholder; long values report that they are truncated and expose their full content | IOS-022 |
| SWT-026 | The SSH review model contains every item IOS-019 lists, labels the reason as requester-supplied and broker data as a claim, warns on "any source", requires acknowledgment for root-equivalent profiles, and flags duplicates | IOS-019, IOS-020 |
| SWT-027 | The item-release review model has the title, vault host, item name, item ID, requester, and reason, with the name and ID taken from the decoded forced command; it has no field data; the note string equals “for cert only. 1P secrets probably remain valid” exactly | IOS-023, SEC-011 |
| SWT-028 | For an item-release profile the forced command equals the vectors: the profile command, the item ID, and the unpadded URL-safe base64 of the name, for names with spaces, quotes, shell metacharacters, and non-ASCII text; the certificate has no extension; the review path makes no network request | IOS-024, PRO-044, SEC-009, SEC-010, SSH-004 |
| SWT-029 | QR payload validation: accepts the canonical payload; rejects oversize, unknown members, unsupported version, non-HTTPS, user info, paths, queries, and fragments | PRO-036, IOS-025 |
| SWT-030 | Enrollment bundle round-trips; import rejects a fingerprint that does not match the key; the bundle type has no private-key member | PRO-037, IOS-027 |
| SWT-031 | Policy validation rejects every invalid fixture, including an item-release profile with no forced command, with an extension, or with a validity above 120 seconds; the digest matches `rogers-broker policy digest`; an import with an equal or lower version is refused; the change summary lists additions and removals | PRO-040, IOS-032 |
| SWT-032 | An offline request with audience `offline` runs the full pipeline and never calls the broker client; an online audience in an offline file is rejected | PRO-041, IOS-033 |
| SWT-033 | The HTTP authentication message equals the vectors for requests with and without a body or query | PRO-017 |
| SWT-034 | History records distinguish never signed, signed but not delivered, and delivered; the record type cannot hold a secret value | IOS-031 |
| SWT-035 | A script confirms `RogersCore` sources import only Foundation and CryptoKit | IOS-001 |

## 5. Go unit tests (GOT)

| ID | Test | Covers |
| --- | --- | --- |
| GOT-001 | Wire primitives round-trip and reject malformed input; fuzz test with seed corpus | PRO-006 |
| GOT-002 | Key blob parsing and fingerprints match fixtures; unsupported algorithms rejected | PRO-002, PRO-007 |
| GOT-003 | Each identifier type's parser enforces its grammar at the boundaries | PRO-004 |
| GOT-004 | Strict JSON decoding rejects unknown members, duplicate members, trailing data, oversize bodies, and unsupported versions | PRO-001 |
| GOT-005 | Reason and display-name bounds; control characters in reasons rejected | PRO-005 |
| GOT-006 | API types encode times as integers and serials and sequences as decimal strings | PRO-003 |
| GOT-007 | `sshcert` accepts valid fixtures and rejects each malformed fixture, including ones the underlying library accepts | PRO-009, PRO-010, PRO-011, PRO-012 |
| GOT-008 | Canonical messages for every domain tag match the vectors; verification under the wrong tag fails | PRO-014, PRO-024, PRO-025 |
| GOT-009 | Raw P-256 signature verification rejects wrong lengths and out-of-range components | PRO-015 |
| GOT-010 | `Authorization` header parser with fuzzing; checks run in the specified order; skew and nonce replay are enforced | PRO-017 |
| GOT-011 | Domain errors map to the specified codes and statuses; messages never contain bodies or provider text | PRO-018 |
| GOT-012 | Manifest validation rejects every invalid fixture; digest is over exact bytes | PRO-038 |
| GOT-013 | Requester registry validation; discovery and request permissions are independent; absent lists grant nothing | PRO-039 |
| GOT-014 | Configuration loading fails on unknown members, missing values, a non-HTTPS origin, and unreadable files, naming the field | BRK-002 |
| GOT-015 | A non-loopback listen address is refused without `--allow-non-loopback` | BRK-003 |
| GOT-016 | Startup refuses group- or world-accessible state, configuration, and private files; created files are `0600` and directories `0700` | BRK-005 |
| GOT-017 | Secret-holding types redact under `slog` and `%v`; the APNs key is read once and appears in no log, audit event, or error; the vault gate removes its token from the process environment after startup | BRK-024, BRK-026, SEC-004 |
| GOT-018 | Store migrations apply once; WAL and foreign keys are active; each transition's compare-and-set returns a conflict when the state has moved | BRK-006, BRK-015, PRO-030 |
| GOT-019 | Atomic file writes leave no partial file after a simulated crash; an existing phone key file with different content is not overwritten | BRK-007 |
| GOT-020 | The QR renderer encodes the exact payload, uses half-block characters with a four-module quiet border, and its PNG decodes to the same payload | BRK-011, PRO-036 |
| GOT-021 | The APNs client sends the exact payload and headers, reuses its provider token within the allowed window, marks invalid tokens, and stops retrying at three attempts or the deadline | BRK-020, PRO-042 |
| GOT-022 | The `op` adapter uses the exact argument vectors with the configured vault ID and a from-scratch environment; enforces time and output limits; returns only error categories | SEC-005, SEC-003 |
| GOT-023 | The item-list projection of fixture output with extra properties and canary values contains only allowlisted members; it is built from `op item list` alone; the in-memory copy is reused for at most 30 seconds and never written to disk | SEC-006, PRO-045 |
| GOT-024 | The release projection holds every field of the fixture item with its value, omits one-time-password fields, never includes attachments or document contents, and returns an empty list for an item with no releasable field | SEC-016, PRO-046 |
| GOT-025 | Audit events carry the full envelope; builders accept only allowlisted typed fields; untrusted strings are escaped and bounded | AUD-002, AUD-013 |
| GOT-026 | With labels or reasons disabled, the outbox row itself lacks them | AUD-014 |
| GOT-027 | The exporter writes in sequence order, syncs before marking, and rotates to a new file without truncating | AUD-006, AUD-010 |
| GOT-028 | Rejected-request events are suppressed to one per window with a repeat count, verified under `synctest` | AUD-015 |
| GOT-029 | Audit events are emitted at every log level; audit output and operational output go to different sinks | AUD-001, AUD-016 |
| GOT-030 | `mint identity init` creates a `0600` key in a `0700` directory and refuses to overwrite | MNT-001 |
| GOT-031 | `mint` refuses an over-permissive configuration or identity file; trusted CAs come only from local configuration | MNT-002 |
| GOT-032 | Each request gets a new leaf key in a new `0700` directory; the creation body contains only the public key | MNT-003 |
| GOT-033 | Certificate verification in `mint` rejects an unpinned CA, a bad signature, a foreign leaf key, a host certificate, a wrong key ID, extra or wrong principals, unknown options, an out-of-window time, and, for an item request, a missing forced command or one that names another item or name | MNT-005, PRO-044 |
| GOT-034 | The `ssh` argument vector contains the identity, certificate, `IdentitiesOnly=yes`, `IdentityAgent=none`, `ControlMaster=no`, and `ControlPath=none`, and no option that changes host-key checking; user arguments are passed as separate elements; the certificate is written atomically | MNT-006, SSH-015 |
| GOT-035 | Key directories are removed on exit and on each handled signal; directories older than one hour are swept at startup | MNT-007 |
| GOT-036 | Each outcome produces its specified exit code | MNT-011 |
| GOT-037 | `mint secrets list` never prints values; `get` takes the name from the item list, writes values only to standard output, refuses a terminal without `--show`, requires `--host` when two vault hosts are listed, and prints nothing for an unknown item | MNT-009 |
| GOT-038 | A release build contains no fault-point symbols and ignores the fault environment variable; the `faultinject` build compiles | BRK-025 |
| GOT-039 | `go.mod` requires only approved dependencies; all three binaries build with `CGO_ENABLED=0` for each target platform; `rogers-broker` and `mint` import neither `internal/onepassword` nor `internal/vaultgate` | BRK-001, SEC-001 |
| GOT-040 | No broker package calls a certificate-signing function; a request whose key member is not a bare `ssh-ed25519` public key is rejected | BRK-018, SSH-016 |
| GOT-041 | Vault gate configuration loading fails on unknown members and missing values; startup refuses a group- or world-accessible configuration or token file and a non-loopback listen address without `--allow-non-loopback` | SEC-004 |
| GOT-042 | `rogers-vault release` rejects zero, one, or three arguments, an invalid item ID, and a name that is not valid unpadded URL-safe base64 or fails the name rules; it ignores standard input and `SSH_ORIGINAL_COMMAND`; every failure writes only a category line to standard error, nothing to standard output, and exits `1` | SEC-014, SEC-017, PRO-046 |

## 6. Interoperability tests (IOP)

| ID | Test | Covers |
| --- | --- | --- |
| IOP-001 | A Swift-encoded certificate signed by the software CA is listed by `ssh-keygen -L` with fields equal to an `ssh-keygen`-issued reference | PRO-008, PRO-009 |
| IOP-002 | The same certificate authenticates to the disposable `sshd`; a modified signature and a different CA both fail | PRO-010, SSH-001 |
| IOP-003 | One thousand signatures from `SecKeyCreateSignature` on a software P-256 `SecKey` convert to mpints that `ssh-keygen` and `sshd` accept, including high-bit and short values | PRO-010, IOS-016 |
| IOP-004 | Go accepts every Swift-produced certificate and rejects every malformed fixture; Swift's strict decoder accepts every `ssh-keygen` fixture | PRO-011 |
| IOP-005 | Go and Swift reproduce each other's canonical-message bytes and verify each other's signatures for intents and HTTP authentication, and produce the same forced command for the same item | PRO-014, PRO-015, PRO-024, PRO-025, PRO-044 |
| IOP-006 | Scope matrix on `sshd`: the intended host, account, and source succeed; a different host principal, account, or source fails; so do an expired certificate, altered options, the wrong private key, and an unknown critical option; PTY and each forwarding mode are exercised separately | SSH-001, SSH-003, SSH-005, SSH-008 |
| IOP-007 | Under a forced-command profile the intended dispatcher action succeeds, an arbitrary command fails, and requester text never reaches a shell | SSH-004 |
| IOP-008 | A leaf revoked by serial in the KRL cannot log in; `sshd -t` rejects an empty `RevokedKeys` file; `sshd -T -C` shows the intended directives | SSH-007, SSH-012 |
| IOP-009 | A session opened before certificate expiry survives it, and the same certificate authenticates twice within its validity; both are recorded as known limits | SSH-006 |
| IOP-010 | Two consecutive `mint ssh` runs produce two authentications in the `sshd` log and no control socket | SSH-015, MNT-006 |
| IOP-011 | On the disposable vault host, a release certificate for item A prints item A with no command, with an arbitrary command, and with a command naming item B; it never prints item B; a PTY and every forwarding mode are refused; password and plain-key logins to the release account are refused; a certificate from a CA not listed for the account is refused; a second login within the validity succeeds and is recorded as a known limit | PRO-044, SEC-010, SEC-011, SEC-012, SEC-013 |
| IOP-012 | A release certificate whose name does not equal the item's name prints nothing and reports `name-mismatch`; renaming the item after issuance has the same result | PRO-046, SEC-009, SEC-014 |
| IOP-013 | On the disposable vault host, the release account cannot read the token file or the gate configuration and cannot run `op` with the gate's credentials; an account outside the socket group cannot open the release socket | SEC-002, SEC-015 |
| IOP-014 | With the target's host key absent from `known_hosts` and no terminal, and again with a different key recorded for it, `mint ssh` and `mint secrets get` fail before authentication, print no session output, and exit with the status of `ssh`; the target's log shows no accepted login | MNT-006 |

## 7. Broker integration tests (INT)

| ID | Test | Covers |
| --- | --- | --- |
| INT-001 | Unsigned, mis-signed, unknown-key, revoked-key, skewed, replayed, body-tampered, and wrong-audience requests all receive the same `unauthenticated` response | PRO-017, BRK-008 |
| INT-002 | Forged proxy identity headers change neither authentication nor authorization | BRK-004 |
| INT-003 | A phone cannot call requester routes and a requester cannot call phone routes; scopes are enforced inside services | BRK-009, PRO-028 |
| INT-004 | `GET /v1/hosts` returns only the caller's permitted entries and the manifest digest | PRO-020 |
| INT-005 | Request creation rejects a mismatched requester ID, out-of-range times, an invalid key, an unpermitted target, a bad intent, a host with no active phone, an item on a host that is not a vault host, and a vault-host request with no item or an invalid item name | PRO-021, BRK-014, BRK-018, PRO-043 |
| INT-006 | An identical creation replay returns `200` and the current state; a different body under the same ID returns `conflict` | PRO-021 |
| INT-007 | A request is readable only by its owner; another requester gets `not_found`; a long poll returns when the state changes and no later than its bound | PRO-022, PRO-018, BRK-017 |
| INT-008 | Cancel moves pending work to `cancelled`, is repeatable, and returns `conflict` on terminal states | PRO-023 |
| INT-009 | Registration succeeds only in an open window, once; an identical repeat returns the record at any time; key reuse conflicts; no scope is granted; the key file and bundle are saved and the instructions printed | PRO-026, BRK-012 |
| INT-010 | A setup window closes on expiry, on use, and when `pair` exits; `--grant` pre-authorizes exactly the named scope | BRK-011, BRK-013 |
| INT-011 | `GET /v1/phones/me` reports state, scopes, and server time; the push token is stored and replaced | PRO-027 |
| INT-012 | A phone without a scope gets `forbidden` on approval routes; grant and revoke take effect on the next request; revocation expires that phone's pending work | BRK-013, PRO-028 |
| INT-013 | An SSH request is visible only to the phone whose CA fingerprint the manifest names | PRO-028 |
| INT-014 | The approval detail returns the exact submitted body and a digest the fake phone reproduces; changing `brokerObserved` does not change the digest | PRO-025 |
| INT-015 | SSH result uploads with a wrong leaf, wrong CA, bad signature, wrong key ID, wrong principal, past expiry, host type, or, for an item request, a forced command that is missing or names another item or name are rejected, audited, and leave the request pending | BRK-016, PRO-044 |
| INT-016 | An identical result retry returns `200`; a different artifact returns `conflict`; an upload after expiry or cancellation returns `conflict` with the state and stores nothing | PRO-029 |
| INT-017 | Full SSH path with the fake phone: `pending`, `issued`, `retrieved`; only the owner receives the certificate | PRO-030, BRK-017 |
| INT-018 | A denial with each code moves the request to `denied` and reaches the requester | PRO-029, PRO-030 |
| INT-019 | Requests expire through the sweeper and lazily on read when the sweeper is stopped | BRK-015 |
| INT-020 | Per-requester and total pending bounds and the creation rate return `rate_limited` with `Retry-After`; pushes collapse to one per window | PRO-019, BRK-019 |
| INT-021 | A valid manifest reload takes effect; an invalid one leaves the old manifest serving; both emit an audit event with digest and result | BRK-010 |
| INT-022 | With APNs disabled or failing, requests remain discoverable; the push is scheduled only after the request commits | BRK-021, BRK-014 |
| INT-023 | `/healthz` returns only a status word; `status` reports queue depth, backlog, capacity, and last export error | BRK-023 |
| INT-024 | On shutdown, in-flight long polls end, the exporter flushes, and a restart loses no acknowledged result | BRK-022 |
| INT-025 | Operational logs captured across a full run contain no body, `Authorization` header, token, or canary value | BRK-024 |
| INT-026 | Driving every flow emits each required audit event exactly when its action occurs, with the required fields and precise outcomes | AUD-003, AUD-004 |
| INT-027 | `mint` completes an online request against the in-process broker; after a dropped connection it recovers with the same request ID and creates no second request | MNT-004 |
| INT-028 | Interrupting `mint` while pending sends a cancel within its bound | MNT-010 |
| INT-029 | Offline mode: request file to fake phone to `mint offline complete`, with networking disabled | MNT-008, PRO-041 |
| INT-030 | Every response carries `Cache-Control: no-store`; no route accepts authentication material in a URL; clients refuse a redirect | PRO-016 |
| INT-040 | With no vault host in the manifest, a request that names an item is rejected and SSH issuance still passes; across every broker flow the broker starts no `op` process and opens no connection to a vault gate | SEC-001, SEC-008 |
| INT-041 | The vault gate's item list returns only the projection and `no-store`; two items with the same name are separate entries; the vault ID comes only from configuration; a provider failure returns `provider_error` with a category; non-`GET` methods are refused and no request changes state | SEC-003, SEC-006, SEC-007, PRO-045 |
| INT-042 | A release through the socket with the fake `op` returns the whole item; the fake `op` records exactly one `item get` and no other command; a mismatched name returns `name-mismatch` and no value | SEC-014, SEC-016, PRO-046 |
| INT-043 | Full release path with the fake phone, in-process broker, vault gate, and disposable vault host: `mint secrets list`, then `mint secrets get`, prints the canary item; a requester without request permission for the vault host is refused; a permitted requester can request any listed item | SEC-008, MNT-009, PRO-039 |
| INT-044 | Each release attempt writes one gate log line with the event, item ID, category, and client address, and no value, hash, or item name | SEC-019 |
| INT-049 | After release flows, a scan of the broker database, WAL, audit files, broker logs, and vault gate logs finds no canary value in any encoding | SEC-018, AUD-013 |

## 8. Fault-injection tests (FLT)

| ID | Test | Covers |
| --- | --- | --- |
| FLT-001 | Crash after a result commits and before the response: after restart an identical retry returns `200` and exactly one artifact exists | BRK-022, PRO-029 |
| FLT-002 | Crash between audit append and export mark: the line may repeat with the same event ID and sequence; no sequence is missing | AUD-006 |
| FLT-003 | When the audit insert fails, the state transition rolls back | AUD-005 |
| FLT-004 | An unwritable audit directory, a simulated full disk, and an exceeded backlog each cause `audit_unavailable` on creation, result upload, and retrieval; service resumes when storage recovers | AUD-008 |
| FLT-005 | With the tailing reader stopped, issuance continues; `status` shows the backlog; `audit.capacity.threshold` precedes fail-closed | AUD-009 |
| FLT-008 | The tailing reader follows files across rotation and receives every sequence at least once; no file is truncated or rewritten | AUD-010 |
| FLT-009 | Outbox rows are pruned only after export; an administrative purge emits `audit.purge`; retention deletes only the oldest exported files | AUD-012 |
| FLT-010 | With a collector group configured, audit files are `0640` in a `0750` directory and the state directory remains inaccessible to that group | AUD-011 |
| FLT-011 | A hanging `op`, oversized output, an authentication failure, and a stopped gate during a release each end with a sanitized category, empty standard output, and exit `1`; a retry with the same certificate succeeds once the fault clears | SEC-005, SEC-017 |
| FLT-012 | A client disconnect while a response carrying a certificate is being written leaves the request `issued`, with `ssh.certificate.stored` recorded and no `ssh.certificate.retrieved` | AUD-004, AUD-007 |
| FLT-013 | A nonce seen before a restart is still rejected after it, within the replay window | BRK-008 |
| FLT-014 | A result uploaded after the request expired during review returns `conflict` with state `expired` and stores nothing | PRO-029, PRO-030 |

## 9. Static and documentation checks (STA)

| ID | Check | Covers |
| --- | --- | --- |
| STA-001 | `Package.swift` declares Swift 6 language mode and iOS 18; the repository contains no Xcode project | IOS-001, IOS-003 |
| STA-002 | `build.sh` contains no team ID, bundle ID, or identity literal, and exits non-zero with a clear message when inputs are missing | IOS-002 |
| STA-003 | Operator and product documentation contain the required statements on certificate limits, multiplexing, key deletion in `mint`, the vault gate trust boundary, the rule against running the vault gate where agents can obtain root-equivalent access, the unauthenticated metadata endpoint, repeat use and secret expiry, the recovery CA and the release account, audit retention, the audit files not being an immutable ledger, and evidence limits | SSH-006, SSH-015, MNT-007, SEC-002, SEC-007, SEC-011, SEC-013, AUD-011, AUD-012, AUD-017 |
| STA-004 | The operator guide covers fingerprint comparison, rollout order, rotation, the recovery CA, the separation of host certificates, and host-key provisioning on requester machines | SSH-009, SSH-010, SSH-011, SSH-013, SSH-014, MNT-006 |
| STA-005 | App sources export key material only from public keys, and no logger call interpolates a reason, label, signature, body, or token type | IOS-006, IOS-034 |

## 10. Device tests (E2E)

The cases are specified in the [device E2E scenario](e2e-device.md). They cover what only hardware can show:

| Stage | Cases | Subject |
| --- | --- | --- |
| 1 | E2E-101 to E2E-114 | Build and install, enclave keys, biometrics, offline issuance, host enrollment |
| 2 | E2E-201 to E2E-214, E2E-250 | Pairing, online issuance, lifecycle faults, audit correlation, policy import |
| 3 | E2E-301 to E2E-306 | Push notifications |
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
