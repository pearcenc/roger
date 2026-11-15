# M5 HPKE and broker software checkpoint — 2026-11-14

This is a partial implementation checkpoint, not the M5 exit report. Work
continues on `m5-secret-release` from handoff `e68d3db`, with custody baseline
`1ddfb2a`. Check `git status` for the continuation changes. The operator deferred
phone testing and requested continued implementation; the stage-4 device gate
has not been waived or passed. No app was installed and no live vault was read.

## Implemented behavior

`SealedSecret` in RogerCore and Go's `internal/sealed` implement PRO-050 using
native Apple CryptoKit and Go 1.27 `crypto/hpke`. Both use RFC 9180 base mode,
DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and ChaCha20-Poly1305, empty AAD, fresh
encapsulation, and the canonical request's sealing info. The wire result is the
32-byte encapsulation followed by ciphertext and tag. Opening checks the request
recipient against the supplied private key and bounds ciphertext before crypto.
These helpers do not authenticate a sender, authorize a vault read, validate
opened JSON, or implement the requester's future private-key cleanup lifecycle.
See [RFC 9180](https://www.rfc-editor.org/rfc/rfc9180.html) and
[PRO-050](../spec/01-protocol.md#92-sealing).

The fixture generator now produces two list/release HPKE sets independently,
using public synthetic recipient keys and plaintexts. Each language opens both
sets. Regeneration preserves a randomized result only after matching inputs,
canonical context and successful opening. The synthetic SDK catalog adds rich,
duplicate-name, empty, OTP-only and oversize items and provider overviews with
extra properties. These are decoder inputs, not successful real-core reads.

The broker accepts vault inventory without SSH/provider configuration. It
chooses the request schema and intent domain from local host configuration,
strictly decodes all required fields, enforces paired item ID/name and canonical
binary encoding, verifies the requester signature, and applies enrolled grants,
routing, clocks and existing queue limits. Certificate schemas remain strict.

A phone may submit only the artifact for the configured request kind. For a
secret, the broker checks canonical base64 and the 49–32,816-byte bound, and
stores the opaque bytes atomically with `released`. It neither opens the result
nor imports `internal/sealed`. Uploads are immutable and idempotent across
restart. The request row stores only a digest of the canonical approved
decision; ciphertext exists only in `artifacts.sealed`. Expiry clears that
column while retaining the artifact digest and released state. Owner responses
omit ciphertext at/after the deadline. Audit includes the ciphertext digest and
item ID where applicable, never the item name, recipient key or result bytes.

Schema v5 rebuilds the request state constraint and artifact table while
preserving existing certificates, decisions, phones, requester enrollments and
bootstrap/default routing. Foreign keys remain enabled through migration.

## Assertions and coverage boundaries

| Tests | Assertions and relevant case portions |
| --- | --- |
| Swift `sealingInteropAndTampering`; Go `TestInteropAndRejection` | PRO-050 primitive portions of SWT-046/GOT-046: both native producers open; every encapsulation/ciphertext/tag byte is mutated; request ID, host, item ID/name and key mismatches fail; actual truncation/extension, low-order/wrong-length recipients and output boundaries fail; repeated seals have fresh encapsulations. These do not cover the CLI's JSON validation or key lifecycle. |
| `syntheticSDKCatalogProjectsWithoutProviderExtras` and existing projection tests | PRO-045/046 allowlisted projection, duplicate titles, sections/fields/notes, OTP/attachment/extra-property exclusion and oversize rejection. No pipeline or SDK invocation claim. |
| `TestVaultConfigAndCatalog`, `TestSecretRequestValidationAndGrants` | Secret portions of GOT-012/013 and INT-004/005: vault config, grant-limited discovery, mandatory members/nulls, other-kind members, item pairing, canonical binary form, intent tampering and denied vault grants. |
| `TestSecretQueueDurabilityPrivacyAndExpiry` | Secret portions of INT-006/044/049: exact body replay/review, durable opaque artifact, requester opening, immutable upload, digest-only decision/audit, deadline deletion and restart. Database/WAL canary scan checks raw/base64/hex/SHA-256 and all raw 8-byte canary fragments. No real phone/CLI or provider read. |
| `TestSecretOwnerAndPhoneAuthorization`, `TestResultKindCannotChangeAfterCreation` | INT-044 owner isolation for another enrolled vault requester; wrong-phone and wrong-role uploads refused; changing a host kind cannot attach a sealed artifact to an old certificate request. |
| `TestSecretResultValidationAndPendingExpiry`, `TestSecretDenialsAreKindSpecificAndImmutable` | INT-044 and PRO-046/051: byte limits, malformed/noncanonical base64, wrong/both result members, opaque acceptance, pending expiry, secret denial codes and immutable denial notes. |
| `TestSecretResultAtomicityAndConcurrentDecisions` | Result storage failure rolls back transition/decision/artifact and emits no success event; conflicting concurrent uploads yield one acceptance and one conflict. |
| `TestM5MigrationPreservesCertificateAndRouting` | Populated legacy v4 table shapes migrate with certificate/body/decision intact, no FK violations, and no reopened bootstrap/default routing. |
| Tagged `TestSecretProcessFaultRecovery` | Sealed-result portions of FLT-001/015: separate process crashes/drops the response before/after event emission; restart and identical retries retain one immutable artifact, do not reconstruct missing audit events, and still delete bytes at expiry. |

The case catalog contains broader assertions than this checkpoint. In
particular, INT-043 and complete stage 4 remain unrun. This table assigns only
the stated portions and does not close any full pipeline/device case.

## Validation

Environment: Apple Swift 6.4.2, Go 1.27.4, macOS arm64; unsigned iPhone build
targets iOS 18 with the installed iPhoneOS SDK.

- Full `scripts/ci-go.sh` passed: module verification/tidy with no dependency
  diff, vet, staticcheck, vulnerability checks, race/shuffle tests, tagged
  race/fault tests, release fault-hook checks and Darwin/Linux cross-builds.
  The scan found no reachable vulnerabilities; it reported one unused module
  vulnerability. Final broker-only race/fault tests also passed after adding
  owner isolation, storage canary scans and precommit request-kind validation.
- Full `swift test` passed: 50 RogerCore tests and 18 OnePasswordCore tests.
- Unsigned iPhone release compilation passed. No signing identity or phone
  installation was changed.
- All 15 signing-workflow Python tests passed.
- `fixtures/generate.sh --check` passed for all 72 public fixtures, including
  independent Swift and Go HPKE generation.

## Remaining M5 work

Complete provider error mapping and the strict pure-Wasm wall-clock deadline;
wire the phone's secret intake, policy/review, biometric read, projection,
sealing and durable upload/retry lifecycle; implement strict CLI opening, JSON
validation, per-request key disposal, bindings/redaction/process/file cleanup;
implement optional explicit metadata publication and discovery; reconcile the
threat model and finish coverage mapping. Then run the deferred physical-phone
enrollment/real SDK reads and the entire stage-4 scenario. Existing M3 device
acceptance remains separate and is not reopened by this continuation.

## Follow-up: phone connection test

The app was subsequently installed with the private `infra` vault policy. The
operator reported token enrollment, then a failed Settings connection test.
The new action performs one biometric-authorized overview read and keeps only
an in-memory success time or fixed failure message. It neither publishes nor
persists vault metadata. The runtime resource lookup was corrected to the
bundled `OnePasswordCore.wasm` filename.

A diagnostic build returned `sdk/sign-in/fuel/http-200` on the phone, as reported
by the operator. This identifies interpreter fuel exhaustion during sign-in,
not a proven vault-permission failure. Sign-in now receives a finite 50-billion
instruction-fuel allowance; each item/list invocation separately resets to
5 billion, and cleanup retains its 1-million limit. The existing monotonic
HTTP/import deadlines remain; these fuel limits still do not establish a hard
wall-clock interrupt within pure Wasm. A new attempt requires fresh biometrics
and never automatically retries a partially completed sign-in. On retest, the
operator reported **Connection verified**. This is operator-observed evidence
of a successful authenticated `ItemsList` overview read against the configured
`infra` vault, with no item/value output. It does not establish `ItemsGet`, warm
client reuse, cancellation, every custody case, or complete stage-4 acceptance.

Unclassified failures now expose only fixed host stage/reason codes and an HTTP
status number. No provider text, URL, request/response, token or vault content is
part of this diagnostic type. The Swift suite now contains 73 passing tests,
including list-only connection checks, empty/wrong-vault responses, no automatic
retry, and preservation of fixed failure stages without provider error text.

The installed signed executable for that reported success has SHA-256
`3bb84007354d752b570d6687156e318d69eb3ebdf5261e11acaa18bfd9b9e292`;
the bundled phone policy digest is
`86bdbe41e9782d987ca38f02c839c6d0edef3c332142fd045b17c5f9c8232900`.
The module digest remains the pinned
`23d115f4ac7519b48172df3e8615945572dbda7033d51b44c9490fd533ae0f23`.
The app's existing bundle version is `1`; use the executable/policy digests to
identify this iteration because that version does not distinguish these installs.
