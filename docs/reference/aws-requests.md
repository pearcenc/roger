# AWS intent, profiles and request verification

Roger implements the AWS credential-release path across the requester CLI,
broker, phone approval queue and AWSAuth provider boundary under
[#0012](../../issues/0012-feature-med-paused-aws-roles-anywhere.md). Strict
request parsers, profile revisions, local profile/grant trust, protected key
enrollment, fresh Roles Anywhere signing, request-bound HPKE delivery and durable
ciphertext-only retry are implemented. The broker stores and relays no plaintext
AWS credential. Signed CLI proposals support file export/paste and authenticated
broker delivery with durable configuration decisions and replay protection.
[Local key/certificate staging and enrollment](../design/aws-keys.md) is implemented
separately. The physical iPhone verified live enrollment and separately
approved a release consumed by `roger aws exec`. A read-only STS identity
check verified the released session assumed the configured role in the
expected AWS account. No DNS operation was part of that test. The [design requirements](../design/aws-roles-anywhere.md) retain the
remaining CA replacement, recovery and production-integration work.

## Canonical bytes

This implements the encoding portion of AWS-013 and reason validation from
AWS-014. All strings use the existing SSH length-prefixed `string` primitive;
integers are unsigned network byte order. No input is normalized. Concatenate
these fields in order:

| Type | Value |
| --- | --- |
| string | `roger.aws-request-intent.v1` |
| string | `aws-session` (fixed operation) |
| string | Request ID: 32 lowercase hexadecimal characters |
| string | Nonce: exactly 32 random public bytes |
| string | Audience: exact advertised HTTPS origin, no path or offline mode |
| string | Requester ID: PRO-004 identifier |
| uint64 | Creation Unix seconds |
| uint64 | Request deadline Unix seconds |
| string | Local profile ID: PRO-004 identifier |
| string | Accepted profile revision: exactly 32 digest bytes |
| uint32 | Requested session duration: exactly 900 seconds |
| string | Reason: exact UTF-8 bytes under PRO-005 |
| string | Ephemeral X25519 recipient public key: exactly 32 bytes |

The request lifetime must be 30–300 seconds inclusive. Constructors validate
length and syntax, not entropy, identity, profile acceptance or current time.
The CLI generates the nonce and request ID from system entropy. The broker's
durable request-ID uniqueness and exact-body idempotence enforce replay handling.
Profile digest construction is defined below; the intent codec treats the
accepted digest as opaque bytes. The operation and domain
are fixed by the constructor, never caller-selectable.

This format changes neither wire version 1 nor database schema. Its input structs
are library inputs, not JSON boundary decoders.

## Isolated request boundary and phone verification

`intents.ParseAWS` in Go and `AWSRequest.load` in Swift validate an isolated
JSON request body. Every member below is required and non-null: `v` (1),
`operation` (`aws-session`), `requestId`, `nonce`, `requesterId`, `createdAt`,
`expiresAt`, `profileId`, `profileRevision`, `duration`, `reason`, `recipientKey`,
and `intentSignature`. Binary fields use canonical padded standard base64;
nonce, revision and recipient key decode to 32 bytes, signature to 64 bytes.
Times are JSON unsigned integer numbers and duration is a uint32 number.
The remaining field validation is the canonical codec's contract above.

The boundary rejects bodies over 64 KiB, non-object roots, invalid UTF-8,
duplicate keys (including escaped aliases), unknown/case-alias members, missing
or null fields, trailing data, wrong version/operation and mixed SSH/vault
fields. Audience comes from local broker configuration; it cannot be supplied
in the body. AWS uses separate `/v2/aws/requests` and `/v2/aws/approvals` routes;
the legacy approval dispatch still rejects this shape rather than inferring a
vault request from `recipientKey` (AWS-013).

`AWSVerifiedRequest` rebuilds canonical bytes and checks the Ed25519 signature
against a caller-supplied `AWSLocalGrant` from local trust. It requires an exact
requester ID, local profile ID and revision match (AWS-006/013). It rejects
`now >= expiresAt`, creation over 90 seconds in the future, and a broker clock
offset over 90 seconds. `AWSLocalGrant` itself does not accept proposals or establish
trust. The local ledger below resolves its records independently of broker
assertions. Verification is not biometric approval or a provider permit. The
phone repeats this verification against current local trust immediately before
provider use and rechecks the deadline after CreateSession returns.

## Request routing, release and CLI consumption

`roger [--config FILE] aws exec --profile-file FILE --reason TEXT [--timeout DURATION] -- COMMAND`

`--timeout` permits 30–300 whole seconds. CLI help, static completion and flag
placement follow [MNT-016](commands.md#requester-configuration-and-commands); child
arguments after `--` remain verbatim.

The command accepts either exact public profile JSON or a signed proposal envelope authored
by the configured requester. It computes the profile revision, creates a
request-scoped X25519 key and signed AWS intent, and submits it to the isolated
AWS broker route. The profile file is public configuration, not credential
storage. The broker verifies requester authentication/signature, routes only to
that requester's registered phone, enforces existing queue/rate/expiry limits,
and stores the request in the existing durable request table with an `aws:`
internal target prefix. Normal SSH/vault queues exclude those records.

The phone resolves the exact active requester key, matching grant, accepted profile revision and
exactly one `enrolled`/`usable` generation. Review shows account, role, descriptive
scope, requester, reason, fixed 900-second duration and deadline. Approval repeats
current trust/generation resolution, obtains a fresh biometric-backed X.509
signature for Roles Anywhere CreateSession, verifies returned role and expiry,
then rechecks the request deadline. A deadline reached after AWS issuance discards
the result without sealing; that cannot revoke the already issued AWS session.

The credential plaintext contains exact request ID, profile ID/revision, role,
access key ID, secret access key, session token and expiration. HPKE uses
`roger.aws-credential-release.v1` plus request ID, audience, profile ID/revision
and duration as canonical info. The protected `aws-release-history.json` archive
contains request metadata, immutable decision and ciphertext only. It never
contains plaintext credentials. A failed save blocks delivery; a failed upload
retries the identical saved ciphertext without another CreateSession. On broker
acknowledgment or expiry the phone deletes the ciphertext.

The requester opens and strictly validates the plaintext against its request and
profile, then runs the command with `AWS_ACCESS_KEY_ID`,
`AWS_SECRET_ACCESS_KEY` and `AWS_SESSION_TOKEN`. Values are never printed or
written as credential files; child stdout/stderr is filtered for exact values.
The request-scoped private key and values remain memory-only and are discarded
after the command. The broker validates only sealed-result shape and immutable
decision semantics; it cannot open or inspect credentials.

### Broker release routes

All five routes use the signed HTTP authentication and strict JSON boundary of
the protocol. Records live in the shared `requests` and `artifacts` tables, and
their internal target is `aws:` followed by the profile ID.

- `POST /v2/aws/requests` takes the request body above. The requester must have
  an approved enrollment on an unrevoked phone; that phone is the route. Creation
  applies the shared pending-per-requester, pending-total and create-per-minute
  limits. A new request returns `201`, a byte-identical retry returns `200`
  with the current state, and a different body under an existing ID returns
  `conflict`. The response has the same shape as `GET /v2/requests/{id}`.
- `GET /v2/aws/requests/{id}` returns that state shape to the owning requester
  only, including `sealedResult` while it is retained. The only query parameter
  is `wait=N`, with N from 0 to 30, which long-polls as PRO-022 does. An SSH or
  vault request ID answers `not_found`.
- `GET /v2/aws/approvals` returns `{"v":1,"serverTime":N,"approvals":[{"requestId",
  "createdAt","expiresAt"},…]}`: at most 50 pending AWS requests routed to the
  calling phone, oldest first.
- `GET /v2/aws/approvals/{id}` returns `{"v":1,"serverTime":N,"state":S,
  "request":{…}}` with the stored request body, to the routed phone only.
- `POST /v2/aws/approvals/{id}/result` takes `{"v":1,"decision":"approved",
  "sealedResult":"<base64>"}` or `{"v":1,"decision":"denied","denialCode":C}`
  with an optional `denialReason`. A sealed result is canonical base64 of 49 to
  32,816 bytes; `certificate` is always rejected. The denial code is one of
  `user_denied`, `policy_rejected`, `unknown_requester`, `invalid_intent`,
  `clock_skew`, `unsupported` or `provider_error`. The transaction rechecks the
  deadline, the route and the requester's approved enrollment on that phone.
  Approval moves the request to `released`, denial to `denied`. An identical
  retry of a committed decision returns `200`; a different one returns
  `conflict`. For a release the stored decision is the SHA-256 of the
  canonical decision, and the ciphertext is kept separately. Sealed bytes are deleted at the request
  deadline, as PRO-051 describes.

Known gap: this route does not yet apply the PRO-048 bounds to `denialReason`.
It accepts an empty, whitespace-only or over-4096-byte note within the 64 KiB
body limit and returns it to the requester (#0027).

## Profile validation and revision

Go `awsprofile.Parse` and Swift `AWSProfile.load` implement profile shape and
revision portions of AWS-006. They validate public settings with the existing
64 KiB/object/strict-JSON boundary. Profile validation alone accepts no proposal,
persists no trust, enrolls no key and contacts no AWS service. Every field is required and non-null:

| Field | Roger initial accepted subset |
| --- | --- |
| `v` | 1 |
| `profileId` | PRO-004 identifier |
| `displayName` | Non-whitespace text, 1–256 UTF-8 bytes under PRO-005's character rule |
| `ssoStartUrl` | Exact `https://LABEL.awsapps.com/start`; lowercase DNS label of 1–63 ASCII letters/digits/hyphens, no leading/trailing hyphen; no port, user info, query, fragment or trailing slash |
| `ssoRegion`, `region` | Syntax `[a-z]{2,8}(-[a-z]{2,16}){1,3}-[1-9][0-9]?`; China and GovCloud prefixes rejected |
| `accountId` | Exactly 12 ASCII digits; used for bootstrap, anchor, profile and target role |
| `bootstrapRole` | 1–64 characters from ASCII letters/digits and `+=,.@_-`; no path |
| `trustAnchorArn`, `profileArn` | `arn:aws:rolesanywhere:REGION:ACCOUNT:trust-anchor/UUID` or `profile/UUID`, matching `region` and `accountId`; UUID is lowercase hexadecimal 8-4-4-4-12; no aliases |
| `roleArn` | `arn:aws:iam::ACCOUNT:role/PATH/NAME`, matching `accountId`; ASCII letters/digits and `+=,.@_-` within nonempty path segments; no `.`/`..` segments; final name 1–64 bytes, combined path/name at most 576 bytes |
| `certificateOu` | Non-whitespace text, 1–64 UTF-8 bytes under PRO-005's character rule |
| `permissionScope` | Non-whitespace text, 1–256 UTF-8 bytes under PRO-005's character rule; descriptive expected scope, never executable IAM policy |
| `duration` | Integer 900 |

This is Roger's initial conservative subset, not a claim to accept every AWS
configuration. Region validation checks syntax, not service availability or
actual AWS resource ownership. SSO region may differ from Roles Anywhere region;
all resource ARNs use the configured account, and Roles Anywhere ARNs use the
configured Roles Anywhere region. The start URL is not treated as an issuer URL.
No endpoint override, imported key/certificate or credential field is accepted.
Public examples follow the documented [AWS access portal URL](https://docs.aws.amazon.com/singlesignon/latest/userguide/howtosignin.html)
and [Roles Anywhere credential-helper ARN forms](https://docs.aws.amazon.com/rolesanywhere/latest/userguide/credential-helper.html).

The revision is SHA-256 over SSH strings in this exact order: fixed domain
`roger.aws-profile.v1`, `profileId`, `displayName`, `ssoStartUrl`, `ssoRegion`,
`accountId`, `bootstrapRole`, `region`, `trustAnchorArn`, `profileArn`, `roleArn`,
`certificateOu`, `permissionScope`; then uint32 `duration`. No JSON serialization
or normalization participates. Version is fixed by the validated `v` and domain.
Even a display/scope change produces a new revision requiring review of pending
requests. Requester grants remain separate approvals, not profile settings.
`AWSLocalGrant(profile:requesterId:requesterKey:)` binds a separately trusted
requester to the validated profile's computed revision; validation alone creates
no trust and releases no credentials.

## Local profile acceptance and requester grants

**Settings → AWS setup and status** implements the manual local-review portion
of AWS-004/005 and revision-bound trust from AWS-006/013.
The operator pastes public profile JSON, explicitly opens its review, and accepts
it for the exact broker origin configured in Settings. The review shows all validated settings,
including account/role/anchor/profile, expected permission scope clearly labeled
as descriptive, duration, SSO settings, OU and computed revision. Values are plain
sanitized text with a three-line collapsed limit. An expansion control appears
only when the full rendered text exceeds that limit at the current width and
Dynamic Type size. Cancel
creates no record. No clipboard read is automatic. The explicit **Refresh proposals
and retry saved decisions** Settings action fetches broker proposals; file paste
and broker delivery use the same profile review path described below.

Profile acceptance and requester grants are separate actions. After acceptance,
the operator selects a locally trusted requester from the current origin-scoped requester registry,
reviews its label, ID and exact key fingerprint beside the full profile, and
explicitly grants access. The selected identity/key must still match current
the local registry at confirmation. A saved grant permits asking; it performs no key
enrollment, biometric authorization, AWS session creation or credential release.
Configuration acceptance must never be interpreted as an enrolled/usable AWS key.
Local key staging and remote enrollment are separate explicit reviews; release
requires the resulting exact generation to be enrolled and usable.

`AWSTrustLedger` owns an archive scoped by exact origin and local profile ID.
Removing broker configuration hides its AWS records but retains them for an
explicit reconnection to that same origin; another origin never inherits them.
Stored AWS grants are specific to each AWS profile and remain until explicitly
revoked or cleared by profile replacement.
Accepting or replacing a profile clears all its previous requester grants, even
when deliberately accepting identical settings again. Grant removal and profile
removal change local permission only; they do not disable an AWS trust anchor or
revoke AWS sessions (AWS-019). `verify` resolves the current stored profile and
requester key into `AWSVerifiedRequest`. Previously verified snapshots are not
provider permits: the acquisition pipeline rechecks current local trust before
every provider call.

Every mutation compares the archive's persisted uint64 sequence with the sequence
captured by the review, increments it without wrapping, and atomically saves the
entire candidate before exposing new trust. The UI captures the sequence from the same snapshot as the displayed record;
grant confirmation also checks the explicitly reviewed profile revision. Sequence
checking prevents stale reviews from overwriting replacement/revocation, including remove-and-reaccept
of the same profile. While a save is in flight, concurrent mutations and AWS
verification fail closed. After an error, the pending candidate is retained,
all AWS verification/mutations remain blocked, and **Retry pending save** saves
the identical update without a new trust decision. Serialization uses sorted
keys so retry bytes are identical. The previous confirmed snapshot may still be
displayed alongside the explicit pending-save status.

The iOS `AWSTrustStore` writes only public profile settings and approved requester
public keys to `aws-trust.json` in the existing protected Application Support
folder. Atomic writes use complete file protection and set backup exclusion;
metadata-write failure is treated as an uncertain save too. Startup strictly
validates the archive, revalidates all profiles/keys and rejects duplicate scope
records/grants, unknown/missing/null fields and unsupported archive version. Archive v2 adds handled signed proposals and local
decisions; loading v1 preserves profiles and sequence with an empty decision ledger.
The next save writes v2. It caps the archive at 1 MiB, 32 profile records, 64 grants per profile and 512 total
grants, and 128 handled proposals. Corruption/unavailability disables AWS configuration independently of
SSH/vault features. The archive version is independent of protocol/database and
software versions.

A failed save is not successful revocation: if the process ends before a failed
pre-write is retried, startup can only load the previous durable permissions.
An error after replacement may instead leave the new permissions on disk. The UI
reports uncertainty and never claims the requested update succeeded. The runtime
blocks AWS verification until the pending write succeeds; no design here proves
revocation of an AWS session or hardware protection through software tests.
Device lock/backup behavior and the actual Settings flow still require physical
phone observation under #0012.

## Signed profile proposal export and intake

`roger aws propose-profile --out FILE` implements the signed export portion of AWS-005.
It takes flags only, uses the existing requester identity/configuration, validates
all public settings, and writes a new owner-only file for explicit phone paste.
It performs no broker/AWS request and does not create an identity, phone trust,
requester grant or AWS enrollment. It refuses an existing destination (including
symlinks) and reports missing required flags without a wizard.

```sh
roger aws propose-profile --name acme-dns --display-name "ACME DNS" \
  --sso-url https://example.awsapps.com/start --sso-region us-east-2 \
  --sso-account 123456789012 --sso-role RogerBootstrap --region us-east-2 \
  --trust-anchor-arn arn:aws:rolesanywhere:us-east-2:123456789012:trust-anchor/00000000-0000-4000-8000-000000000001 \
  --profile-arn arn:aws:rolesanywhere:us-east-2:123456789012:profile/00000000-0000-4000-8000-000000000002 \
  --role-arn arn:aws:iam::123456789012:role/RogerAcmeDns \
  --certificate-ou RogerAcmeDns --expected-scope "TXT changes for ACME challenges" \
  --grant requester-01 --duration 15m --lifetime 15m --out proposal.json
```

The profile-setting flags from `--name` through `--expected-scope` are required.
Choose exactly one of `--out FILE` (offline export) or `--submit` (online delivery). `--grant` is optional
and repeatable (at most 32 unique PRO-004 requester IDs); the CLI sorts it before
signing. Session `--duration` defaults to and permits only `15m`. Proposal
`--lifetime` defaults to `15m`, permitting 300–3600 whole seconds; this is proposal
review validity, independent of request deadlines and AWS credential lifetime.
The intended phone must already trust the author's configured requester ID/key
and every proposed grant ID. The export contains public metadata and a signature,
never private keys, AWS credentials, imported certificates or endpoint overrides.

The strict 64 KiB envelope requires `v` (1), `operation` (`aws-profile-proposal`),
`proposalId` (32 lowercase hex), `nonce` (32 bytes), `authorId` (PRO-004 ID),
`createdAt`/`expiresAt` (uint64 JSON Unix seconds), `profile` (the complete validated
profile object), `requestedGrants` (explicit array, including when empty), and
`intentSignature` (64 bytes). Binary fields use canonical padded standard base64.
It accepts no caller-supplied public key, profile digest or audience. The audience
comes from the CLI/phone's exact configured broker origin, never `offline`.

Canonical signed bytes concatenate these fields:

| Type | Value |
| --- | --- |
| string | `roger.aws-profile-proposal.v1` |
| string | `aws-profile-proposal` |
| string | Proposal ID |
| string | Nonce |
| string | Broker audience |
| string | Author ID |
| uint64 | Creation Unix seconds |
| uint64 | Proposal expiry Unix seconds |
| string | SHA-256 revision derived from all validated profile settings |
| uint32 | Requested grant count |
| string, repeated | Requested requester IDs, sorted strictly ascending with no duplicates |

Go's `intents.ParseAWSProfileProposal` and Swift's `AWSProfileProposal.load`
reject malformed/mixed envelopes and invalid nested settings. The fixed domain
separates proposals from credential intents and HTTP authentication. The CLI
uses fresh cryptographic entropy for each 16-byte proposal ID and 32-byte nonce.
This envelope binds all profile settings via the canonical SHA-256 revision; no
untrusted JSON text or supplied digest is signed.

`AWSProfileImport` dispatches by the explicit operation member. A malformed
proposal never falls back to manual profile import. Manual profiles remain
supported and are visibly labeled as having no author signature. Signed proposals
must pass `AWSVerifiedProfileProposal` against current origin-scoped requester registry: resolve the
author's locally trusted Ed25519 key, verify the signature, reject `now >= expiresAt`
or creation more than 90 seconds in the future, and reject proposed grant IDs
absent from local trust. No supplied key or label creates identity trust.

Before profile acceptance the Settings review shows the verified author's local
label, ID and fingerprint, proposal ID/expiry, every requested grant ID, full
profile settings and origin. Requested grants are labeled as proposals and are
never applied by profile acceptance; separate local requester/key review remains
mandatory. Confirmation verifies the signature, current author/grant identities,
audience and time again before invoking the existing sequence-checked acceptance
path. Expiry gates new confirmations. Retrying an uncertain save persists the
already confirmed identical update; it does not create a new confirmation.

## Broker proposal delivery and durable phone decisions

This implements the broker-delivery/configuration-decision portion of AWS-004/005,
separately from AWS key enrollment, requester grants and credential release.
It changes broker schema v6 to v7 with the embedded forward-only migration
`internal/broker/migrations/007_aws_proposals.sql`; wire version 1 and software
release version are unchanged. Broker startup applies the migration to its own
state. This source change does not restart or deploy a running broker.

| Route | Authorized caller | Response |
| --- | --- | --- |
| `POST /v2/aws/profile-proposals` | Current approved requester matching signed `authorId` | 201 on create, 200 on identical retry; status only |
| `GET /v2/aws/profile-proposals` | Active phone | `{"v":1,"proposals":["ID",…]}`, at most 50 pending IDs ordered by receipt time/ID |
| `GET /v2/aws/profile-proposals/{id}` | Author or selected active phone | `v`, `proposalId`, `state`, `expiresAt`; phone also receives the original signed `proposal` |
| `POST /v2/aws/profile-proposals/{id}/decision` | Selected active phone | Same status fields, without proposal body |

Every call uses the existing signed HTTP authentication and strict 64 KiB JSON
boundary. GETs have no body or query parameters. Creation accepts only the signed
envelope above. The broker derives the revision from validated settings and
verifies its signature using the author's current approved enrollment key.
The selected phone is the one that approved that enrollment, checked active in
the write transaction; no default-phone fallback or caller-supplied route is
accepted. This routing uses the only paired phone and supplies no
local phone trust. Revoked/denied authors or revoked phones cannot create,
list, fetch or decide the affected proposal. Pending records remain retained,
without rerouting; a replacement needs a new author enrollment/proposal.

Decision bodies are exactly `{"v":1,"decision":"accepted"}` or `denied`.
`accepted` acknowledges configuration review only. States are `pending` →
`accepted`, `denied` or `expired`, with no terminal-state changes. Creation and
mutation recheck current enrollment/routing under the SQLite writer transaction.
New proposals reject expiry or creation more than 90 seconds ahead. A pending
proposal expires when broker time reaches its deadline. Status/list apply that
deadline immediately; create/decision transactions persist expiry. Expired
proposals cannot acquire a decision, including a phone decision saved locally
before expiry whose first broker delivery arrived too late. Local configuration
acceptance remains saved in that case; broker status describes its own queue.

The stored proposal ID binds the full validated envelope, not just its profile
revision. Broker serialization removes insignificant whitespace and orders outer
members using the typed Go struct; nested profile member order is retained.
A changed resubmission, including a changed signature, conflicts (409). Exact
terminal retries return the saved state even after expiry. Identical decision
retries are idempotent; conflicting decisions return 409. New expired submissions
also return 409. Invalid/mixed bodies return 400; unauthorized or unavailable
proposal access returns 403 (revoked phone authentication returns 401).

Proposal queues use the configured pending-per-requester, pending-total and
create-per-minute bounds independently of SSH/vault queues. Rate counts use broker
receipt time, not signed author time. Admission also caps retained proposals at
10,000; hitting a bound returns 429 with `Retry-After: 5`. Create/decision
transactions prune records more than one day past expiry. After pruning, lookup
returns 403 and old signed envelopes fail freshness checks. No public settings
body, signature, scope, provider value or token enters logs/audit. Post-commit
`aws.profile.proposed` and `aws.profile.decided` events contain proposal ID and
requester ID or phone fingerprint plus outcome, under the existing best-effort
stdout contract; identical retries emit no reconstructed success event.

The phone fetches proposals only through the explicit Settings refresh action.
It repeats independent local-author/signature, audience, settings, grant-ID and
deadline verification before review and again at confirmation. A broker cannot
supply an author key. Review displays the same complete fields as file paste.
**Deny proposal** stores an immutable rejection without applying configuration;
**Cancel review** closes review without a decision and leaves the queue pending.

Archive v2 atomically saves profile replacement (clearing its old grants) and an
`AWSHandledProposal` with origin, full signed proposal and decision. Neither is
visible as confirmed until the combined save succeeds. Save uncertainty blocks
all AWS mutation, lookup/delivery and request verification; **Retry pending save**
retries the identical candidate, including its handled ID. Restart loads whichever
complete archive reached disk. A failed pre-write followed by process loss cannot
claim acceptance; an after-write failure can recover the complete saved decision.

Settings refresh checks handled IDs before creating reviews. Duplicate delivery
compares canonical signed bytes and signature, resends the immutable decision,
and never calls profile replacement or clears subsequently approved grants.
Re-pasted handled proposals likewise cannot mutate the profile again. Changed
content or a conflicting local decision fails closed. No broker acknowledgment
is needed to remember that the proposal was handled. A successful acknowledgment
removes it from the broker pending queue; after a lost response, refresh either
finds no work (broker committed) or resends the same saved decision (broker did
not commit). Refresh is operator initiated; this slice adds no APNs wake-up or
background proposal polling. During a save, concurrent decisions fail closed.
Handled entries persist until a later new decision prunes entries over 90 seconds
past expiry; expired envelopes still cannot create new acceptance. The archive's
128-record/1 MiB limits refuse a new decision before profile mutation when full.

Online CLI examples (same configured enrolled identity and exact HTTPS audience):

```sh
# Use the profile flags above, replacing --out with --submit:
roger aws propose-profile --submit [PROFILE FLAGS]
# Or export first and submit/retry precisely the same signed envelope:
roger aws submit-profile --file proposal.json
roger aws profile-status --id 0123456789abcdef0123456789abcdef
```

`submit-profile` accepts flags only and never resigns or changes the exported ID.
`profile-status` accepts `--id` and the persistent `--config`; only the author can query requester status.
Online output reports the proposal ID and broker status, without claiming phone
AWS enrollment, AWS issuance or credential delivery. A transport failure reports
submission as unconfirmed and prints the ID for a status check. Creating another
proposal is a new explicit proposal, not a retry. Export mode retains its no-network
behavior; file paste confirmation does not submit to a broker unless the proposal
was received through the current broker queue.

## Verification

`fixtures/generate-aws-intent.py` independently generates public canonical vectors
in `fixtures/vectors/aws-intent.json`. Go and Swift tests consume the same vectors,
including empty, composed/decomposed Unicode and maximum-length reasons. Both suites
also sign an intent and reject substitutions to every variable field that can
change while remaining valid; widened duration is rejected during construction.
`fixtures/vectors/aws-request-go.json` adds a public Go-signed request that Swift
verifies against the expected canonical bytes and local grant. Regenerate it
from the repository root with:

```sh
ROGER_AWS_VECTOR_OUTPUT="$PWD/fixtures/vectors/aws-request-go.json" go test ./internal/intents -count=1 -run '^TestWriteAWSRequestVector$'
```

Boundary regressions cover missing/null fields, duplicates, mixed shapes,
base64 canonicalization and legacy dispatch rejection. Phone tests reject reason
substitution, wrong audience/key/requester/profile/revision, expired requests
and excessive clock skew. No software fixture proves enclave custody, AWS
behavior or device approval.

`fixtures/generate-aws-profile.py` independently regenerates the shared profile
vectors. Both languages consume valid/invalid profile examples and compare the
SHA-256 revision. Go tests mutate every variable setting; fixed version/duration
changes are rejected. Swift tests prove profile replacement rejects a previously
valid request at the local verification gate. The Go parser has fuzz seeds from
all shared profile cases. These checks exercise no AWS account or device.

`swift test --filter awsTrust` covers separate acceptance/grant authority,
origin scoping, restart, replacement/revocation, stale review sequences, archive
corruption/bounds, suspended-save concurrency, before/after-write errors and exact
retry. The disk fakes do not establish iOS file protection or observe UI behavior.

Proposal checks: `go test -race ./internal/intents ./internal/rogercli ./internal/wire`
and `swift test --filter awsProfileProposal`. `fixtures/generate-aws-proposal.py`
builds independent canonical input bytes from the shared profile vector. Regenerate
the public Go signature fixture with:

```sh
python3 fixtures/generate-aws-proposal.py
ROGER_AWS_PROPOSAL_OUTPUT="$PWD/fixtures/vectors/aws-proposal-go.json" go test ./internal/intents -count=1 -run '^TestWriteAWSProposalVector$'
```

Go checks the independent bytes before signing; Swift verifies the Go signature.
Regression checks cover envelope/settings/grant substitution, current author-key
changes, wrong audience, expiry/skew, strict nested parsing, absence/null/duplicate
fields, no fallback, required CLI flags, no overwrite, output mode, cancellation,
entropy failure and integer overflow. Actual phone paste/review remains unobserved.

AWS release checks cover separate broker routing, forged signatures, requester
isolation, revocation, duration/decision rejection and idempotent sealed delivery.
Go tests cover AWS HPKE context substitution, strict credential plaintext and
CLI option boundaries. Swift tests decrypt a synthetic phone release, prove
plaintext credentials never enter the durable archive, prove retry does not
acquire a second session, and delete ciphertext on acknowledgment. The iPhone
release build compiles these adapters. These checks do not establish live AWS
acceptance, actual biometric interaction or requester receipt on a device.
