# AWS intent, profiles and request verification

The Go `internal/wire` and Swift `RogerCore` libraries implement an isolated
canonical AWS credential-release intent codec. This is a foundation for
[#0012](../../issues/0012-feature-med-in-progress-aws-roles-anywhere.md), not an enabled
AWS request API. Existing broker routes and phone approval dispatch still reject
AWS shapes. Strict request parsers, validated profiles/revisions, a pure phone
verification gate, and local profile/grant acceptance with protected storage are
implemented. Signed CLI proposal export and phone paste intake are also available.
AWS key enrollment, broker proposal queues/routing, replay tracking,
provider use and delivery remain unimplemented. The remaining
requirements remain in the [design draft](proposed/aws-roles-anywhere.md).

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
Nonce generation and replay enforcement belong to the future request boundary.
Profile digest construction is defined below; the intent codec treats the
accepted digest as opaque bytes. The operation and domain
are fixed by the constructor, never caller-selectable.

This format adds no HTTP routes and changes neither wire version 1 nor database
schema. Its input structs are library inputs, not JSON boundary decoders.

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
in the body. The existing approval dispatch rejects this shape rather than
inferring a vault request from `recipientKey` (AWS-013).

`AWSVerifiedRequest` rebuilds canonical bytes and checks the Ed25519 signature
against a caller-supplied `AWSLocalGrant` from local trust. It requires an exact
requester ID, local profile ID and revision match (AWS-006/013). It rejects
`now >= expiresAt`, creation over 90 seconds in the future, and a broker clock
offset over 90 seconds. `AWSLocalGrant` itself does not accept proposals or establish
trust. The local ledger below resolves its records independently of broker
assertions. Verification is not biometric approval or a provider permit.
The future provider pipeline must repeat verification with the current local
grant before provider use, and recheck the deadline after the provider returns.
Replay storage, grant revocation persistence and that pipeline remain under #0012.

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

The Settings **AWS profiles and requester grants** screen implements the manual
local-review portion of AWS-004/005 and revision-bound trust from AWS-006/013.
The operator pastes public profile JSON, explicitly opens its review, and accepts
it for the displayed exact broker origin. The review shows all validated settings,
including account/role/anchor/profile, expected permission scope clearly labeled
as descriptive, duration, SSO settings, OU and computed revision. Values are plain
sanitized text with bounded lines and an explicit expansion control. Cancel
creates no record. No clipboard read is automatic and no proposal is fetched.
Signed CLI export/paste uses the same profile review path as described below;
authenticated broker delivery remains unimplemented.

Profile acceptance and requester grants are separate actions. After acceptance,
the operator selects a locally trusted requester from the current phone policy,
reviews its label, ID and exact key fingerprint beside the full profile, and
explicitly grants access. The selected identity/key must still match current
local policy at confirmation. A saved grant permits asking; it performs no key
enrollment, biometric authorization, AWS session creation or credential release.
Configuration acceptance must never be interpreted as an enrolled/usable AWS key.
The UI states that key enrollment and release are not available yet.

`AWSTrustLedger` owns an archive scoped by exact origin and local profile ID.
Removing broker configuration hides its AWS records but retains them for an
explicit reconnection to that same origin; another origin never inherits them.
Stored AWS grants are independent of SSH/vault grants and remain until explicitly
revoked or cleared by profile replacement.
Accepting or replacing a profile clears all its previous requester grants, even
when deliberately accepting identical settings again. Grant removal and profile
removal change local permission only; they do not disable an AWS trust anchor or
revoke AWS sessions (AWS-019). `verify` resolves the current stored profile and
requester key into `AWSVerifiedRequest`. Previously verified snapshots are not
provider permits: the future acquisition pipeline must recheck current local
trust before every provider call.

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
records/grants, unknown/missing/null fields and unsupported archive version. It
caps the archive at 1 MiB, 32 profile records, 64 grants per profile and 512 total
grants. Corruption/unavailability disables AWS configuration independently of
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

`roger aws propose-profile` implements the signed export portion of AWS-005.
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

The profile-setting flags from `--name` through `--expected-scope`, plus `--out`,
are required. `--grant` is optional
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
must pass `AWSVerifiedProfileProposal` against current phone policy: resolve the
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

There is no broker transport, proposal acknowledgment, automatic proposal polling
or durable proposal-ID consumption yet. Re-pasting within validity still requires
another explicit review/confirmation and clears prior grants if accepted. Those
limits do not authorize replay or automatic acceptance in a future broker path;
queue idempotency, routing and durable proposal decisions remain under #0012.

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
