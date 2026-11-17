# AWS intent, profiles and request verification

The Go `internal/wire` and Swift `RogerCore` libraries implement an isolated
canonical AWS credential-release intent codec. This is a foundation for
[#0012](../../issues/0012-feature-med-in-progress-aws-roles-anywhere.md), not an enabled
AWS request API. Existing broker routes and phone approval dispatch still reject
AWS shapes. Separate strict request parsers, validated profile records with revision digests,
and a pure phone verification gate are implemented. Enrollment, profile acceptance/persistence, replay tracking,
routing, provider use and delivery remain unimplemented. The remaining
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
offset over 90 seconds. `AWSLocalGrant` does not accept proposals or establish
trust; future runtime acceptance must supply these records independently of
broker assertions. Verification is not biometric approval or a provider permit.
The future provider pipeline must repeat verification with the current local
grant before provider use, and recheck the deadline after the provider returns.
Replay storage, grant revocation persistence and that pipeline remain under #0012.

## Profile validation and revision

Go `awsprofile.Parse` and Swift `AWSProfile.load` implement profile shape and
revision portions of AWS-006. They validate public settings with the existing
64 KiB/object/strict-JSON boundary, without accepting proposals, persisting trust,
enrolling keys or contacting AWS. Every field is required and non-null:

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
