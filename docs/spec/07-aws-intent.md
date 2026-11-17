# AWS intent and request verification

The Go `internal/wire` and Swift `RogerCore` libraries implement an isolated
canonical AWS credential-release intent codec. This is a foundation for
[#0012](../../issues/0012-feature-med-in-progress-aws-roles-anywhere.md), not an enabled
AWS request API. Existing broker routes and phone approval dispatch still reject
AWS shapes. Separate strict request parsers and a pure phone verification gate
are implemented. Enrollment, profile acceptance/persistence, replay tracking,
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
Profile digest construction belongs to the future profile acceptance contract;
the codec treats the accepted digest as opaque bytes. The operation and domain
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
