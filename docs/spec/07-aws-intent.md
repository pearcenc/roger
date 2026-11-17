# AWS intent codec

The Go `internal/wire` and Swift `RogerCore` libraries implement an isolated
canonical AWS credential-release intent codec. This is a foundation for
[#0012](../../issues/0012-feature-med-in-progress-aws-roles-anywhere.md), not an enabled
AWS request API. Broker and phone request decoding still reject AWS shapes.
Enrollment, profile acceptance, signature verification, replay tracking, routing,
provider use and delivery are not implemented by this codec. The remaining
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
are fixed by the constructor, never caller-selectable. AWS-013's remaining
freshness, grants and request dispatch obligations remain unimplemented.

This format adds no HTTP routes and changes neither wire version 1 nor database
schema. Its input structs are library inputs, not JSON boundary decoders.

## Verification

`fixtures/generate-aws-intent.py` independently generates public canonical vectors
in `fixtures/vectors/aws-intent.json`. Go and Swift tests consume the same vectors,
including empty, composed/decomposed Unicode and maximum-length reasons. Both suites
also sign an intent and reject substitutions to every variable field that can
change while remaining valid; widened duration is rejected during construction.
No software fixture proves enclave custody, AWS behavior or device approval.
