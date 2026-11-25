# 01 Protocol

This document defines every byte format, signature, API route, state machine, and file format that the phone, the broker, and `roger` share. The [iOS](02-ios-app.md), [broker](03-broker.md), and [secret release](05-secret-release.md) specifications say how each side implements them.

## 1. General conventions

| ID | Requirement |
| --- | --- |
| PRO-001 | API bodies are JSON in UTF-8 with a top-level object. A receiver MUST reject bodies over 64 KiB, unknown members, duplicate members, and a `v` other than `1` (error `unsupported_version`). Member names are camelCase. |
| PRO-002 | Binary values in JSON are standard base64 with padding. A key fingerprint is `SHA256:` followed by the unpadded standard base64 of the SHA-256 of the SSH public-key blob, as OpenSSH prints it. |
| PRO-003 | Times are integer Unix seconds in UTC. Other 64-bit unsigned values, including certificate serials and audit sequences, are decimal strings in JSON. |
| PRO-004 | Identifiers MUST match the grammars in the table below. A receiver MUST validate them before using them in a lookup, path, command argument, or signature. |
| PRO-005 | `reason` is 0 to 256 bytes of UTF-8 and MUST NOT contain Unicode control characters (category Cc), U+2028, or U+2029. `itemName` is 1 to 256 bytes of UTF-8 under the same character rule. Both are bound into signed messages as exact bytes and sanitized only when rendered. `denialReason` is 1 to 4096 bytes of UTF-8 that is not made only of whitespace. It may contain line breaks and any other Unicode text, is stored and returned byte for byte, enters no Roger signed message other than the HTTP authentication of the upload that carries it, and is untrusted text to whoever renders it (PRO-048). |

| Identifier | Grammar |
| --- | --- |
| `requestId` | 32 lowercase hexadecimal characters encoding 16 random bytes |
| `hostId`, `requesterId`, `brokerId` | `[a-z0-9][a-z0-9._-]{0,62}` |
| `account` | `[a-z_][a-z0-9_-]{0,31}` |
| CIDR | An IPv4 network in canonical text: four decimal octets without leading zeros, `/`, and a prefix length from 0 to 32 without leading zeros, with every host bit zero; for example `100.64.0.10/32` or `10.0.0.0/8` |
| Principal | 1 to 255 bytes in the range `0x21` to `0x7E`, excluding `,` |
| `itemId`, `vaultId` | `[A-Za-z0-9][A-Za-z0-9_-]{0,63}` |

Roger v1 is IPv4 only (D40). A receiver rejects an IPv6 CIDR, and `roger` makes every SSH connection over IPv4 (MNT-006), so that the source address a host's `sshd` observes can always be expressed in a certificate.

## 2. Wire primitives

All signed data uses the SSH wire primitives of RFC 4251.

| Primitive | Encoding |
| --- | --- |
| `uint32` | 4 bytes, big-endian |
| `uint64` | 8 bytes, big-endian |
| `string` | `uint32` length, then that many bytes |
| `mpint` | `string` holding a two's-complement big-endian integer in minimal form |

A positive `mpint` has its leading zero bytes stripped, then one `0x00` byte prepended when the high bit of the first byte is set.

| ID | Requirement |
| --- | --- |
| PRO-006 | Decoders MUST reject truncated input, a length that overruns the buffer, trailing bytes after the final field, and any `mpint` that is negative, zero, or not minimal. Decoders MUST bound every length before allocating. |

## 3. Keys and public-key blobs

Roger signs with two key types. Every public key that verifies a signature, whatever its purpose, travels in OpenSSH public-key text form: algorithm name, a space, and the base64 blob.

| Algorithm | Blob |
| --- | --- |
| `ssh-ed25519` | `string "ssh-ed25519"`, `string key` (32 bytes) |
| `ecdsa-sha2-nistp256` | `string "ecdsa-sha2-nistp256"`, `string "nistp256"`, `string Q` (65 bytes: `0x04`, X, Y) per RFC 5656 |

| Key | Holder | Algorithm | Signs |
| --- | --- | --- | --- |
| CA key | Phone Secure Enclave | P-256 | OpenSSH user certificates only |
| Transport key | Phone Secure Enclave | P-256 | HTTP request authentication |
| Requester identity key | Requester machine | Ed25519 | HTTP request authentication and request intents |
| Leaf key | `roger`, per certificate request | Ed25519 | SSH authentication only |
| Recipient key | `roger`, per secret request | X25519 | Nothing; it opens one sealed result (section 9.2) |

The recipient key is the one key that is not an SSH key. Its public half is 32 raw bytes, carried in JSON as base64 (PRO-002) in the member `recipientKey`. It has no OpenSSH text form, signs nothing, and is never accepted where a signing key is expected.

| ID | Requirement |
| --- | --- |
| PRO-007 | Parsers MUST accept only the two blob forms above. A P-256 point MUST be uncompressed, 65 bytes, and on the curve. An Ed25519 key MUST be 32 bytes. Any other algorithm, any private-key material, and any trailing data MUST be rejected. |

## 4. OpenSSH user certificate

Roger issues one certificate format: an Ed25519 user certificate signed by a P-256 CA. OpenSSH certificates are not X.509. The format follows OpenSSH [PROTOCOL.certkeys](https://raw.githubusercontent.com/openssh/openssh-portable/V_9_9_P2/PROTOCOL.certkeys).

### 4.1 Layout

| # | Field | Type | v1 value |
| --- | --- | --- | --- |
| 1 | Algorithm | `string` | `ssh-ed25519-cert-v01@openssh.com` |
| 2 | Nonce | `string` | 32 random bytes chosen by the phone |
| 3 | Leaf public key | `string` | 32-byte Ed25519 key from the request |
| 4 | Serial | `uint64` | Random, nonzero, chosen by the phone |
| 5 | Type | `uint32` | `1` (user) |
| 6 | Key ID | `string` | `roger:` followed by the request ID |
| 7 | Valid principals | `string` | Packed sequence of `string`; exactly one in v1 |
| 8 | Valid after | `uint64` | Approval time minus 60 seconds |
| 9 | Valid before | `uint64` | Approval time plus the signed `durationSeconds` ([04 section 2](04-ssh-policy-and-hosts.md)) |
| 10 | Critical options | `string` | Packed sequence of (`string name`, `string data`) |
| 11 | Extensions | `string` | Packed sequence of (`string name`, `string data`) |
| 12 | Reserved | `string` | Empty |
| 13 | Signature key | `string` | The CA public-key blob (section 3) |
| 14 | Signature | `string` | See 4.3 |

### 4.2 Options

| Name | Kind | `data` |
| --- | --- | --- |
| `source-address` | Critical option | A `string` holding comma-separated CIDR blocks: the request's `sourceAddresses`, in order (PRO-047) |
| `permit-pty` | Extension | Empty |

These two are the only options Roger can encode or decode. An option with a value nests its encoding: `data` is itself a `string` whose content is another `string` holding the value.

### 4.3 Signature

The CA signs fields 1 through 13, including the length prefix of field 13. The phone passes those bytes to the message-signing API, which hashes once with SHA-256. Field 14 contains:

```text
string  "ecdsa-sha2-nistp256"
string  signature-blob
          mpint r
          mpint s
```

The Security framework returns an X9.62 DER `SEQUENCE { INTEGER r, INTEGER s }`. The converter reads exactly that structure and re-encodes `r` and `s` as `mpint`.

### 4.4 Requirements

| ID | Requirement |
| --- | --- |
| PRO-008 | The encoder MUST emit the layout in 4.1 exactly, with type `1`, a fresh 32-byte random nonce, and an empty reserved field. |
| PRO-009 | Option names MUST be sorted bytewise ascending within their sequence and appear at most once. The encoder and decoder support only the two names in 4.2. The decoder MUST reject any other critical option or extension name, including `force-command` and the forwarding and `permit-user-rc` extensions that OpenSSH defines, a flag with non-empty data, and a valued option whose data is not exactly one nested `string`. |
| PRO-010 | The signature MUST cover fields 1 through 13 and be computed with ECDSA over SHA-256, hashing exactly once. The DER converter MUST reject long-form lengths, trailing bytes, negative or zero integers, non-minimal integers, and integers longer than 33 bytes. |
| PRO-011 | The strict decoder MUST reject: any algorithm other than `ssh-ed25519-cert-v01@openssh.com`; a type other than `1`; serial `0`; no principals, an empty principal, or more than one principal; `validAfter ≥ validBefore`; a non-empty reserved field; a signature key that is not a P-256 blob; a signature algorithm other than `ecdsa-sha2-nistp256`; and trailing bytes at any nesting level. |
| PRO-012 | The text form is the algorithm name, a space, the base64 of fields 1 through 14, and an optional comment. `roger` stores it as `<keyfile>-cert.pub`. A certificate blob MUST NOT exceed 4096 bytes. |
| PRO-013 | The key ID MUST be `roger:<requestId>`. The serial MUST be a uniformly random nonzero `uint64`. |

## 5. Roger signed messages

Every application signature covers a message built from wire primitives that begins with a domain tag. No signature ever covers JSON text. A verifier rebuilds the message from typed fields it has validated.

| Domain tag | Signed by | Verified by | Purpose |
| --- | --- | --- | --- |
| `roger.http-auth.v1` | Requester identity key, transport key | Broker | One HTTP request (section 6.2) |
| `roger.request-intent.v2` | Requester identity key | Broker, phone | The certificate a requester asks for (section 7.2) |
| `roger.secret-intent.v1` | Requester identity key | Broker, phone | The release or list a requester asks for (section 7.2) |

An OpenSSH certificate prefix begins with the string `ssh-ed25519-cert-v01@openssh.com`, so it cannot collide with any tag. A fourth tag, `roger.secret-release.v1`, begins the context string of a sealed result (section 9.2). Nothing signs it.

| ID | Requirement |
| --- | --- |
| PRO-014 | A key MUST sign only the message types listed for it. The CA key MUST sign only certificate prefixes that the phone itself encoded. A verifier MUST check the domain tag and reject unknown tags, so that SSH signatures, HTTP signatures, and the two kinds of intent signature are never interchangeable. |
| PRO-015 | An Ed25519 signature is 64 raw bytes. A P-256 application signature is 64 raw bytes: `r` then `s`, each 32 bytes big-endian. Verifiers MUST reject other lengths and MUST reject `r` or `s` equal to zero or not less than the group order. |

## 6. HTTP API

### 6.1 Transport

| ID | Requirement |
| --- | --- |
| PRO-016 | Clients MUST use the broker's advertised `https` origin and validate TLS normally. Clients MUST NOT follow redirects. Every response carries `Cache-Control: no-store`. Authentication material MUST NOT appear in a URL. |

The broker itself serves plain HTTP on a loopback listener behind an operator-managed reverse proxy. See [03](03-broker.md).

### 6.2 Request authentication

Each authenticated request carries one header:

```text
Authorization: Roger1 key="SHA256:<fingerprint>", ts="<unix seconds>", sig="<base64>"
```

The three parameters appear once each, in this order. The signature covers:

```text
string  "roger.http-auth.v1"
string  audience        the broker's advertised origin, for example "https://broker.example"
string  key             the fingerprint text from the header
string  method          uppercase, for example "POST"
string  target          the path and, if present, "?" and the query, exactly as sent
uint64  ts
string  body-hash       SHA-256 of the request body, 32 raw bytes; of the empty string when there is no body
```

| ID | Requirement |
| --- | --- |
| PRO-017 | The broker MUST verify, in order: the header parses exactly; the key fingerprint names an enrolled, unrevoked requester or phone; `ts` is within 90 seconds of broker time; the signature verifies over the rebuilt message. Any failure returns `unauthenticated` without saying which check failed. The broker derives caller identity only from this signature, never from proxy headers or a caller-supplied address. The broker keeps no replay cache. Approval and enrollment decisions have immutable idempotency rules (PRO-021, PRO-026, PRO-027, PRO-029). Catalog PUT/DELETE reapply their mutation inside that window: publication is last-write-wins and removal deletes the retained catalog, including after an intervening publication. |

### 6.3 Errors and limits

Errors have one shape:

```json
{"error": {"code": "conflict", "message": "request is not pending", "state": "expired"}}
```

`state` appears only on `conflict` and `expired` errors about a request.

| Code | HTTP status | Meaning |
| --- | --- | --- |
| `bad_request` | 400 | Malformed or invalid body, parameter, or identifier |
| `unknown_field` | 400 | A JSON member the schema does not define |
| `unsupported_version` | 400 | `v` is not `1` |
| `unauthenticated` | 401 | Missing or invalid request signature |
| `forbidden` | 403 | Authenticated, but the permission is absent |
| `not_found` | 404 | No such resource, or the caller does not own it |
| `conflict` | 409 | State transition not allowed, or a differing artifact for the same request |
| `expired` | 410 | The request deadline has passed |
| `payload_too_large` | 413 | Body over 64 KiB |
| `rate_limited` | 429 | Rate or queue bound exceeded; carries `Retry-After` |
| `internal` | 500 | Unexpected failure, including a state change that could not be recorded; no detail |

| ID | Requirement |
| --- | --- |
| PRO-018 | Errors MUST use the shape and codes above. A request ID that exists but belongs to another caller MUST return `not_found`. An unguessable ID is never authorization. Error messages MUST NOT contain secrets or request bodies. |
| PRO-019 | The broker MUST enforce the limits in section 11 and answer `rate_limited` with a `Retry-After` header when a creation rate or queue bound is exceeded. |

### 6.4 Routes

| Method and path | Caller | Requires | Purpose |
| --- | --- | --- | --- |
| `GET /healthz` | Anyone | Nothing | Liveness; body is `{"status":"ok"}` or `{"status":"degraded"}` only |
| `GET /v1/hosts` | Requester | Enrolled | Manifest entries the requester may request |
| `POST /v1/requesters` | Proposed requester key | Self-signed; existing paired phone selected | Propose a requester enrollment |
| `GET /v1/requesters/me` | Proposed requester key | Own enrollment only | Read pending, approved or denied enrollment |
| `GET /v1/enrollments` | Phone | Registered | List own pending requester enrollments |
| `POST /v1/enrollments/{id}/result` | Phone | Enrollment belongs to this phone | Persist approved host grants or denial |
| `POST /v1/requests` | Requester | Access to the host and account, or to the vault entry | Create an immutable request |
| `GET /v1/requests/{id}` | Requester | Ownership | State and result; optional long poll |
| `POST /v1/phones` | Phone | Initial registration or open setup window | Register public keys (section 8.1) |
| `GET /v1/phones/me` | Phone | Registered | Enrollment record and broker time |
| `PUT /v1/phones/me/push-token` | Phone | Registered | Store the APNs device token |
| `GET /v1/approvals` | Phone | Registered | List pending work for this phone |
| `GET /v1/approvals/{id}` | Phone | Registered | Fetch one immutable request |
| `POST /v1/approvals/{id}/result` | Phone | Registered | Submit a certificate, a sealed result, or a denial |
| `POST /v1/aws/profile-proposals` | Requester | Approved enrollment matching the signed `authorId` | Submit a signed AWS profile proposal |
| `GET /v1/aws/profile-proposals` | Phone | Active | List pending proposal IDs routed to this phone |
| `GET /v1/aws/profile-proposals/{id}` | Requester or phone | Author, or the selected active phone | Proposal status; the phone also receives the signed proposal |
| `POST /v1/aws/profile-proposals/{id}/decision` | Phone | Selected active phone | Store an immutable configuration decision |
| `POST /v1/aws/requests` | Requester | Approved enrollment whose phone is unrevoked | Create an immutable AWS credential request |
| `GET /v1/aws/requests/{id}` | Requester | Ownership | State and sealed credential result; optional long poll |
| `GET /v1/aws/approvals` | Phone | Registered | List pending AWS credential requests routed to this phone |
| `GET /v1/aws/approvals/{id}` | Phone | Request routed to this phone | Fetch one immutable AWS credential request |
| `POST /v1/aws/approvals/{id}/result` | Phone | Routed phone; requester enrollment still approved on it | Submit a sealed credential result or a denial |

The phone's SSH and vault queue, fetch and result routes exclude AWS requests,
and the AWS routes exclude SSH and vault requests. `GET /v1/requests/{id}` still
returns an AWS request to its owning requester, in the same state shape. Bodies and responses are
defined in [the AWS proposal contracts](07-aws-intent.md#broker-proposal-delivery-and-durable-phone-decisions)
and [the AWS release wire shapes](07-aws-intent.md#broker-release-routes).

The phone's connection to 1Password during an approved read is 1Password's own protocol, spoken by 1Password's client code ([05 section 4](05-secret-release.md)); Roger defines no route for it.

## 7. Requests

### 7.1 Creating and reading

`GET /v1/hosts` returns:

```json
{
  "v": 1,
  "manifestDigest": "SHA256:<digest>",
  "hosts": [
    {
      "id": "storage-01",
      "name": "Example storage host",
      "kind": "ssh",
      "address": "storage-01.example",
      "port": 22,
      "accounts": ["agent-ops"]
    },
    {"id": "vault-01", "name": "Example vault", "kind": "vault"}
  ]
}
```

There are two kinds of request, and the `kind` of the host a request names decides which it is. A request for a host of kind `ssh` is a certificate request: it asks for one SSH user certificate. A request for an entry of kind `vault` is a secret request: it asks the phone to read one 1Password item, or the list of item names, and seal the result (section 9). There is no other kind.

For a certificate request, `POST /v1/requests` takes:

```json
{
  "v": 1,
  "requestId": "9f2c4e5a0b1d4c7e8f3a6b9c0d1e2f34",
  "requesterId": "agent-host-03",
  "createdAt": 1794480000,
  "expiresAt": 1794480300,
  "reason": "Rotate storage logs",
  "publicKey": "ssh-ed25519 AAAA...",
  "hostId": "storage-01",
  "account": "agent-ops",
  "sourceAddresses": ["100.64.0.10/32"],
  "durationSeconds": 1200,
  "intentSignature": "<base64, 64 bytes>"
}
```

Every certificate request names the login account and the source addresses it wants that certificate limited to; neither has a default. A secret request has a different body (section 9.1): it carries a recipient key in place of the leaf key, and no account or source address.

`GET /v1/requests/{id}` returns the state and, when issued, the certificate:

```json
{
  "v": 1,
  "requestId": "9f2c4e5a0b1d4c7e8f3a6b9c0d1e2f34",
  "state": "issued",
  "createdAt": 1794480000,
  "expiresAt": 1794480300,
  "decidedAt": 1794480042,
  "certificate": "ssh-ed25519-cert-v01@openssh.com AAAA...",
  "caFingerprint": "SHA256:<phone-ca-fingerprint>",
  "serial": "8839127364519023847"
}
```

A secret request that the phone has answered has the state `released` and carries the sealed result in place of the three certificate members:

```json
{
  "v": 1,
  "requestId": "<request-id>",
  "state": "released",
  "createdAt": 1794480000,
  "expiresAt": 1794480300,
  "decidedAt": 1794480042,
  "sealedResult": "<base64>"
}
```

A denied request carries `denialCode` in place of those members, and `denialReason` when the approver supplied a note (PRO-048):

```json
{
  "v": 1,
  "requestId": "9f2c4e5a0b1d4c7e8f3a6b9c0d1e2f34",
  "state": "denied",
  "createdAt": 1794480000,
  "expiresAt": 1794480300,
  "decidedAt": 1794480042,
  "denialCode": "user_denied",
  "denialReason": "Not during the backup window.\nAsk again after 02:00."
}
```

| ID | Requirement |
| --- | --- |
| PRO-020 | `GET /v1/hosts` returns only the hosts that the caller's registry entry lists, with the members shown for each kind, plus the manifest digest. An entry of kind `vault` has only `id`, `name`, and `kind`. `accounts` is the list of accounts the caller may request on an `ssh` host under PRO-039, and is omitted when neither the manifest nor the registry restricts them. It MUST NOT return entries for other requesters or any phone policy. |
| PRO-021 | `POST /v1/requests` MUST validate, for every request: `requesterId` equals the authenticated requester; `createdAt` is within 90 seconds of broker time; `expiresAt − createdAt` is between 30 and 300 seconds; the requester's registry entry lists the host (PRO-039); and `intentSignature` verifies over the intent message for the host's `kind` (PRO-024). For a host of kind `ssh` it MUST also validate: `publicKey` is a bare `ssh-ed25519` public key; `account` is present and valid under PRO-004; `sourceAddresses` satisfies PRO-047; `durationSeconds` is a whole number from 300 to 21,600 inclusive; the manifest and the registry entry permit the account (PRO-039); and `recipientKey`, `itemId`, and `itemName` are absent. For an entry of kind `vault` it applies PRO-049 and PRO-043 instead. No member has a default: a certificate request that lacks `account`, `sourceAddresses`, or `durationSeconds` is rejected with `bad_request` and never completed by the broker. The request ID is the idempotency key. Replaying a byte-identical body returns `200` with the current state. A different body under an existing ID returns `conflict`. A new request returns `201` and state `pending`. |
| PRO-022 | `GET /v1/requests/{id}` returns state and decision metadata, including a certificate, a sealed result (PRO-051), or a denial's code and note, to the owning requester only. With `?wait=N`, where N is 0 to 30, the broker holds the response until the state is no longer `pending` or N seconds pass. |
| PRO-047 | `sourceAddresses` is an array of 1 to 32 CIDRs (PRO-004): the source addresses the requester asks its certificate to be limited to. The array MUST be in canonical order, ascending by network address as an unsigned 32-bit integer and then by prefix length, and MUST NOT repeat an entry. A receiver validates the array and rejects one that is missing, empty, too long, out of order, or repeated, or that holds a non-canonical CIDR; it never sorts, deduplicates, or repairs it. Overlapping entries are permitted. The same array, joined with `,`, is the value signed in the intent (section 7.2) and the value of the certificate's `source-address` option (section 4.2). |

### 7.2 Intent

The requester signs one of two messages with its identity key. For a certificate request:

```text
string  "roger.request-intent.v2"
string  requestId
string  audience
string  requesterId
uint64  createdAt
uint64  expiresAt
string  reason
string  leaf public-key blob
string  hostId
string  account
string  sourceAddresses  the request's CIDRs joined with ",", in the order sent
uint32  durationSeconds  whole seconds of validity after approval
```

For a secret request:

```text
string  "roger.secret-intent.v1"
string  requestId
string  audience
string  requesterId
uint64  createdAt
uint64  expiresAt
string  reason
string  hostId
string  recipientKey     the 32 raw bytes of the X25519 public key
string  itemId           empty for a list
string  itemName         empty for a list
```

Each intent covers every member of its request body except `v` and the signature itself. Everything that authorizes something exists only inside it: the account, source addresses and duration of a certificate, and the item and recipient key of a release.

Certificate requests use the broker’s exact advertised HTTPS origin as their audience. File approval exchange is not supported. The legacy `offline` wire vectors remain codec regression fixtures only.

| ID | Requirement |
| --- | --- |
| PRO-024 | The requester MUST sign the intent message for the kind of request it makes. The broker and the phone MUST each choose the message from the `kind` of the host in their own configuration, never from the request, rebuild it from the typed request fields, and verify it against their own independently enrolled copy of the requester's public key. A certificate intent therefore never authorizes a release, nor the reverse. The phone's check is the one that authority rests on. A request member that the intent does not cover MUST NOT influence what is displayed, encoded, or authorized. A protocol revision that adds an authorizing member adds it to the intent, under a new domain tag. |

## 8. Phone routes

### 8.1 Registration

`POST /v1/phones` takes:

```json
{
  "v": 1,
  "deviceLabel": "Operator iPhone",
  "transportKey": "ecdsa-sha2-nistp256 AAAA...",
  "caKey": "ecdsa-sha2-nistp256 AAAA..."
}
```

The request is authenticated as in 6.2, signed by the transport key in the body. The response is:

```json
{"v": 1, "phoneId": "SHA256:<transport-fingerprint>", "caFingerprint": "SHA256:<ca-fingerprint>"}
```

| ID | Requirement |
| --- | --- |
| PRO-026 | On a fresh database the broker automatically accepts its first new phone, without a `pair` command or timeout. The header key MUST equal the fingerprint of `transportKey`. Accepting that phone, saving its default-route identity, and permanently closing initial registration MUST be atomic, including across concurrent registrations and process restarts. Existing databases with any phone registration are already bootstrapped; upgrades MUST NOT reopen initial registration. Revocation or deletion MUST NOT reopen it or select a replacement default. Additional or replacement phones require an explicit operator-opened, bounded setup window; one window admits one new registration. A byte-identical repeat returns `200` and the existing record at any time, without restoring revoked authority. Reusing a transport key with a different CA, or a CA with a different transport key, returns `conflict`. Registration deploys no SSH trust. |
| PRO-027 | `GET /v1/phones/me` returns the phone ID, CA fingerprint, `serverTime`, and `pushConfigured`, a boolean reporting whether this broker has APNs sending configured. It reveals no APNs credential. A revoked phone fails authentication under PRO-017. `PUT /v1/phones/me/push-token` takes `{"v":1,"token":"<hex>","environment":"sandbox"|"production","topic":"<bundle id>"}` and replaces the stored token for that phone. The phone uploads this during pairing and whenever its token changes. |

### 8.2 Approvals

`GET /v1/approvals` returns at most 50 entries, oldest first:

```json
{"v": 1, "serverTime": 1794480012, "approvals": [{"requestId": "9f2c...", "createdAt": 1794480000, "expiresAt": 1794480300}]}
```

`GET /v1/approvals/{id}` returns the immutable request:

```json
{
  "v": 1,
  "serverTime": 1794480012,
  "state": "pending",
  "request": { "...": "the exact body the requester submitted" }
}
```

The broker adds nothing of its own to the request. Everything the phone acts on is covered by the requester's intent signature.

`POST /v1/approvals/{id}/result` takes one of:

```json
{"v": 1, "decision": "approved", "certificate": "ssh-ed25519-cert-v01@openssh.com AAAA..."}
```

```json
{"v": 1, "decision": "approved", "sealedResult": "<base64>"}
```

```json
{"v": 1, "decision": "denied", "denialCode": "user_denied"}
```

An approval carries `certificate` for a certificate request and `sealedResult` for a secret request (PRO-051). `denialReason` is the approver's optional note to the requester (PRO-005):

```json
{"v": 1, "decision": "denied", "denialCode": "user_denied", "denialReason": "Not during the backup window.\nAsk again after 02:00."}
```

Denial codes are `user_denied`, `policy_rejected`, `unknown_requester`, `invalid_intent`, `clock_skew`, `unsupported`, and, for a secret request only, `name_mismatch` and `item_not_found` (PRO-046). The note never replaces the code. It is a different thing from `reason`, which is the requester's claim to the approver.

| ID | Requirement |
| --- | --- |
| PRO-028 | Approval routes return work only to its registered, unrevoked target phone. An explicit manifest `caFingerprint` selects that phone; an omitted fingerprint selects the durably recorded first-paired default. A missing or revoked default makes the entry unavailable, never reroutes it to another phone. Routing grants no local phone policy, requester trust or SSH host trust. |
| PRO-029 | A result upload is idempotent by request ID plus the complete decision: for an approval, the SHA-256 of the artifact, which is the certificate text or the sealed result; for a denial, the denial code and the exact bytes of the denial note, or its absence. Repeating an identical upload returns `200` with the stored decision. A different artifact, a changed, added, or removed note, or a decision that differs from the stored one returns `conflict` and changes nothing. An upload for a request that is `expired` returns `conflict` with that state; the broker stores neither the artifact nor the note. The broker MUST store the decision durably, a note in the same transaction as the transition to `denied`, before it answers `200`. |
| PRO-051 | An approval for a certificate request carries `certificate` and no `sealedResult`. An approval for a secret request carries `sealedResult` and no `certificate`. The broker answers `bad_request` to the wrong member, to both, and to a `sealedResult` that is not the base64 of 49 to 32,816 bytes. The broker cannot open a sealed result and checks nothing else about it. A stored sealed result moves the request to `released`. `GET /v1/requests/{id}` returns it to the owning requester as `sealedResult` until the request's `expiresAt`. At that time the broker deletes the bytes and keeps their SHA-256; a later read returns the state without the member. |
| PRO-048 | A `denialReason` is valid only with `"decision": "denied"`. The phone omits the member when the approver typed nothing or only whitespace, and otherwise sends the text exactly as entered. The broker answers `bad_request` to a note that is empty, whitespace-only, over 4096 bytes, or not valid UTF-8. The note exists in exactly three places: the phone's own history, the broker's stored decision, and the `GET /v1/requests/{id}` response to the owning requester. It MUST NOT appear in a push payload, an audit event, an operational log, an error message, or a response to any other caller. The note is the approver's guidance to the requester, and an agent may change course because of it, for example by narrowing a request, giving a better reason, or stopping a task (D30). It grants nothing: an agent that acts on it stays within its own permissions and instructions, as with any other message it receives. The phone does not sign it and it reaches the requester through the broker, so every consumer treats it as untrusted input: it is never evaluated, executed, or passed to a shell, and a terminal renderer neutralizes control characters before printing it. |

### 8.3 Request lifecycle

```text
pending → issued | released | denied | expired
```

`issued` is the end state of an approved certificate request, and `released` of an approved secret request.

| ID | Requirement |
| --- | --- |
| PRO-030 | Every transition MUST be a compare-and-set on the current state. `expired` is entered when broker time reaches `expiresAt` while `pending`. `issued` means that the broker stored a certificate, and `released` that it stored a sealed result; neither means that the requester fetched or used it. An issued certificate stays readable by its owner, and a sealed result until the request's `expiresAt` (PRO-051). Queue state says nothing about cryptographic validity: a certificate signed just before expiry remains valid until its own `validBefore`. |

## 9. Secret release

Behavior is specified in [05](05-secret-release.md). This section fixes the formats. A request for a vault entry asks the phone to read one item, or the list of item names, from the 1Password vault that the entry names, and to seal the result to the requester. It has no lifecycle beyond section 8.3: the broker records the request and the sealed result, and can open neither.

### 9.1 Request

A release request names a vault entry and carries a recipient key, an item ID, and the item's name:

```json
{
  "v": 1,
  "requestId": "<request-id>",
  "requesterId": "agent-host-03",
  "createdAt": 1794480000,
  "expiresAt": 1794480300,
  "reason": "Deploy the example service",
  "hostId": "vault-01",
  "recipientKey": "<base64, 32 bytes>",
  "itemId": "<item-id>",
  "itemName": "Example deployment token",
  "intentSignature": "<base64, 64 bytes>"
}
```

A list request names a vault entry and carries the recipient key and neither item member. The requester supplies the ID and name itself, from an earlier list or from its own configuration. The phone displays the name and contacts no one to check it before the decision. It checks the name when it reads the item (section 9.4).

| ID | Requirement |
| --- | --- |
| PRO-043 | `itemId` and `itemName` appear only in a secret request and MUST be both present or both absent. Both present asks for a release and both absent asks for the list. The broker applies this rule from the manifest and answers `bad_request` to a violation and to a name that fails PRO-005. The phone applies the same rule from its own policy. The intent message carries both values, or two empty strings when they are absent. |
| PRO-049 | A secret request names a manifest entry of kind `vault` in `hostId` and carries `recipientKey`: the standard base64 of exactly 32 bytes, an X25519 public key that the requester generated for this request and uses for no other. It MUST NOT carry `publicKey`, `account`, `sourceAddresses`, or `durationSeconds`, and a certificate request MUST NOT carry `recipientKey`. The broker and the phone each reject a request with a member of the other kind, and a recipient key of any other length. The requester keeps the private half in memory only and discards it when the request ends. |

### 9.2 Sealing

The phone seals its answer with HPKE ([RFC 9180](https://www.rfc-editor.org/rfc/rfc9180.html)), single-shot, in base mode:

```text
KEM     DHKEM(X25519, HKDF-SHA256)    0x0020
KDF     HKDF-SHA256                   0x0001
AEAD    ChaCha20-Poly1305             0x0003
info    string  "roger.secret-release.v1"
        string  requestId
        string  hostId
        string  itemId      empty for a list
        string  itemName    empty for a list
aad     empty
```

`info` is built from the wire primitives of section 2. The sealed result is the 32-byte encapsulated key followed by the ciphertext with its 16-byte tag. It travels as base64 in the member `sealedResult`.

| ID | Requirement |
| --- | --- |
| PRO-050 | The phone MUST seal the plaintext of section 9.3 or 9.4 as above, to the `recipientKey` of the request whose intent it verified, with `info` built from that request's own fields. Every seal uses a fresh encapsulation. The requester opens the result with the matching private key and with `info` rebuilt from the request it sent, and discards a result that does not open. Opening proves that the result was sealed for this request's key, item, and vault entry. It does not prove who sealed it: base mode does not authenticate the sender, and no Roger signature covers a sealed result. |

### 9.3 List plaintext

The plaintext of a list is one JSON object:

```json
{
  "v": 1,
  "items": [
    {"id": "<item-id>", "name": "Example deployment token", "category": "ApiCredentials"}
  ]
}
```

`name` is the item's title in 1Password, and `category` is the category string that the 1Password core returns.

| ID | Requirement |
| --- | --- |
| PRO-045 | The list plaintext MUST contain only the members shown, for every item that the read returned. It MUST NOT contain values, field names, notes, URLs, tags, attachments, or any other provider property. |

### 9.4 Release plaintext

The plaintext of a release is one JSON object:

```json
{
  "v": 1,
  "item": {"id": "<item-id>", "name": "Example deployment token", "category": "ApiCredentials"},
  "notes": "",
  "fields": [
    {"id": "credential", "label": "credential", "type": "Concealed", "section": "", "value": "<secret value>"}
  ]
}
```

A read that fails produces no sealed result. Two failures reach the requester, as denial codes on the ordinary result route (section 8.2):

| Denial code | Meaning |
| --- | --- |
| `name_mismatch` | The item exists, and its name is not the name the operator approved |
| `item_not_found` | The vault holds no item with that ID |

Every other failure stays on the phone as an error category (SEC-005, SEC-017) until the operator tries again or denies.

| ID | Requirement |
| --- | --- |
| PRO-046 | The phone MUST compare the approved name, byte for byte, with the title of the item it has just read, and release nothing when they differ. The release plaintext MUST contain only the members shown. `fields` lists every field of the item in provider order, except fields that SEC-016 excludes. `label` is the field's title, `type` is the field type string that the core returns, and `section` is the title of the field's section, or the empty string. `notes` is the item's notes, or the empty string. A plaintext over 32 KiB is not sealed. The phone uploads `name_mismatch` or `item_not_found` only after an approved read gave that answer, never as a guess before one. |

### 9.5 Published metadata discovery

All catalog routes use the existing signed HTTP authentication, and `{host}` is
the configured vault-entry ID, not the provider vault ID. Discovery is disabled
unless broker configuration sets `discovery.enabled` to true.

| Route | Caller | Behavior |
| --- | --- | --- |
| `PUT /v1/catalogs/{host}` | Current unrevoked routed phone | Validate and atomically replace the complete snapshot; return publication status |
| `GET /v1/catalogs/{host}` | Approved requester granted that vault by its current phone | Return the last published snapshot only if its uploader is the current routed phone |
| `GET /v1/catalogs/{host}/status` | Current routed phone | Return capability and last-publication status without item metadata |
| `DELETE /v1/catalogs/{host}` | Current routed phone | Remove retained metadata; idempotent, including when discovery is disabled |

Publication body:

```json
{"v":1,"items":[{"id":"item-id","name":"Item name","category":"Login"}]}
```

Only these members are allowed. Every member is required and non-null. IDs obey
the existing provider item-ID grammar and must be unique; names may be duplicate
or empty, and categories must be nonempty. An empty vault uses `items: []`.
The entire body and its typed normalized encoding must each fit 32 KiB. Oversize,
unknown, duplicate, malformed or invalid members reject the whole publication;
the previous snapshot remains intact. No pagination or truncation is performed.

Requester response:

```json
{"v":1,"hostId":"infra","publishedAt":1794480042,"digest":"SHA256:<base64-without-padding>","items":[{"id":"item-id","name":"Item name","category":"Login"}]}
```

`publishedAt` is broker Unix time in seconds. `digest` identifies the normalized
stored publication bytes and does not authenticate metadata independently of the
broker. The normalized projection uses Go's typed `encoding/json` encoding of
`v`, `items`, and each item's `id`, `name`, `category` in that order.
The status response contains `v`, `hostId`, `enabled`, and, when a snapshot from
the current phone exists, `publishedAt` and `digest`; it never contains `items`.
Disabling discovery rejects PUT and requester GET with `403 discovery_disabled`
but retains the stored snapshot. Phone operational status and explicit removal
remain available. An authorized GET with no current-uploader snapshot returns
`404 catalog_missing`. A role, grant or route mismatch returns `403 forbidden`.

Reading the catalog creates no approval, recipient key, sealed result or push.
Missing/disabled catalogs never trigger a provider read. Secret releases retain
their independent approval and current-name checks. All responses use no-store.

## 10. File formats

### 10.1 Typed broker URL

| ID | Requirement |
| --- | --- |
| PRO-036 | The app accepts a typed broker URL of at most 512 UTF-8 bytes, validates before saving, and displays the HTTPS origin for confirmation. It rejects non-HTTPS schemes, user info, a path other than empty or `/`, queries, and fragments; a lone `/` is normalized to the origin. No pairing QR payload or scanner is required. |

The phone's CA public key has no Roger file format. It is exported and stored as one line of OpenSSH public-key text (section 3), and `ssh-keygen -lf` prints its fingerprint.

### 10.2 Host inventory in broker configuration

The `hosts` array lives inside the single broker JSON configuration file:

```json
{
  "hosts": [
    {
      "id": "storage-01",
      "name": "Example storage host",
      "kind": "ssh",
      "address": "storage-01.example",
      "port": 22,
      "caFingerprint": "SHA256:<phone-ca-fingerprint>",
      "accounts": ["agent-ops"]
    },
    {
      "id": "vault-01",
      "name": "Example vault",
      "kind": "vault",
      "caFingerprint": "SHA256:<phone-ca-fingerprint>"
    }
  ]
}
```

`kind` is `ssh` or `vault`. It tells the broker which kind of request an entry accepts (PRO-021) and tells `roger` which entries are vaults. `caFingerprint`, when present, names the phone that receives requests for the entry (PRO-028). When omitted, the entry routes to the durable first-paired default phone; a phone is identified by its CA fingerprint whether or not a certificate is involved. The manifest holds no principal and no certificate option; those exist only in phone policy and on the hosts.

An entry of kind `vault` stands for a 1Password vault that the named phone can read. It is not a machine: it has no `address`, no `port`, and no `accounts`. It sits in the `hosts` array and is named by `hostId` in a request, like any other entry. The manifest does not hold the 1Password vault ID or any credential; the vault ID is in phone policy and the token is on the phone.

`accounts` is optional on an `ssh` host. When present, it lists the only accounts that may be requested on that host. When absent or `null`, any valid account name may be requested. The host is still enrolled and still routed to its phone, and every request still needs approval.

| ID | Requirement |
| --- | --- |
| PRO-038 | The broker MUST reject a manifest with an unknown member, a duplicate host ID, a duplicate account within a host, an invalid identifier, a `kind` other than `ssh` or `vault`, an `ssh` host without an `address` or with a port outside 1 to 65535, a `vault` entry with an `address`, a `port`, or an `accounts` list, or a malformed explicitly supplied fingerprint. An `accounts` list that is present restricts requests to those accounts; an empty list permits none and is never read as unrestricted. The `manifestDigest` API field is retained for compatibility and contains the SHA-256 fingerprint of the complete broker configuration file's exact bytes. Service audit events name the same value `configDigest`. |

### 10.3 Requester enrollment

There is no broker requester configuration file or `requesters` configuration
member. Requesters propose their public identity using `roger register`; the
phone operator approves the allowed host IDs. The broker persists that decision
in SQLite. A broker restart or configuration change does not erase enrollment.

| ID | Requirement |
| --- | --- |
| PRO-039 | Requester IDs and public keys MUST each be unique in durable enrollment. Pending or denied identities cannot create requests or discover hosts. An approved requester discovers and requests only its phone-approved hosts, intersected with the current broker host inventory and the approving phone's routing. For SSH, the host's optional `accounts` list is the broker-side account restriction: absent or null permits any valid account, while an empty list permits none. Account/source guardrails on the phone apply independently. Configuration cannot pre-authorize requester identities. |

### 10.4 Phone policy

```json
{
  "v": 1,
  "requesters": [
    {"id": "agent-host-03", "label": "Agent on host 03", "publicKey": "ssh-ed25519 AAAA..."},
    {"id": "agent-host-04", "label": "Agent on host 04", "publicKey": "ssh-ed25519 AAAA..."}
  ],
  "hosts": [
    {
      "id": "storage-01",
      "name": "Example storage host",
      "kind": "ssh",
      "requesters": [
        {
          "id": "agent-host-03",
          "allowedAccounts": ["agent-ops", "deploy"],
          "allowedSourceCIDRs": ["100.64.0.0/10", "192.168.1.0/24"]
        },
        {"id": "agent-host-04"}
      ]
    },
    {
      "id": "vault-01",
      "name": "Example vault",
      "kind": "vault",
      "vaultId": "<1password-vault-id>",
      "requesters": [
        {"id": "agent-host-03"}
      ]
    }
  ]
}
```

The policy answers five questions and nothing else: which requester keys the phone trusts, which requesters may ask for which host or vault entry, which unique host IDs certificates name, which optional guardrails bound the account and the source addresses a requester may ask for, and which 1Password vault each vault entry reads. What a certificate permits is fixed ([04 section 2](04-ssh-policy-and-hosts.md)); the policy has no profiles, validity settings, or option lists. It lists no items, holds no host address, and holds no token: the phone never contacts a target host, and the 1Password token is enrolled on the phone at run time (SEC-020), never bundled.

In the example, `agent-host-03` may ask `storage-01` only for `agent-ops` or `deploy`, from inside either range. `agent-host-04` has no guardrail: it may ask for any account from any source addresses, and the operator decides each request.

The policy names no account and no source address of its own. A certificate request carries both, inside the signed intent. The phone derives the principal as the host's unique `id`, a colon, and the requested account (SSH-017). A vault entry has no SSH guardrail, because a release involves no login.

`allowedAccounts` and `allowedSourceCIDRs` are optional guardrails (SSH-016). Absent or `null`, a guardrail adds no restriction on that dimension and the operator decides each request. An empty array permits nothing. A guardrail can only refuse a request: it adds no account and no address to a certificate, and nothing in the policy changes a certificate's options or validity.

| ID | Requirement |
| --- | --- |
| PRO-040 | The phone MUST reject a policy with an unknown member, an invalid identifier, a duplicate requester or host ID, a duplicate requester within a host, a host entry naming an undefined requester, an `allowedAccounts` entry that is not a valid account or is repeated, an `allowedSourceCIDRs` entry that is not a canonical CIDR or is repeated, a `kind` other than `ssh` or `vault`, a `vault` entry without a valid `vaultId`, a legacy `principalPrefix` member or a `vault` entry with a guardrail, an `ssh` host with a `vaultId`, or any member that could hold a token. An absent or `null` guardrail and an empty one are both valid, and the two are never treated alike (SSH-016). The bundled policy digest is the SHA-256 fingerprint of the file's exact bytes. Effective policy including local requester enrollment is canonically JSON-encoded and fingerprinted for decision history. Dynamic enrollment is specified in [03 Broker](03-broker.md#11-dynamic-requester-enrollment) and IOS-032. |

### 10.5 No file approval exchange

| ID | Requirement |
| --- | --- |
| PRO-041 | Approval requests and results travel only through the authenticated HTTPS API. The app exposes no approval-file importer, document handler, or certificate-return share sheet, and `roger` provides no offline request/complete commands. CA public-key export for explicit host enrollment is separate and remains supported. |

### 10.6 APNs payload

```json
{
  "aps": {"alert": {"title": "Roger", "body": "An approval is waiting."}, "sound": "default"},
  "roger": {"v": 1, "requestId": "<request-id>"}
}
```

| ID | Requirement |
| --- | --- |
| PRO-042 | The push payload contains only the app's display name, generic text, and the opaque request ID. It MUST NOT contain host names, requester labels, accounts, source addresses, reasons, denial notes, item names or IDs, or any value. A push is a wake-up hint and carries no authority. |

## 11. Limits and constants

These values are fixed by the protocol. None is a policy or configuration setting unless marked.

| Limit | Value |
| --- | --- |
| Request body | 64 KiB |
| Typed broker URL | 512 UTF-8 bytes |
| Certificate blob | 4096 bytes |
| `reason` | 256 bytes |
| `itemName` | 256 bytes |
| `denialReason` | 4096 bytes |
| Source CIDRs per request | 32 ([agreed choice](00-overview.md#decisions-resolved-by-this-specification)) |
| Released plaintext | 32 KiB |
| Sealed result | 32,816 bytes: the plaintext, a 32-byte encapsulated key, and a 16-byte tag |
| 1Password read, from token unwrap to plaintext | 60 seconds |
| Certificate validity | 300 to 21,600 signed whole seconds from approval. The CLI defaults to 1,200 seconds |
| Certificate backdating | 60 seconds |
| Request lifetime | 30 to 300 seconds |
| Clock skew, for HTTP signatures, `createdAt`, and the phone against `serverTime` | 90 seconds |
| Long poll | 30 seconds |
| Approvals list | 50 entries |
| Pending requests per requester | 5 (configurable) |
| Pending requests in total | 100 (configurable) |
| Request creations per requester | 6 per minute (configurable) |
