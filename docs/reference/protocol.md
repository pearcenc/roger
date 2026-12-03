# Wire protocol

This document defines every byte format, signature, API route, state machine, and file format that the phone, the broker, and `roger` share. The [iOS](../design/phone.md), [broker](commands.md), and [secret release](../design/secret-release.md) specifications say how each side implements them.

The broker protocol is version 2 at the HTTP path boundary. It rejects `/v1/` before routing. The unchanged version markers inside JSON bodies remain `v: 1`. Canonical signed-message tags and OpenSSH formats are versioned separately.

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

Roger uses IPv4 for SSH (D40). A receiver rejects an IPv6 CIDR, and `roger` makes every SSH connection over IPv4 (MNT-006), so that the source address a host's `sshd` observes can always be expressed in a certificate.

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
| 9 | Valid before | `uint64` | Approval time plus the signed `durationSeconds` ([04 section 2](../design/ssh.md)) |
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
| PRO-013 | The SSH login profile key ID MUST be `roger:<requestId>`. The sudo profile uses PRO-052. Both profiles MUST use a uniformly random nonzero `uint64` serial. |

## 5. Roger signed messages

Every application signature covers a message built from wire primitives that begins with a domain tag. No signature ever covers JSON text. A verifier rebuilds the message from typed fields it has validated.

| Domain tag | Signed by | Verified by | Purpose |
| --- | --- | --- | --- |
| `roger.http-auth.v1` | Requester identity key, transport key | Broker | One HTTP request (section 6.2) |
| `roger.request-intent.v2` | Requester identity key | Broker, phone | The certificate a requester asks for (section 7.2) |
| `roger.sudo-intent.v1` | Requester identity key | Broker, phone | One local sudo authentication attempt (section 7.3) |
| `roger.secret-intent.v1` | Requester identity key | Broker, phone | The release or list a requester asks for (section 7.2) |

An OpenSSH certificate prefix begins with the string `ssh-ed25519-cert-v01@openssh.com`, so it cannot collide with any tag. The `roger.secret-release.v1` tag begins the unsigned context string of a sealed result (section 9.2).

| ID | Requirement |
| --- | --- |
| PRO-014 | A key MUST sign only the message types listed for it. The CA key MUST sign only certificate prefixes that the phone itself encoded. A verifier MUST check the domain tag and reject unknown tags. Certificate signatures, HTTP signatures and each kind of intent signature are distinct. |
| PRO-015 | An Ed25519 signature is 64 raw bytes. A P-256 application signature is 64 raw bytes: `r` then `s`, each 32 bytes big-endian. Verifiers MUST reject other lengths and MUST reject `r` or `s` equal to zero or not less than the group order. |

## 6. HTTP API

### 6.1 Transport

| ID | Requirement |
| --- | --- |
| PRO-016 | Clients MUST use the broker's advertised `https` origin and validate TLS normally. Clients MUST NOT follow redirects. Every response carries `Cache-Control: no-store`. Authentication material MUST NOT appear in a URL. |

The broker itself serves plain HTTP on a loopback listener behind an operator-managed reverse proxy. See [03](commands.md).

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
| PRO-017 | The broker verifies the exact authorization header, finds the verification key, enforces the 90-second signature window, and verifies the canonical message. Self-signed initial proposals use the public key they supply. Ordinary routes authenticate the installed phone or requester and apply the required enrollment state. The broker ignores proxy identity headers. |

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
| `GET /v2/authority` | Active requester | Current enrollment | Paired CA identity as `{"v":1,"caFingerprint":"SHA256:…"}` |
| `POST /v2/requesters` | Proposed requester key | Self-signed; existing paired phone | Propose a requester enrollment |
| `GET /v2/requesters/me` | Proposed requester key | Own enrollment only | Read pending, approved or denied enrollment |
| `GET /v2/enrollments` | Phone | Registered | List own pending requester enrollments |
| `POST /v2/enrollments/{id}/result` | Phone | Fingerprint and expiry match the reviewed proposal | Persist approval or denial |
| `POST /v2/enrollments/{id}/revoke` | Paired phone | Exact requester key fingerprint | Permanently revoke a requester |
| `POST /v2/requests` | Requester | Active enrollment | Create an immutable request |
| `GET /v2/requests/{id}` | Requester | Active owning enrollment | State and result; optional long poll |
| `POST /v2/phones` | Phone | First valid registration or identical retry | Register public keys (section 8.1) |
| `GET /v2/phones/me` | Phone | Registered | Enrollment record and broker time |
| `PUT /v2/phones/me/push-token` | Phone | Registered | Store the APNs device token |
| `GET /v2/approvals` | Phone | Registered | List pending work for this phone |
| `GET /v2/approvals/{id}` | Phone | Registered | Fetch one immutable request |
| `POST /v2/approvals/{id}/result` | Phone | Registered | Submit a certificate, a sealed result, or a denial |
| `POST /v2/aws/profile-proposals` | Requester | Approved enrollment matching the signed `authorId` | Submit a signed AWS profile proposal |
| `GET /v2/aws/profile-proposals` | Phone | Active | List pending proposal IDs routed to this phone |
| `GET /v2/aws/profile-proposals/{id}` | Requester or phone | Author or paired phone | Proposal status; the phone also receives the signed proposal |
| `POST /v2/aws/profile-proposals/{id}/decision` | Phone | Paired phone | Store an immutable configuration decision |
| `POST /v2/aws/requests` | Requester | Approved enrollment; broker has its paired phone | Create an immutable AWS credential request |
| `GET /v2/aws/requests/{id}` | Requester | Ownership | State and sealed credential result; optional long poll |
| `GET /v2/aws/approvals` | Phone | Registered | List pending AWS credential requests routed to this phone |
| `GET /v2/aws/approvals/{id}` | Phone | Request routed to this phone | Fetch one immutable AWS credential request |
| `POST /v2/aws/approvals/{id}/result` | Phone | Paired phone; requester enrollment still approved | Submit a sealed credential result or a denial |

The phone's SSH and vault queue, fetch and result routes exclude AWS requests,
and the AWS routes exclude SSH and vault requests. `GET /v2/requests/{id}` still
returns an AWS request to its owning requester, in the same state shape. Bodies and responses are
defined in [the AWS proposal contracts](aws-requests.md#broker-proposal-delivery-and-durable-phone-decisions)
and [the AWS release wire shapes](aws-requests.md#broker-release-routes).

The phone's connection to 1Password during an approved read is 1Password's own protocol, spoken by 1Password's client code ([05 section 4](../design/secret-release.md)); Roger defines no route for it.

## 7. Requests

### 7.1 Creating and reading

The operation member selects SSH issuance (`ssh`), sudo authentication
(`sudo-auth`, section 7.3), an automatic Roger entry-ID listing (`vault-directory`), an approved item listing (`vault-list`), or an
approved item read (`vault-read`). It must agree with the strict shape and
signed message.

For a certificate request, `POST /v2/requests` takes:

```json
{
  "v": 1,
  "operation": "ssh",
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

`GET /v2/requests/{id}` returns the state and, when issued, the certificate:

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
| PRO-020 | Retired with authorization discovery. |
| PRO-021 | The broker requires an active requester and matches it to the signed requester ID. It enforces a 90-second creation skew, then enforces a 30–300 second request lifetime and unexpired deadline for new work. The explicit operation selects the strict record and its signature domain. The current signed intent must verify. Each SSH request supplies a bare Ed25519 leaf, valid account, canonical CIDRs, and duration (300–21,600 seconds). Secret operations follow PRO-043 and PRO-049. An identical body under the original ID returns the existing state; a different body conflicts. New requests return 201 with pending state. |
| PRO-022 | `GET /v2/requests/{id}` returns state and decision metadata, including a certificate, a sealed result (PRO-051), or a denial's code and note, to the owning requester only. With `?wait=N`, where N is 0 to 30, the broker holds the response until the state is no longer `pending` or N seconds pass. |
| PRO-047 | `sourceAddresses` is an array of 1 to 32 CIDRs (PRO-004): the source addresses the requester asks its certificate to be limited to. The array MUST be in canonical order, ascending by network address as an unsigned 32-bit integer and then by prefix length, and MUST NOT repeat an entry. A receiver validates the array and rejects one that is missing, empty, too long, out of order, or repeated, or that holds a non-canonical CIDR; it never sorts, deduplicates, or repairs it. Overlapping entries are permitted. The same array, joined with `,`, is the value signed in the intent (section 7.2) and the value of the certificate's `source-address` option (section 4.2). |

### 7.2 Intent

The requester signs the intent for the selected operation with its identity key. For an SSH login request:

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
| PRO-024 | The requester MUST sign the intent message for the kind of request it makes. The broker and the phone MUST each select the typed message from the explicit `operation` and reject fields from another operation, rebuild it from the typed request fields, and verify it against their own independently enrolled copy of the requester's public key. A certificate intent therefore never authorizes a release, nor the reverse. The phone's check is the one that authority rests on. A request member that the intent does not cover MUST NOT influence what is displayed, encoded, or authorized. A protocol revision that adds an authorizing member adds it to the intent, under a new domain tag. |

### 7.3 Sudo authentication

`sudo-auth` uses the existing certificate request and result routes. Its
strict POST body requires `operation` (`sudo-auth`), `v` (1), `requestId`,
`requesterId`, `createdAt`, `expiresAt`, `hostId`, `invoker`, `terminal`,
`callbackAccount`, `publicKey` (bare Ed25519 OpenSSH key) and
`intentSignature` (canonical base64 of 64 bytes). Both account names use
PRO-004 and must be distinct. The terminal is zero to 96 ASCII characters
from `[A-Za-z0-9/._-]`. An empty string explicitly represents an absent
terminal. The normal requester enrollment, skew, lifetime, owner retrieval,
denial and immutable decision rules apply.

```text
string  "roger.sudo-intent.v1"
string  requestId
string  audience                 exact HTTPS broker origin
string  requesterId
uint64  createdAt
uint64  expiresAt
string  hostId
string  invoker
string  terminal
string  callbackAccount
string  "127.0.0.1/32"
string  leaf public key          32 raw Ed25519 bytes
```

| ID | Requirement |
| --- | --- |
| PRO-052 | The phone issues the sudo profile with its existing SSH CA after biometric approval of a verified sudo intent. The sole principal is `<hostId>:sudo-auth:<callbackAccount>`. The key ID is `roger:sudo-auth:<requestId>:<lowercase hex SHA-256 of the canonical intent>`. The sole critical option is `source-address=127.0.0.1/32` and the extensions field is empty. Validity begins at approval time minus 60 seconds and ends at the request's `expiresAt`. The wire layout and signature otherwise follow section 4. |
| PRO-053 | Sudo certificate verification selects the sudo profile explicitly. The broker and request helper require the trusted CA, exact signed key ID, principal, leaf and expiry for the stored request, current validity and the strict sudo shape. The root proof helper pins the host's configured phone CA and local principal. PAM compares the verified request ID, intent digest and leaf to its own live attempt. Ordinary SSH and sudo certificates must be rejected by the other operation's verifier. |

## 8. Phone routes

### 8.1 Registration

`POST /v2/phones` takes:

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
| PRO-026 | The first valid signed registration in an empty database atomically installs its transport key and distinct CA and permanently closes pairing. Identical retry succeeds through lost acknowledgment or restart. Another phone is refused for the installation's lifetime. Anyone who reaches the empty broker can win this initial race. Pairing installs no SSH trust. |
| PRO-027 | `GET /v2/phones/me` returns the phone ID, CA fingerprint, `serverTime`, and `pushConfigured`, a boolean reporting whether this broker has APNs sending configured. It reveals no APNs credential. Only the paired phone authenticates to this route. `PUT /v2/phones/me/push-token` takes `{"v":1,"token":"<hex>","environment":"sandbox"|"production","topic":"<bundle id>"}` and replaces the stored token for that phone. The phone uploads this during pairing and whenever its token changes. |

### 8.2 Approvals

`GET /v2/approvals` returns at most 50 entries, oldest first:

```json
{"v": 1, "serverTime": 1794480012, "approvals": [{"requestId": "9f2c...", "createdAt": 1794480000, "expiresAt": 1794480300}]}
```

`GET /v2/approvals/{id}` returns the immutable request:

```json
{
  "v": 1,
  "serverTime": 1794480012,
  "state": "pending",
  "request": { "...": "the exact body the requester submitted" }
}
```

The broker adds nothing of its own to the request. Everything the phone acts on is covered by the requester's intent signature.

`POST /v2/approvals/{id}/result` takes one of:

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
| PRO-028 | Only the paired phone may list, fetch or decide queued work. The explicit operation and immutable body define how it is decoded. |
| PRO-029 | A result upload is idempotent by request ID plus the complete decision: for an approval, the SHA-256 of the artifact, which is the certificate text or the sealed result; for a denial, the denial code and the exact bytes of the denial note, or its absence. Repeating an identical upload returns `200` with the stored decision. A different artifact, a changed, added, or removed note, or a decision that differs from the stored one returns `conflict` and changes nothing. An upload for a request that is `expired` returns `conflict` with that state; the broker stores neither the artifact nor the note. The broker MUST store the decision durably, a note in the same transaction as the transition to `denied`, before it answers `200`. |
| PRO-051 | An approval for a certificate request carries `certificate` and no `sealedResult`. An approval for a secret request carries `sealedResult` and no `certificate`. The broker answers `bad_request` to the wrong member, to both, and to a `sealedResult` that is not the base64 of 49 to 32,816 bytes. The broker cannot open a sealed result and checks nothing else about it. A stored sealed result moves the request to `released`. `GET /v2/requests/{id}` returns it to the owning requester as `sealedResult` until the request's `expiresAt`. At that time the broker deletes the bytes and keeps their SHA-256; a later read returns the state without the member. |
| PRO-048 | A `denialReason` is valid only with `"decision": "denied"`. The phone omits the member when the approver typed nothing or only whitespace, and otherwise sends the text exactly as entered. The broker answers `bad_request` to a note that is empty, whitespace-only, over 4096 bytes, or not valid UTF-8. The note exists in exactly three places: the phone's own history, the broker's stored decision, and the `GET /v2/requests/{id}` response to the owning requester. It MUST NOT appear in a push payload, an audit event, an operational log, an error message, or a response to any other caller. The note is the approver's guidance to the requester, and an agent may change course because of it, for example by narrowing a request, giving a better reason, or stopping a task (D30). It grants nothing: an agent that acts on it stays within its own permissions and instructions, as with any other message it receives. The phone does not sign it and it reaches the requester through the broker, so every consumer treats it as untrusted input: it is never evaluated, executed, or passed to a shell, and a terminal renderer neutralizes control characters before printing it. |

### 8.3 Request lifecycle

```text
pending → issued | released | denied | expired
```

`issued` is the end state of an approved certificate request, and `released` of an approved secret request.

| ID | Requirement |
| --- | --- |
| PRO-030 | Every transition MUST be a compare-and-set on the current state. `expired` is entered when broker time reaches `expiresAt` while `pending`. `issued` means that the broker stored a certificate, and `released` that it stored a sealed result; neither means that the requester fetched or used it. An issued certificate stays readable by its owner, and a sealed result until the request's `expiresAt` (PRO-051). Queue state says nothing about cryptographic validity: a certificate signed just before expiry remains valid until its own `validBefore`. |

## 9. Secret release

Behavior is specified in [05](../design/secret-release.md). This section fixes the formats. A request for a vault entry asks the phone to read one item, or the list of item names, from the 1Password vault that the entry names, and to seal the result to the requester. It has no lifecycle beyond section 8.3: the broker records the request and the sealed result, and can open neither.

### 9.1 Request

A release request names a vault entry and carries a recipient key, an item ID, and the item's name:

```json
{
  "v": 1,
  "operation": "vault-read",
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

A `vault-list` request names a vault entry and carries the recipient key and neither item member. The requester supplies the ID and name itself, from an earlier list or from its own configuration. The phone displays the name and contacts no one to check it before the decision. It checks the name when it reads the item (section 9.4).

| ID | Requirement |
| --- | --- |
| PRO-043 | A `vault-read` request includes both `itemId` and `itemName`. A `vault-list` request omits both. The broker and phone reject mixtures and nulls. A `vault-directory` request omits both item members and uses the reserved `@vaults` target. The signed target and item fields distinguish the three operations. Item names obey PRO-005. |
| PRO-049 | A secret request names the local vault entry or a reserved selector in `hostId` and carries the base64 of a fresh 32-byte X25519 public key. The requester retains its private half only in memory. The broker and phone reject mixed SSH and secret fields. |

For `vault-list` and `vault-read`, the reserved target `@only` asks the phone to select its sole configured entry. The phone rejects zero or multiple entries, shows the selected identity on review, and checks the selection and token generation again on approval. Invalidated entries count toward the total and cannot be read. An explicit entry ID still selects that exact entry.

For `vault-directory`, the phone verifies current requester enrollment, signature, audience and time before automatically sealing `{"v":1,"vaults":[...]}`. The array contains only sorted, unique Roger entry IDs and may be empty. This operation reads local configuration and uses the ordinary request deadline and ciphertext retry. The broker schedules the standard APNs alert after committing a new request when push is configured. The phone answers automatically when it polls the broker, including when tapping the alert opens Roger.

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
| PRO-050 | The phone MUST seal the directory in section 9.1 or the plaintext of section 9.3 or 9.4 as above, to the `recipientKey` of the request whose intent it verified, with `info` built from that request's own fields. Every seal uses a fresh encapsulation. The requester opens the result with the matching private key and with `info` rebuilt from the request it sent, and discards a result that does not open. Opening proves that the result was sealed for this request's key, item, and signed vault target. It does not prove who sealed it: base mode does not authenticate the sender, and no Roger signature covers a sealed result. |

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

## 10. File formats

### 10.1 Typed broker URL

| ID | Requirement |
| --- | --- |
| PRO-036 | The app accepts a typed broker URL of at most 512 UTF-8 bytes, validates before saving, and displays the HTTPS origin for confirmation. It rejects non-HTTPS schemes, user info, a path other than empty or `/`, queries, and fragments; a lone `/` is normalized to the origin. No pairing QR payload or scanner is required. |

The phone's CA public key has no Roger file format. It is exported and stored as one line of OpenSSH public-key text (section 3), and `ssh-keygen -lf` prints its fingerprint.

### 10.3 Requester enrollment

POST the self-signed registration to `/v2/requesters` as `{"v":1,"id":"agent","label":"Agent","publicKey":"ssh-ed25519 …"}`. The result and `GET /v2/requesters/me` contain `v`, `id`, `label`, `publicKey`, `fingerprint`, `state`, and Unix-seconds `expiresAt`. List pending proposals in the `enrollments` array of `GET /v2/enrollments`. A proposal lasts 600 seconds. The broker refuses a first decision after its deadline, while an identical accepted retry still succeeds. The phone sends `{"v":1,"decision":"approved","fingerprint":"SHA256:…","expiresAt":1700000600}` to the result route, or uses `denied`. The fingerprint and expiry bind approval to the reviewed proposal. A terminal `enrollment_expired` response clears only the unacknowledged decision and requires review of a fresh proposal. For revocation the phone sends `{"v":1,"fingerprint":"SHA256:…"}` and gets an idempotent `{"v":1}` receipt.

| ID | Requirement |
| --- | --- |
| PRO-039 | Requester IDs and key fingerprints are unique in this installation. Only an approved, active identity can create access requests. Each result belongs to the original enrollment. The paired phone permanently revokes a requester fingerprint, which blocks new registration under any ID and expires the requester's pending work. Outstanding result polls recheck active ownership before responding. |
| PRO-038 | Retired with broker inventory. |
| PRO-040 | Retired with bundled phone policy. |

### 10.5 No file approval exchange

| ID | Requirement |
| --- | --- |
| PRO-041 | Approval requests and results travel only through the authenticated HTTPS API. The app exposes no approval-file importer, document handler, or certificate-return share sheet, and `roger` provides no offline request/complete commands. CA public-key export for explicit host enrollment is separate and remains supported. |

### 10.6 APNs payload

```json
{
  "aps": {"alert": {"title": "Roger", "body": "A request is waiting."}, "sound": "default", "badge": 1},
  "roger": {"v": 1, "requestId": "<request-id>"}
}
```

| ID | Requirement |
| --- | --- |
| PRO-042 | The push payload contains only the app's display name, generic text, the opaque request ID, and the constant app icon badge value `1`. It MUST NOT contain the request operation, host names, requester labels, accounts, source addresses, reasons, denial notes, vault entry IDs, item names or IDs, or any value. A push is a wake-up hint and carries no authority. |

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
| Source CIDRs per request | 32 |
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
