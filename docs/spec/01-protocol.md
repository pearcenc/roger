# 01 Protocol

This document defines every byte format, signature, API route, state machine, and file format that the phone, broker, and `mint` share. The [iOS](02-ios-app.md) and [broker](03-broker.md) specifications say how each side implements them.

## 1. General conventions

| ID | Requirement |
| --- | --- |
| PRO-001 | API bodies are JSON in UTF-8 with a top-level object. A receiver MUST reject bodies over 64 KiB, unknown members, duplicate members, and a `v` other than `1` (error `unsupported_version`). Member names are camelCase. |
| PRO-002 | Binary values in JSON are standard base64 with padding. A key fingerprint is `SHA256:` followed by the unpadded standard base64 of the SHA-256 of the SSH public-key blob, as OpenSSH prints it. |
| PRO-003 | Times are integer Unix seconds in UTC. Other 64-bit unsigned values, including certificate serials and audit sequences, are decimal strings in JSON. |
| PRO-004 | Identifiers MUST match the grammars in the table below. A receiver MUST validate them before using them in a lookup, path, command argument, or signature. |
| PRO-005 | `reason` is 0 to 256 bytes of UTF-8 and MUST NOT contain Unicode control characters (category Cc), U+2028, or U+2029. Display names asserted by the broker are at most 512 bytes of UTF-8. They are bound into digests as exact bytes and sanitized only when rendered. |

| Identifier | Grammar |
| --- | --- |
| `requestId`, `grantId` | 32 lowercase hexadecimal characters encoding 16 random bytes |
| `hostId`, `profileId`, `requesterId`, `sourceId`, `routeId`, `brokerId` | `[a-z0-9][a-z0-9._-]{0,62}` |
| `account` | `[a-z_][a-z0-9_-]{0,31}` |
| Principal | 1 to 255 bytes in the range `0x21` to `0x7E`, excluding `,` |
| Provider IDs: vault, item, field | `[A-Za-z0-9_.-]{1,64}` |
| Provider section ID | Empty, or the provider ID grammar |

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

Rogers uses two key types. Every public key in the system, whatever its purpose, travels in OpenSSH public-key text form: algorithm name, a space, and the base64 blob.

| Algorithm | Blob |
| --- | --- |
| `ssh-ed25519` | `string "ssh-ed25519"`, `string key` (32 bytes) |
| `ecdsa-sha2-nistp256` | `string "ecdsa-sha2-nistp256"`, `string "nistp256"`, `string Q` (65 bytes: `0x04`, X, Y) per RFC 5656 |

| Key | Holder | Algorithm | Signs |
| --- | --- | --- | --- |
| CA key | Phone Secure Enclave | P-256 | OpenSSH user certificates only |
| Approval key | Phone Secure Enclave | P-256 | Secret-release grants and its own enrollment proof |
| Transport key | Phone Secure Enclave | P-256 | HTTP request authentication |
| Requester identity key | Requester machine | Ed25519 | HTTP request authentication and request intents |
| Leaf key | `mint`, per request | Ed25519 | SSH authentication only |

| ID | Requirement |
| --- | --- |
| PRO-007 | Parsers MUST accept only the two blob forms above. A P-256 point MUST be uncompressed, 65 bytes, and on the curve. An Ed25519 key MUST be 32 bytes. Any other algorithm, any private-key material, and any trailing data MUST be rejected. |

## 4. OpenSSH user certificate

Rogers issues one certificate shape: an Ed25519 user certificate signed by a P-256 CA. OpenSSH certificates are not X.509. The format follows OpenSSH [PROTOCOL.certkeys](https://raw.githubusercontent.com/openssh/openssh-portable/V_9_9_P2/PROTOCOL.certkeys).

### 4.1 Layout

| # | Field | Type | v1 value |
| --- | --- | --- | --- |
| 1 | Algorithm | `string` | `ssh-ed25519-cert-v01@openssh.com` |
| 2 | Nonce | `string` | 32 random bytes chosen by the phone |
| 3 | Leaf public key | `string` | 32-byte Ed25519 key from the request |
| 4 | Serial | `uint64` | Random, nonzero, chosen by the phone |
| 5 | Type | `uint32` | `1` (user) |
| 6 | Key ID | `string` | `rogers:` followed by the request ID |
| 7 | Valid principals | `string` | Packed sequence of `string`; exactly one in v1 |
| 8 | Valid after | `uint64` | Approval time minus backdating |
| 9 | Valid before | `uint64` | Approval time plus validity |
| 10 | Critical options | `string` | Packed sequence of (`string name`, `string data`) |
| 11 | Extensions | `string` | Packed sequence of (`string name`, `string data`) |
| 12 | Reserved | `string` | Empty |
| 13 | Signature key | `string` | The CA public-key blob (section 3) |
| 14 | Signature | `string` | See 4.3 |

### 4.2 Options

| Name | Kind | `data` |
| --- | --- | --- |
| `force-command` | Critical option | A `string` holding the command |
| `source-address` | Critical option | A `string` holding comma-separated CIDR blocks |
| `permit-pty` | Extension | Empty |
| `permit-port-forwarding` | Extension | Empty |
| `permit-agent-forwarding` | Extension | Empty |
| `permit-X11-forwarding` | Extension | Empty |
| `permit-user-rc` | Extension | Empty |

An option with a value nests its encoding: `data` is itself a `string` whose content is another `string` holding the value.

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
| PRO-009 | Option names MUST be sorted bytewise ascending within their sequence and appear at most once. The encoder and decoder support only the names in 4.2. The decoder MUST reject any other critical option or extension name, a flag with non-empty data, and a valued option whose data is not exactly one nested `string`. |
| PRO-010 | The signature MUST cover fields 1 through 13 and be computed with ECDSA over SHA-256, hashing exactly once. The DER converter MUST reject long-form lengths, trailing bytes, negative or zero integers, non-minimal integers, and integers longer than 33 bytes. |
| PRO-011 | The strict decoder MUST reject: any algorithm other than `ssh-ed25519-cert-v01@openssh.com`; a type other than `1`; serial `0`; no principals, an empty principal, or more than one principal; `validAfter ≥ validBefore`; a non-empty reserved field; a signature key that is not a P-256 blob; a signature algorithm other than `ecdsa-sha2-nistp256`; and trailing bytes at any nesting level. |
| PRO-012 | The text form is the algorithm name, a space, the base64 of fields 1 through 14, and an optional comment. `mint` stores it as `<keyfile>-cert.pub`. A certificate blob MUST NOT exceed 4096 bytes. |
| PRO-013 | The key ID MUST be `rogers:<requestId>`. The serial MUST be a uniformly random nonzero `uint64` that the phone has not used before under the same CA key. |

## 5. Rogers signed messages

Every application signature covers a message built from wire primitives that begins with a domain tag. No signature ever covers JSON text. A verifier rebuilds the message from typed fields it has validated.

| Domain tag | Signed by | Verified by | Purpose |
| --- | --- | --- | --- |
| `rogers.http-auth.v1` | Requester identity key, transport key | Broker | One HTTP request (section 6.2) |
| `rogers.request-intent.v1` | Requester identity key | Broker, phone | What the requester asks for (section 7.2) |
| `rogers.approval-key-enroll.v1` | Approval key | Broker | Possession of the approval key (section 9.2) |
| `rogers.secret-release.v1` | Approval key | Broker | A secret-release grant (section 9.3) |
| `rogers.phone-request.v1` | Nobody; digest only | Phone, broker | Request digest (section 7.3) |

An OpenSSH certificate prefix begins with the string `ssh-ed25519-cert-v01@openssh.com`, so it cannot collide with any tag above.

| ID | Requirement |
| --- | --- |
| PRO-014 | A key MUST sign only the message types listed for it. The CA key MUST sign only certificate prefixes that the phone itself encoded. A verifier MUST check the domain tag and reject unknown tags, so that SSH signatures, HTTP signatures, enrollment proofs, and grants are never interchangeable. |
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
Authorization: Rogers1 key="SHA256:<fingerprint>", ts="<unix seconds>", nonce="<base64>", sig="<base64>"
```

The four parameters appear once each, in this order. The signature covers:

```text
string  "rogers.http-auth.v1"
string  audience        the broker's advertised origin, for example "https://broker.example"
string  key             the fingerprint text from the header
string  method          uppercase, for example "POST"
string  target          the path and, if present, "?" and the query, exactly as sent
uint64  ts
string  nonce           16 raw bytes
string  body-hash       SHA-256 of the request body, 32 raw bytes; of the empty string when there is no body
```

| ID | Requirement |
| --- | --- |
| PRO-017 | The broker MUST verify, in order: the header parses exactly; the key fingerprint names an enrolled, unrevoked requester or phone; `ts` is within 90 seconds of broker time; the signature verifies over the rebuilt message; the nonce has not been seen for that key within the last 180 seconds. Any failure returns `unauthenticated` without saying which check failed. The broker derives caller identity only from this signature, never from proxy headers or a caller-supplied address. |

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
| `forbidden` | 403 | Authenticated, but the scope or permission is absent |
| `not_found` | 404 | No such resource, or the caller does not own it |
| `conflict` | 409 | State transition not allowed, or a differing artifact for the same request |
| `expired` | 410 | The request or grant deadline has passed |
| `payload_too_large` | 413 | Body over 64 KiB |
| `rate_limited` | 429 | Rate or queue bound exceeded; carries `Retry-After` |
| `internal` | 500 | Unexpected failure; no detail |
| `provider_error` | 502 | Sanitized 1Password adapter failure category |
| `audit_unavailable` | 503 | The broker cannot durably audit and has stopped privileged work |

| ID | Requirement |
| --- | --- |
| PRO-018 | Errors MUST use the shape and codes above. A request ID that exists but belongs to another caller MUST return `not_found`. An unguessable ID is never authorization. Error messages MUST NOT contain secrets, raw provider output, or request bodies. |
| PRO-019 | The broker MUST enforce the limits in section 11 and answer `rate_limited` with a `Retry-After` header when a creation rate or queue bound is exceeded. |

### 6.4 Routes

| Method and path | Caller | Requires | Purpose |
| --- | --- | --- | --- |
| `GET /healthz` | Anyone | Nothing | Liveness; body is `{"status":"ok"}` or `{"status":"degraded"}` only |
| `GET /v1/hosts` | Requester | Discovery permission | Manifest entries the requester may see |
| `POST /v1/requests` | Requester | Request permission | Create an immutable request |
| `GET /v1/requests/{id}` | Requester | Ownership | State and result; optional long poll |
| `POST /v1/requests/{id}/cancel` | Requester | Ownership | Cancel pending work |
| `POST /v1/requests/{id}/redeem` | Requester | Ownership | One secret release attempt (section 9.4) |
| `GET /v1/secrets` | Requester | Discovery permission | Item names and types (section 9.1) |
| `GET /v1/secrets/{source}/{vault}/{item}/fields` | Requester | Discovery permission | Field metadata only |
| `POST /v1/phones` | Phone | Open setup window | Register public keys (section 8.1) |
| `GET /v1/phones/me` | Phone | Registered | Enrollment state and scopes |
| `PUT /v1/phones/me/push-token` | Phone | Any scope | Store the APNs device token |
| `PUT /v1/phones/me/approval-key` | Phone | Registered | Submit the approval key (section 9.2) |
| `GET /v1/approvals` | Phone | A scope | List pending work for this phone |
| `GET /v1/approvals/{id}` | Phone | A scope | Fetch one immutable request |
| `POST /v1/approvals/{id}/result` | Phone | A scope | Submit a certificate, grant, or denial |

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
      "address": "storage-01.example",
      "port": 22,
      "caFingerprint": "SHA256:<phone-ca-fingerprint>",
      "routes": ["overlay"],
      "access": [
        {"account": "agent-ops", "profile": "maintenance-shell", "principal": "example:storage-01:agent-ops"}
      ]
    }
  ]
}
```

`POST /v1/requests` takes, for an SSH certificate:

```json
{
  "v": 1,
  "kind": "ssh-user-certificate",
  "requestId": "9f2c4e5a0b1d4c7e8f3a6b9c0d1e2f34",
  "requesterId": "agent-host-03",
  "createdAt": 1794480000,
  "expiresAt": 1794480300,
  "reason": "Rotate storage logs",
  "ssh": {
    "publicKey": "ssh-ed25519 AAAA...",
    "hostId": "storage-01",
    "account": "agent-ops",
    "profileId": "maintenance-shell",
    "requestedValiditySeconds": 300,
    "routeId": "overlay"
  },
  "intentSignature": "<base64, 64 bytes>"
}
```

A `secret-release` request replaces the `ssh` member with a `secret` member (section 9).

`GET /v1/requests/{id}` returns the state and, when issued, the certificate:

```json
{
  "v": 1,
  "requestId": "9f2c4e5a0b1d4c7e8f3a6b9c0d1e2f34",
  "kind": "ssh-user-certificate",
  "state": "issued",
  "createdAt": 1794480000,
  "expiresAt": 1794480300,
  "decidedAt": 1794480042,
  "ssh": {
    "certificate": "ssh-ed25519-cert-v01@openssh.com AAAA...",
    "caFingerprint": "SHA256:<phone-ca-fingerprint>",
    "serial": "8839127364519023847"
  }
}
```

A denied request carries `"denialCode"` instead of `ssh`.

| ID | Requirement |
| --- | --- |
| PRO-020 | `GET /v1/hosts` returns only manifest entries permitted by the caller's discovery permissions, plus the manifest digest. It MUST NOT return entries for other requesters or any phone policy. |
| PRO-021 | `POST /v1/requests` MUST validate: `requesterId` equals the authenticated requester; `createdAt` is within 90 seconds of broker time; `expiresAt − createdAt` is between 30 and 600 seconds; the kind-specific members are valid and permitted; and `intentSignature` verifies. The request ID is the idempotency key. Replaying a byte-identical body returns `200` with the current state. A different body under an existing ID returns `conflict`. A new request returns `201` and state `pending`. |
| PRO-022 | `GET /v1/requests/{id}` returns state and decision metadata to the owning requester only. With `?wait=N`, where N is 0 to 30, the broker holds the response until the state is no longer `pending` or N seconds pass. It never returns secret values and never triggers a provider read. |
| PRO-023 | `POST /v1/requests/{id}/cancel` moves a `pending` request, or an `approved` secret release not yet reserved, to `cancelled`. Cancelling a request in a terminal state returns `conflict` with the current state. Repeating a successful cancel returns `200`. |

### 7.2 Intent

The requester signs this message with its identity key. The first eight fields are common to both kinds:

```text
string  "rogers.request-intent.v1"
string  kind
string  requestId
string  audience
string  requesterId
uint64  createdAt
uint64  expiresAt
string  reason
```

For `ssh-user-certificate` the message continues:

```text
string  leaf public-key blob
string  hostId
string  account
string  profileId
uint32  requestedValiditySeconds
string  routeId          empty when no route is proposed
```

For `secret-release` it continues:

```text
string  sourceId
string  vaultId
string  itemId
uint32  field count      1 to 8
        repeated: string sectionId, string fieldId, string mode
```

Offline requests exchanged as files use the audience `offline`.

| ID | Requirement |
| --- | --- |
| PRO-024 | The requester MUST sign the intent message above. The broker and the phone MUST each rebuild it from the typed request fields and verify it against their own independently enrolled copy of the requester's public key. Field selectors keep the order submitted; a duplicate selector is rejected. |

### 7.3 Request digest

The request digest binds what the phone reviews:

```text
SHA-256 of:
string  "rogers.phone-request.v1"
string  intent message bytes
string  intent signature
string  requester key fingerprint
string  display bytes    empty for ssh-user-certificate; see 9.3 for secret-release
```

| ID | Requirement |
| --- | --- |
| PRO-025 | The broker computes the request digest when it accepts a request and never changes it. The phone MUST recompute the digest from the fields it received and refuse to act on a mismatch. Every result the phone submits carries the digest, and the broker MUST reject a result whose digest differs from the stored one. |

## 8. Phone routes

### 8.1 Registration

`POST /v1/phones` takes:

```json
{
  "v": 1,
  "deviceLabel": "Operator iPhone",
  "transportKey": "ecdsa-sha2-nistp256 AAAA...",
  "caKey": "ecdsa-sha2-nistp256 AAAA...",
  "caCreatedAt": 1794470000,
  "purpose": "ssh-user-ca",
  "app": {"bundleId": "org.example.rogers", "version": "0.1.0", "policyVersion": 1, "policyDigest": "SHA256:<digest>"}
}
```

The request is authenticated as in 6.2, signed by the transport key in the body. The response is:

```json
{"v": 1, "phoneId": "SHA256:<transport-fingerprint>", "caFingerprint": "SHA256:<ca-fingerprint>", "state": "registered", "scopes": []}
```

| ID | Requirement |
| --- | --- |
| PRO-026 | The broker accepts a new registration only while an operator-opened setup window is open, and the header key MUST equal the fingerprint of `transportKey`. One window admits one new registration. A byte-identical repeat of an existing registration returns `200` and the existing record at any time. A registration that reuses a known transport key with a different CA key, or a known CA key with a different transport key, returns `conflict` and changes nothing. Registration grants no scope and deploys no SSH trust. |
| PRO-027 | `GET /v1/phones/me` returns the phone's state (`registered`, `active`, or `revoked`), granted scopes, CA fingerprint, approval-key state, and `serverTime`. `PUT /v1/phones/me/push-token` takes `{"v":1,"token":"<hex>","environment":"sandbox"|"production","topic":"<bundle id>"}` and replaces the stored token for that phone. |

Scopes are `approvals` for SSH certificate requests and `secret-approvals` for secret-release requests.

### 8.2 Approvals

`GET /v1/approvals` returns at most 50 entries, oldest first:

```json
{"v": 1, "serverTime": 1794480012, "approvals": [{"requestId": "9f2c...", "kind": "ssh-user-certificate", "createdAt": 1794480000, "expiresAt": 1794480300}]}
```

`GET /v1/approvals/{id}` returns the immutable request:

```json
{
  "v": 1,
  "serverTime": 1794480012,
  "state": "pending",
  "request": { "...": "the exact body the requester submitted" },
  "requesterKeyFingerprint": "SHA256:<requester-fingerprint>",
  "display": null,
  "brokerObserved": {"receivedAt": 1794480001, "sourceAddress": "100.64.0.7"},
  "requestDigest": "<base64, 32 bytes>"
}
```

`brokerObserved` is a broker claim for display only. It is not part of the digest.

`POST /v1/approvals/{id}/result` takes one of:

```json
{"v": 1, "requestDigest": "<base64>", "decision": "approved", "certificate": "ssh-ed25519-cert-v01@openssh.com AAAA..."}
```

```json
{"v": 1, "requestDigest": "<base64>", "decision": "denied", "denialCode": "user_denied"}
```

Denial codes are `user_denied`, `policy_rejected`, `unknown_requester`, `invalid_intent`, `clock_skew`, and `unsupported`.

| ID | Requirement |
| --- | --- |
| PRO-028 | The approval routes return an SSH request only to the phone whose CA fingerprint the manifest names for the target host, and only if that phone holds the `approvals` scope. They return a secret-release request only to phones holding `secret-approvals`. A phone lacking the scope receives `forbidden`. |
| PRO-029 | A result upload is idempotent by request ID plus the SHA-256 of the artifact. Repeating an identical upload returns `200` with the stored decision. A different artifact, or a decision that differs from the stored one, returns `conflict`. An upload for a request that is `expired` or `cancelled` returns `conflict` with that state; the broker does not store the artifact. The broker MUST store the artifact durably before it answers `200`. |

### 8.3 SSH request lifecycle

```text
pending → issued | denied | expired | cancelled
issued  → retrieved
```

| ID | Requirement |
| --- | --- |
| PRO-030 | Every transition MUST be a compare-and-set on the current state. `expired` is entered when broker time reaches `expiresAt` while `pending`. `retrieved` records that the broker finished writing a response containing the certificate; it is a delivery observation, not proof of receipt, and the certificate stays readable by its owner. Queue state says nothing about cryptographic validity: a certificate signed just before expiry or cancellation remains valid until its own `validBefore`. |

## 9. Secret release

Behavior is specified in [05](05-secret-release.md). This section fixes the formats.

### 9.1 Catalog

`GET /v1/secrets` returns one entry per configured source and vault the caller may discover:

```json
{
  "v": 1,
  "sources": [
    {
      "provider": "onepassword",
      "sourceId": "example-secrets",
      "vault": {"id": "<vault-id>", "name": "Agent Access"},
      "items": [
        {"id": "<item-id>", "name": "Example deployment token", "type": "API_CREDENTIAL", "release": "permitted"}
      ]
    }
  ]
}
```

`type` is the item category. `release` is `permitted`, `not-permitted`, or `unsupported`.

`GET /v1/secrets/{source}/{vault}/{item}/fields` returns:

```json
{
  "v": 1,
  "itemId": "<item-id>",
  "fields": [
    {"sectionId": "", "sectionLabel": "", "fieldId": "credential", "label": "credential", "type": "CONCEALED", "modes": ["value"]}
  ]
}
```

| ID | Requirement |
| --- | --- |
| PRO-031 | Catalog responses MUST contain only the members shown. They MUST NOT contain values, notes, URLs, tags, attachments, or any other provider property. |

A secret-release request body carries:

```json
"secret": {
  "sourceId": "example-secrets",
  "vaultId": "<vault-id>",
  "itemId": "<item-id>",
  "fields": [{"sectionId": "", "fieldId": "credential", "mode": "value"}]
}
```

The only mode in v1 is `value`.

### 9.2 Approval-key enrollment

`PUT /v1/phones/me/approval-key` takes:

```json
{"v": 1, "approvalKey": "ecdsa-sha2-nistp256 AAAA...", "proof": "<base64, 64 bytes>"}
```

The proof is the approval key's signature over:

```text
string  "rogers.approval-key-enroll.v1"
string  audience
string  transport key fingerprint
string  approval public-key blob
```

| ID | Requirement |
| --- | --- |
| PRO-032 | The broker verifies the proof and stores the key in state `submitted`. The key is unusable until the operator marks it `trusted` by CLI. A second submission with a different key while one is `submitted` or `trusted` returns `conflict`. API access alone can never replace a trusted approval key. |

### 9.3 Grant

For a secret-release request, the display bytes inside the request digest are:

```text
string  provider         "onepassword"
string  vault name
string  item name
string  item category
string  item revision
uint32  field count
        repeated: string section label, string field label, string field type
```

`GET /v1/approvals/{id}` returns the same data as JSON in `display`:

```json
"display": {
  "provider": "onepassword",
  "vaultName": "Agent Access",
  "itemName": "Example deployment token",
  "itemCategory": "API_CREDENTIAL",
  "itemRevision": "7",
  "fields": [{"sectionLabel": "", "fieldLabel": "credential", "fieldType": "CONCEALED"}]
}
```

The phone signs this grant message with the approval key:

```text
string  "rogers.secret-release.v1"
string  grantId          16 raw bytes
string  request digest   32 raw bytes
string  audience
string  requesterId
string  requester key fingerprint
string  sourceId
string  vaultId
string  itemId
string  item revision
uint32  field count
        repeated: string sectionId, string fieldId, string mode
uint64  approvedAt
uint64  expiresAt
```

The result upload carries only what the broker cannot derive:

```json
{
  "v": 1,
  "requestDigest": "<base64>",
  "decision": "approved",
  "grant": {
    "grantId": "5b1e0c9a7d3f4e2a8c6b0d9e1f2a3b4c",
    "approvedAt": 1794480042,
    "expiresAt": 1794480102,
    "approvalKeyFingerprint": "SHA256:<approval-fingerprint>",
    "signature": "<base64, 64 bytes>"
  }
}
```

| ID | Requirement |
| --- | --- |
| PRO-033 | The broker MUST rebuild the grant message from its own stored request, the stored display metadata, and the three grant fields the phone supplied, then verify the signature against the phone's `trusted` approval key. It MUST NOT accept selectors, names, or a requester from the upload. `expiresAt − approvedAt` MUST NOT exceed 60 seconds, `expiresAt` MUST NOT exceed the request's `expiresAt`, and `approvedAt` MUST be within 120 seconds of broker time. |

### 9.4 Redemption

`POST /v1/requests/{id}/redeem` takes `{"v": 1}` and, on success, returns:

```json
{
  "v": 1,
  "requestId": "<request-id>",
  "grantId": "<grant-id>",
  "values": [{"sectionId": "", "fieldId": "credential", "value": "<secret value>"}]
}
```

| ID | Requirement |
| --- | --- |
| PRO-034 | Redemption succeeds at most once per grant and only for the authenticated original requester while the request is `approved` and the grant is unexpired. A second call, a concurrent call, or a call in any other state returns `conflict` with the current state, or `expired`. Values appear in this response and nowhere else. |

### 9.5 Secret-release lifecycle

```text
pending   → approved | denied | expired | cancelled
approved  → releasing | expired | cancelled
releasing → released | failed | delivery-unknown
```

| ID | Requirement |
| --- | --- |
| PRO-035 | Transitions are compare-and-set. Entering `releasing` spends the grant permanently, whatever follows. `released` means the broker finished writing the response. `failed` means the provider read or validation failed after reservation. `delivery-unknown` is assigned on restart to any request found in `releasing`. No state returns to `approved`. |

## 10. File formats

### 10.1 Pairing QR payload

```json
{"v": 1, "url": "https://broker.example"}
```

| ID | Requirement |
| --- | --- |
| PRO-036 | The payload is at most 512 bytes and contains exactly `v` and `url`. A reader MUST reject an unsupported `v`, unknown members, a scheme other than `https`, a URL with user info, a path other than empty or `/`, a query, or a fragment. The payload carries no secret. |

### 10.2 Enrollment bundle

```json
{
  "schemaVersion": 1,
  "purpose": "ssh-user-ca",
  "publicKey": "ecdsa-sha2-nistp256 AAAA... rogers-ca",
  "fingerprint": "SHA256:<fingerprint>",
  "deviceLabel": "Operator iPhone",
  "createdAt": "2026-11-12T00:00:00Z"
}
```

| ID | Requirement |
| --- | --- |
| PRO-037 | The bundle contains exactly these members and never a private key. An importer MUST recompute the fingerprint from `publicKey` and reject a mismatch. The phone exports this bundle; the broker writes the same shape beside the saved `.pub` file. |

### 10.3 Host manifest

`<config-dir>/hosts.json`:

```json
{
  "version": 1,
  "hosts": [
    {
      "id": "storage-01",
      "name": "Example storage host",
      "address": "storage-01.example",
      "port": 22,
      "caFingerprint": "SHA256:<phone-ca-fingerprint>",
      "routes": ["overlay"],
      "access": [
        {"account": "agent-ops", "profile": "maintenance-shell", "principal": "example:storage-01:agent-ops"}
      ]
    }
  ]
}
```

| ID | Requirement |
| --- | --- |
| PRO-038 | The broker MUST reject a manifest with an unknown member, a duplicate host ID, a duplicate (account, profile) pair within a host, an invalid identifier, a port outside 1 to 65535, a malformed fingerprint, or an empty `access` list. The manifest digest is the SHA-256 fingerprint of the file's exact bytes. |

### 10.4 Requester registry

`<config-dir>/requesters.json`:

```json
{
  "version": 1,
  "requesters": [
    {
      "id": "agent-host-03",
      "publicKey": "ssh-ed25519 AAAA...",
      "discover": {"hosts": ["storage-01"], "secretSources": ["example-secrets"]},
      "request": {
        "ssh": [{"host": "storage-01", "account": "agent-ops", "profile": "maintenance-shell"}],
        "secrets": [{"source": "example-secrets", "vault": "<vault-id>", "items": ["<item-id>"]}]
      }
    }
  ]
}
```

| ID | Requirement |
| --- | --- |
| PRO-039 | Requester IDs and public keys MUST each be unique. Discovery permission and request permission are separate lists; neither implies the other. An absent list grants nothing. The file never contains private keys or shared secrets. |

### 10.5 Phone policy

```json
{
  "schemaVersion": 1,
  "policyVersion": 3,
  "limits": {
    "maxRequestLifetimeSeconds": 600,
    "maxPendingAgeSeconds": 300,
    "backdateSeconds": 60,
    "maxClockSkewSeconds": 120
  },
  "requesters": [
    {"id": "agent-host-03", "label": "Agent on host 03", "publicKey": "ssh-ed25519 AAAA..."}
  ],
  "profiles": [
    {
      "id": "maintenance-shell",
      "title": "Maintenance shell",
      "validitySeconds": 300,
      "maxValiditySeconds": 300,
      "forceCommand": null,
      "extensions": ["permit-pty"],
      "requireSourceAddress": true,
      "rootEquivalent": true
    }
  ],
  "hosts": [
    {
      "id": "storage-01",
      "name": "Example storage host",
      "routes": [{"id": "overlay", "sourceAddresses": ["100.64.0.10/32"]}],
      "access": [
        {
          "account": "agent-ops",
          "profile": "maintenance-shell",
          "principal": "example:storage-01:agent-ops",
          "requesters": ["agent-host-03"]
        }
      ]
    }
  ],
  "secretRelease": {
    "enabled": false,
    "maxGrantLifetimeSeconds": 60,
    "sources": [
      {"id": "example-secrets", "vaults": ["<vault-id>"], "requesters": ["agent-host-03"], "modes": ["value"], "maxFields": 4}
    ]
  }
}
```

| ID | Requirement |
| --- | --- |
| PRO-040 | The phone MUST reject a policy with an unknown member, an invalid identifier, a duplicate ID, an access entry naming an undefined profile or requester, an extension outside section 4.2, an invalid CIDR, `maxValiditySeconds` below `validitySeconds`, or `maxGrantLifetimeSeconds` above 60. The policy digest is the SHA-256 fingerprint of the file's exact bytes. `policyVersion` is a positive integer that only increases. |

### 10.6 Offline exchange files

| ID | Requirement |
| --- | --- |
| PRO-041 | An offline request file, `<requestId>.rogers-request.json`, holds exactly the body of `POST /v1/requests` with an intent whose audience is `offline`. The offline response is the certificate text file of section 4. Both sides apply the same validation as the online path. An offline request is never uploaded to a broker. |

### 10.7 APNs payload

```json
{
  "aps": {"alert": {"title": "Rogers", "body": "An approval is waiting."}, "sound": "default"},
  "rogers": {"v": 1, "requestId": "<request-id>"}
}
```

| ID | Requirement |
| --- | --- |
| PRO-042 | The push payload contains only generic text and the opaque request ID. It MUST NOT contain host names, requester labels, reasons, vault or item names, or any value. A push is a wake-up hint and carries no authority. |

## 11. Limits

| Limit | Value |
| --- | --- |
| Request body | 64 KiB |
| QR payload | 512 bytes |
| Certificate blob | 4096 bytes |
| `reason` | 256 bytes |
| Display name | 512 bytes |
| Fields per secret request | 8 |
| Request lifetime | 30 to 600 seconds |
| HTTP signature clock skew | 90 seconds |
| Nonce replay window | 180 seconds |
| Long poll | 30 seconds |
| Approvals list | 50 entries |
| Pending requests per requester | 5 (configurable) |
| Pending requests in total | 100 (configurable) |
| Request creations per requester | 6 per minute (configurable) |
| Grant lifetime | 60 seconds |
