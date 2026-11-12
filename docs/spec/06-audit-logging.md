# 06 Audit and logging

The broker emits two streams, and both are JSON Lines. Operational logs describe how the service is running and go to standard error. Audit events record security-relevant actions; they are rows in the state database and leave the broker on the standard output of one CLI command. The broker writes no audit file, and it has no rotation, retention, or export-directory handling.

```text
state database → rogers-broker audit stream → standard output (JSON Lines) → whatever the operator pipes it to
```

## 1. Two streams

| ID | Requirement |
| --- | --- |
| AUD-001 | Operational logs and audit events are separate. Operational logs go to stderr for the service manager (BRK-024). Audit events are written to the `audit_events` table and are read only through `rogers-broker audit stream`, one JSON object per line. The broker contains no audit file writer and no syslog, OTLP, or vendor-specific export code. |
| AUD-016 | No log-level or verbosity setting can disable, sample, or filter a required audit event family. |

## 2. Event schema

```json
{
  "schemaVersion": 1,
  "sequence": "1042",
  "timestamp": "2026-11-12T14:03:22Z",
  "event": "ssh.certificate.stored",
  "brokerId": "broker-01",
  "requestId": "<request-id>",
  "requesterId": "agent-host-03",
  "approverFingerprint": "SHA256:<fingerprint>",
  "hostId": "vault-01",
  "itemId": "<item-id>",
  "caFingerprint": "SHA256:<fingerprint>",
  "serial": "8839127364519023847",
  "leafFingerprint": "SHA256:<fingerprint>",
  "outcome": "stored"
}
```

| ID | Requirement |
| --- | --- |
| AUD-002 | Every audit event has `schemaVersion`, a per-broker `sequence` that increases by one with no gaps, a UTC `timestamp`, `brokerId`, `event`, and `outcome`. The pair of `brokerId` and `sequence` identifies an event. Where relevant it adds the request ID, requester ID, approver key fingerprint, host ID, item ID, CA fingerprint, serial, leaf fingerprint, and the manifest and registry digests. Serials and sequences are decimal strings. |

## 3. Required events

| Family | Event names | Distinguishing detail |
| --- | --- | --- |
| Registration | `phone.registered`, `phone.registration.rejected`, `phone.revoked` | Fingerprints; rejected replacement attempts |
| Configuration | `config.loaded` | Manifest and registry digests read at startup |
| Discovery and access | `catalog.hosts.listed`, `auth.failed`, `authz.denied`, `ratelimit.rejected` | Caller and resource IDs; never the catalog response |
| Requests and decisions | `request.created`, `request.denied`, `request.expired`, `request.result.invalid`, `request.result.conflict` | Request ID, denial code; the item ID when the request names one |
| SSH | `ssh.certificate.stored` | CA fingerprint, serial, leaf fingerprint; the item ID when the certificate releases one |
| Audit | `audit.pruned` | The sequence range removed |

| ID | Requirement |
| --- | --- |
| AUD-003 | The broker emits every event in the table above when the corresponding action occurs. Phone signing and broker receipt are distinct facts: `ssh.certificate.stored` records that the broker durably accepted an artifact, not when the phone signed it. The broker records that a vault gate certificate was issued. It does not see the read or the listing, which the vault gate logs (SEC-019). |
| AUD-004 | Outcomes are precise. A stored certificate does not prove that the requester fetched or used it. APNs acceptance does not prove display. A manifest entry does not prove deployed host trust. `config.loaded` records what the broker read at startup, not who edited the files. The broker never records issuance as successful before that stage has actually completed. |

## 4. Recording and streaming

```mermaid
sequenceDiagram
    participant H as Handler
    participant DB as State database
    participant S as rogers-broker audit stream
    participant C as Consumer
    H->>DB: BEGIN
    H->>DB: Apply state transition
    H->>DB: Insert audit_events row with next sequence
    H->>DB: COMMIT
    C->>S: Start with --after <last sequence seen>
    S->>DB: Read committed rows in sequence order
    S-->>C: One JSON object per line on standard output
```

| ID | Requirement |
| --- | --- |
| AUD-005 | A security state transition and its audit event are written in the same database transaction. If the event cannot be written, the transition does not happen. |
| AUD-006 | `rogers-broker audit stream` reads committed events from the state database and writes each as one JSON object on one line to standard output, in sequence order, starting after the sequence given by `--after` (default `0`). Without `--follow` it exits `0` after the last committed event. With `--follow` it keeps running and writes new events as they commit. It opens the database read-only, writes no file, and changes no state. The consumer keeps its own cursor: it remembers the last sequence it processed and passes it as `--after` on the next run. A consumer that restarts from an older cursor receives the same events again with the same sequences. A line written to the pipe is not an acknowledgment from wherever the consumer forwards it. |
| AUD-007 | External effects cannot commit atomically with the database. The broker commits `ssh.certificate.stored` before it sends a certificate to anyone. It records nothing about whether or when a requester fetched the certificate. |

## 5. Failure and retention

| ID | Requirement |
| --- | --- |
| AUD-008 | If the broker cannot write an audit event, the transaction fails, the state transition does not happen, and the caller receives `internal`. That is the only fail-closed behavior. There is no backlog limit, capacity threshold, or free-space check, because an event is durable the moment its transaction commits and nothing downstream can fall behind inside the broker. The broker never performs a state transition unaudited. Certificates already signed and delivered cannot be recalled by this rule, and a vault gate certificate already delivered still works at the gate until it expires. |
| AUD-012 | The broker never deletes an audit event on its own. `rogers-broker audit prune --through SEQUENCE` deletes events up to and including that sequence and records `audit.pruned` with the range in the same transaction. Sequences are never reused, so a consumer sees a pruned range as a gap that `audit.pruned` explains. Operator documentation states that an operator should prune only events a consumer has already stored elsewhere. |

A stopped or absent consumer does not affect issuance. Events wait in the database until someone reads them.

## 6. Consumers

The consumer is whatever the operator pipes the stream into: a file, the system journal, or a log shipper. It owns its cursor, its own storage and rotation, any remote endpoint and credentials, and delivery monitoring. Rogers owns none of these. Because `audit stream` reads the state database, it runs under the broker's service account, typically as a second service unit whose standard output the consumer captures. The consumer itself needs no access to the database, keys, or configuration.

## 7. Data minimization

| ID | Requirement |
| --- | --- |
| AUD-013 | Events are built from an allowlist of typed fields, never by serializing request or provider objects. They MUST NOT contain private keys, tokens, `Authorization` headers, secret values or fragments, hashes of values, HTTP bodies, or complete signed artifacts. Errors appear as sanitized categories. Untrusted strings are JSON-escaped and length-bounded. |
| AUD-014 | Events carry stable IDs only. They never contain host display names, requester labels, item names, or requester reasons, and no setting adds them. Someone who needs the reason for a request reads it from the phone's history. |
| AUD-015 | Events for rejected, unauthenticated, and rate-limited requests are bounded: at most one `auth.failed` event in any 10-second window, and at most one `ratelimit.rejected` event per requester in any 10-second window, each carrying a count of suppressed repeats. Unauthenticated flooding cannot fill the audit table. |

## 8. Evidence limits

A consumer that stores events somewhere the broker cannot write protects records already received from deletion on the broker. It cannot prove that a compromised broker reported every action. The audit table is an ordinary database table; documentation does not describe it as an immutable ledger.

| ID | Requirement |
| --- | --- |
| AUD-017 | Audit records are designed to correlate with two independent sources by request ID, CA fingerprint, serial, and leaf fingerprint: the phone's own decision history (IOS-031) and the target host's `sshd` authentication log. For a vault gate certificate, the vault host's `sshd` log and the vault gate's own log (SEC-019) are that second source, and the item ID links them to the broker's record. Documentation states that an SSH certificate audit trail does not record commands, and that command or session recording is outside this feature. |
