# 06 Audit and logging

The broker emits two streams. Operational logs describe how the service is running. Audit events record security-relevant actions and have durable publication state. Corporate deployments forward audit events to their own central logging or SIEM through a collector they operate; the broker contains no vendor-specific code.

```text
Rogers → private JSON Lines files → local collector → central logging / SIEM
```

## 1. Two streams

| ID | Requirement |
| --- | --- |
| AUD-001 | Operational logs and audit events are separate. Operational logs go to stderr for the service manager (BRK-024). Audit events go through the outbox to JSON Lines files, one JSON object per line. Direct OTLP or syslog export is not part of v1. |
| AUD-016 | No log-level or verbosity setting can disable, sample, or filter a required audit event family. |

## 2. Event schema

```json
{
  "schemaVersion": 1,
  "eventId": "<unique-event-id>",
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
| AUD-002 | Every audit event has `schemaVersion`, a globally unique `eventId`, a per-broker `sequence` that increases by one with no gaps, a UTC `timestamp`, `brokerId`, `event`, and `outcome`. Where relevant it adds the request ID, requester ID, approver key fingerprint, host ID, item ID, CA fingerprint, serial, leaf fingerprint, and the manifest or policy digest. Serials and sequences are decimal strings. |

## 3. Required events

| Family | Event names | Distinguishing detail |
| --- | --- | --- |
| Registration | `phone.registered`, `phone.registration.rejected`, `phone.scope.granted`, `phone.revoked` | Fingerprints; rejected replacement attempts |
| Configuration | `config.manifest.reloaded`, `config.requesters.reloaded` | Validated digest and result |
| Discovery and access | `catalog.hosts.listed`, `auth.failed`, `authz.denied`, `ratelimit.rejected` | Caller and resource IDs; never the catalog response |
| Requests and decisions | `request.created`, `request.denied`, `request.expired`, `request.cancelled`, `request.result.invalid`, `request.result.conflict` | Request ID, kind, denial code; the item ID when the request names one |
| SSH | `ssh.certificate.stored`, `ssh.certificate.retrieved` | CA fingerprint, serial, leaf fingerprint; the item ID when the certificate releases one |
| Audit pipeline | `audit.export.failed`, `audit.export.recovered`, `audit.capacity.threshold`, `audit.storage.unavailable`, `audit.purge` | Backlog and capacity figures |

| ID | Requirement |
| --- | --- |
| AUD-003 | The broker emits every event in the table above when the corresponding action occurs. Phone signing and broker receipt are distinct facts: `ssh.certificate.stored` records that the broker durably accepted an artifact, not when the phone signed it. The broker records that a release certificate was issued and retrieved. It does not see the read, which the vault gate logs (SEC-019). |
| AUD-004 | Outcomes are precise. A completed response does not prove the caller received it. APNs acceptance does not prove display. A manifest entry does not prove deployed host trust. A file reload does not establish who edited the file; configuration events name an authenticated actor only when one is known. The broker never records issuance or delivery as successful before that stage has actually completed. |

## 4. Durable outbox

```mermaid
sequenceDiagram
    participant H as Handler
    participant DB as State database
    participant X as Exporter
    participant F as Audit JSONL file
    participant C as Collector
    H->>DB: BEGIN
    H->>DB: Apply state transition
    H->>DB: Insert audit_outbox row with next sequence
    H->>DB: COMMIT
    X->>DB: Read unexported rows in sequence order
    X->>F: Append lines and sync
    X->>DB: Mark rows exported
    C->>F: Tail and forward
```

| ID | Requirement |
| --- | --- |
| AUD-005 | A security state transition and its audit event are written in the same database transaction. If the event cannot be written, the transition does not happen. |
| AUD-006 | An asynchronous exporter appends unexported events to the current audit file in sequence order, syncs the file, and only then marks them exported. A crash between append and mark may produce a duplicate line with the same `eventId` and `sequence`. Publication is at-least-once to the local file. It is not exactly-once central ingestion, and a local write is not an acknowledgment from the collector. |
| AUD-007 | External effects cannot commit atomically with the database. The broker commits `ssh.certificate.stored` before it sends a certificate to anyone, and records `ssh.certificate.retrieved` as a separate event only after the response that carried the certificate has been written. An interrupted response leaves the request `issued`, not `retrieved`. |

An operator who needs confirmed central delivery before an action proceeds needs a separate integration with an explicit acknowledgment contract. File output does not provide it.

## 5. Failure, capacity, and retention

| ID | Requirement |
| --- | --- |
| AUD-008 | If the broker cannot durably record an audit event, or the outbox backlog exceeds `maxBacklogEvents`, or free space falls below `minFreeBytes`, it fails closed: it answers `audit_unavailable` to request creation, result upload, and certificate retrieval until storage recovers. It never drops a required event to make room and never performs a privileged action unaudited. Certificates already signed and delivered cannot be recalled by this policy, and a release certificate already delivered still works at the vault gate until it expires. An operation in flight may end with an unknown outcome, which the broker reports as such. |
| AUD-009 | A collector or remote outage does not stop issuance while local capacity remains. The exporter retries local failures with bounded backoff. `rogers-broker status` reports backlog count, oldest unexported event age, capacity against thresholds, and the last export error (BRK-023). The broker emits `audit.capacity.threshold` before it reaches the fail-closed limit. |
| AUD-010 | The exporter rotates by closing the current file at `maxFileBytes` and opening a new file with a later sequence-ordered name. It never truncates or rewrites a file in place and never copies and truncates. Rotated files remain for the collector to finish reading. |
| AUD-012 | Outbox rows are pruned only after durable export. Exported files are deleted only by the `retainFiles` policy or an explicit administrative purge, which emits `audit.purge`. Operator documentation states that retention must cover the collector outage budget and that central retention and access control belong to the operator. |

## 6. Files and the collector

The collector owns the remote endpoint, transport encryption, its own authentication, retry and buffering, and delivery monitoring. Logging credentials belong to the collector service, not to Rogers. An OpenTelemetry Collector with a file receiver is one option; see its [configuration](https://opentelemetry.io/docs/collector/configuration/). Any collector that tails JSON Lines works. Collector and proxy configurations must not log credentials or bodies.

| ID | Requirement |
| --- | --- |
| AUD-011 | Audit files live in a directory separate from the state directory. With `collectorGroup` empty they are `0600` in a `0700` directory. With `collectorGroup` set they are `0640` in a `0750` directory owned by that group, so that a collector running as another account can read them. That account gains no access to the database, keys, or configuration. Files are append-only by application convention; documentation does not describe them as an immutable ledger. |

## 7. Data minimization

| ID | Requirement |
| --- | --- |
| AUD-013 | Events are built from an allowlist of typed fields, never by serializing request or provider objects. They MUST NOT contain private keys, tokens, `Authorization` headers, secret values or fragments, hashes of values, HTTP bodies, or complete signed artifacts. Errors appear as sanitized categories. Untrusted strings are JSON-escaped and length-bounded. |
| AUD-014 | Events use stable IDs by default. Host display names and item names are included only when `includeLabels` is true, and requester reasons only when `includeReasons` is true. When either is false, that data is excluded from the outbox row itself, not merely from the exported file. |
| AUD-015 | Events for rejected, unauthenticated, and rate-limited requests are bounded: at most one `auth.failed` event per source address and at most one `ratelimit.rejected` event per requester in any 10-second window, each carrying a count of suppressed repeats. Unauthenticated flooding cannot exhaust audit capacity. |

## 8. Evidence limits

Central storage with independent access control protects records already received from deletion on the broker. It cannot prove that a compromised broker reported every action.

| ID | Requirement |
| --- | --- |
| AUD-017 | Audit records are designed to correlate with two independent sources by request ID, CA fingerprint, serial, and leaf fingerprint: the phone's own decision history (IOS-031) and the target host's `sshd` authentication log. For an item release, the vault host's `sshd` log and the vault gate's release log (SEC-019) are that second source, and the item ID links them to the broker's record. Documentation states that an SSH certificate audit trail does not record commands, and that command or session recording is outside this feature. |
