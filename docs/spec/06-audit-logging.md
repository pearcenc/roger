# 06 Audit and logging

Running services emit structured JSON Lines on standard output for capture by the system logger. Human-readable diagnostics go to standard error. The system logger owns collection, retention, rotation, and downstream processing. Roger has no audit spool, audit export command, log files, or direct logging-service integration.

```text
roger-broker serve → stdout (JSON Lines) → system logger → operator processing
```

## 1. Output contract

| ID | Requirement |
| --- | --- |
| AUD-001 | Running services write audit events and structured operational logs as JSON Lines on stdout. Each line is one complete JSON object; a serialized writer prevents interleaving. Plain-text diagnostics go to stderr. Audit events are identified by their `event` field. Roger stores no audit table or logging cursor and provides no `audit stream` or `audit prune` command. It contains no audit file writer or syslog, OTLP, or vendor-specific exporter. CLI data output, especially the item list that `roger secrets list` prints, is not a service log stream and MUST NOT be mixed with logs. The phone is not a service and emits no audit stream: its record is its own history (IOS-031). |
| AUD-016 | No log-level or verbosity setting can disable, sample, or filter a required audit event family, except for the explicit flood bounds of AUD-015. |

## 2. Event schema

```json
{
  "schemaVersion": 1,
  "processId": "<random-process-id>",
  "sequence": "1042",
  "timestamp": "2026-11-12T14:03:22Z",
  "event": "ssh.certificate.stored",
  "brokerId": "broker-01",
  "requestId": "<request-id>",
  "requesterId": "agent-host-03",
  "approverFingerprint": "SHA256:<fingerprint>",
  "hostId": "storage-01",
  "caFingerprint": "SHA256:<fingerprint>",
  "serial": "8839127364519023847",
  "leafFingerprint": "SHA256:<fingerprint>",
  "outcome": "stored"
}
```

| ID | Requirement |
| --- | --- |
| AUD-002 | Every audit event has `schemaVersion`, a random `processId` generated at process start, a per-process `sequence` assigned in emission order, a UTC `timestamp`, `brokerId`, `event`, and `outcome`. The tuple of `brokerId`, `processId`, and `sequence` identifies an event; sequences restart for each process and are not durable counters. Where relevant an event adds proposal ID, request ID, requester ID, approver fingerprint, host ID, item ID, CA fingerprint, serial, leaf fingerprint, the digest of a sealed result, and configuration digests. Serials and sequences are decimal strings. |

## 3. Required events

| Family | Event names | Distinguishing detail |
| --- | --- | --- |
| Registration | `phone.registered`, `phone.registration.rejected`, `phone.revoked` | Fingerprints; rejected replacement attempts |
| Configuration | `config.loaded` | Single broker configuration digest (`configDigest`) read at startup |
| Discovery and access | `catalog.hosts.listed`, `auth.failed`, `authz.denied`, `ratelimit.rejected` | Caller and resource IDs; never the catalog response |
| Published metadata | `catalog.metadata.published`, `catalog.metadata.removed` | Vault entry and uploader identity; publication also includes `catalogDigest` and `itemCount`. Never item names, categories or snapshot bodies |
| Requests and decisions | `request.created`, `request.denied`, `request.expired`, `request.result.invalid`, `request.result.conflict` | Request ID, denial code; the item ID when the request names one |
| SSH | `ssh.certificate.stored` | CA fingerprint, serial, leaf fingerprint |
| Secret release | `secret.result.stored` | Vault entry ID; the item ID for a release; the SHA-256 of the sealed result |
| AWS release | `aws.request.created`, `aws.request.denied`, `aws.result.stored` | Request ID, requester ID and profile ID in `hostId`; the approving phone's fingerprint and the denial code or the SHA-256 of the sealed result |

| ID | Requirement |
| --- | --- |
| AUD-003 | The broker emits every event in the table above when the corresponding action occurs. Phone signing and broker receipt are distinct facts: `ssh.certificate.stored` records that the broker durably accepted an artifact, not when the phone signed it. For a secret request the broker records that it stored a sealed result. For the private sealed-result path it does not see the read, the listing, or the plaintext: the read happens on the phone, which records it in its own history (SEC-019). `secret.result.stored` means that the phone uploaded a sealed result, not that the requester fetched or opened it, and not that the broker knows what is inside. |
| AUD-004 | Outcomes are precise. A stored certificate does not prove that the requester fetched or used it. APNs acceptance does not prove display. A manifest entry does not prove deployed host trust. `config.loaded` records what the broker read at startup, not who edited the files. The broker never records issuance as successful before that stage has actually completed. |

## 4. Emission and failure

| ID | Requirement |
| --- | --- |
| AUD-005 | Events reporting successful state changes are emitted only after the database transaction commits. A rolled-back transaction emits no success event. Database commits and stdout writes are separate operations; there is no atomic or exactly-once delivery guarantee across them. |
| AUD-006 | Each process writes its events directly to stdout as they occur, without a disk spool, replay cursor, or background export service. A normal shutdown flushes application buffers within the shutdown grace period. A successful stdout write does not prove the system logger persisted the line. |
| AUD-007 | The broker commits a result, then attempts to emit `ssh.certificate.stored` or `secret.result.stored`, then sends the response. Reading an already stored certificate or sealed result emits no new event. A crash after commit and before emission can leave an issued certificate or a stored sealed result without a corresponding log event; retries do not reconstruct missing events. |
| AUD-008 | A stdout write error produces a bounded diagnostic on stderr and does not roll back committed state or revoke a certificate. Logging is best-effort and is not an authorization prerequisite. Implementations use bounded buffering and bounded write waits; if the logger blocks, they may drop lines and report the count on stderr. They MUST NOT allocate an unbounded queue or block issuance indefinitely. |

## 5. Collection and retention

The service manager connects service stdout to the system logger. The operator processes JSONL from that logger and configures its retention, rotation, access controls, and delivery monitoring. Roger does not track downstream acknowledgment or retain another copy. Local CLI commands that change broker state emit their audit event as JSONL on stdout and send their human-readable output to stderr; operators capture those invocations through the system logger too.

AUD-012 is retired: retention and pruning belong entirely to the system logger.

## 6. Evidence limits

A crash, blocked or unavailable logger, or downstream retention policy can lose audit events. A compromised broker can omit or fabricate its own events. Neither the stdout stream nor the system logger is described as an immutable ledger. The phone history and host authentication logs remain independent evidence. Missing log events do not prove that no certificate was issued or used, or that no item was read.

## 7. Data minimization

| ID | Requirement |
| --- | --- |
| AUD-013 | Events are built from an allowlist of typed fields, never by serializing request or provider objects. They MUST NOT contain private keys, tokens, `Authorization` headers, secret values or fragments, hashes of values, sealed results, recipient keys, denial notes, HTTP bodies, or complete signed artifacts. The SHA-256 of a sealed result is a digest of ciphertext, not of a value, and is permitted. Errors appear as sanitized categories. Untrusted strings are JSON-escaped and length-bounded. |
| AUD-014 | Events carry stable IDs only. They never contain host display names, requester labels, item names, requester reasons, or denial notes, and no setting adds them. A denial event carries the denial code and IDs. Someone who needs the reason for a request, or the note on a denial, reads it from the phone's history. |
| AUD-015 | Events for rejected, unauthenticated, and rate-limited requests are bounded: at most one `auth.failed` event in any 10-second window, and at most one `ratelimit.rejected` event per requester in any 10-second window, each carrying a count of suppressed repeats. These bounds limit log volume during unauthenticated flooding. |

## 8. Correlation

| ID | Requirement |
| --- | --- |
| AUD-017 | Audit records are designed to correlate with two independent sources by request ID, CA fingerprint, serial, and leaf fingerprint: the phone's own decision history (IOS-031) and the target host's `sshd` authentication log. A secret request has no `sshd` log. Its records correlate by request ID, item ID, and the digest of the sealed result, between the broker's events and the phone's history (SEC-019); 1Password's own record of the service account's activity, where the operator's account provides one, is a third source that Roger neither reads nor controls. Documentation states that an SSH certificate audit trail does not record commands, and that command or session recording is outside this feature. |

AWS configuration proposal events are `aws.profile.proposed` and
`aws.profile.decided`, emitted after commit for new proposals/decisions only.
They allow proposal ID, author ID or phone fingerprint, and outcome; proposal
bodies/settings/signatures and provider data are excluded. They prove broker
queue state only, never AWS enrollment or issuance.

AWS credential request events follow AUD-005 and AUD-007: each is emitted after
its transaction commits and only for a new request or decision.
`aws.result.stored` means the phone uploaded ciphertext. It does not prove that
AWS issued a session (the phone has already done that), or that the requester
fetched, opened or used it. An AWS request that expires emits the shared
`request.expired` event, whose `hostId` keeps the internal `aws:` prefix.
