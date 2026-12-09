# 0077 — Input the broker accepts and the phone cannot decode stops the whole approval queue

**Found:** Threat model code review at `222edb8`; the decoding mismatches were reproduced with RogerCore and broker tests at `1c04391` on code that is unchanged
**Affects:** `Sources/Roger/AppModel.swift` (`refresh`), `Sources/Roger/BrokerClient.swift`, `Sources/RogerCore/RequesterEnrollment.swift`, `Sources/RogerCore/SSHPublicKey.swift`, `internal/broker/enrollment.go`, `internal/api/publickey.go`, `internal/broker/requests.go`

## What happens

`refresh()` fetches enrollments, recovers deliveries, and fetches pending
requests inside one `do` block (`AppModel.swift:519-637`). The enrollment list
is decoded as a whole (`BrokerClient.swift:96-105`), before the request queue
is fetched. If any one item fails validation the catch marks the queue
unreachable, and no SSH, sudo, secret or AWS request loads. The operator sees
only "Broker unreachable"; the specific error is written to `model.message`,
which no view displays. The offending proposal cannot be seen or denied on the
phone, and the broker has no command to remove a pending enrollment.

The broker and the phone disagree on what is valid, so a caller can store such
an item:

- **Label.** The broker rejects a label only if Go's `strings.TrimSpace`
  leaves it empty (`enrollment.go:39`). The phone trims Foundation's
  `whitespacesAndNewlines` (`RequesterEnrollment.swift:34-38`), which includes
  U+200B. A label of one zero-width space passes the broker and fails the
  phone.
- **Key line ending.** The broker strips a trailing `\r\n`
  (`publickey.go:16`). Swift treats `\r\n` as one character, so the phone's
  suffix checks strip neither and it rejects the control bytes
  (`SSHPublicKey.swift:65-67`).
- **List size.** The broker accepts key text up to 8192 bytes including a
  comment and lists up to 50 pending enrollments with no byte limit
  (`enrollment.go:145`). The phone rejects responses of 64 KiB or more. About
  eight padded registrations, each valid alone, exceed it.
- **Request text.** A request whose reason, item name or key comment contains
  a lone-surrogate JSON escape is relayed raw (`requests.go:105`, `:377`) and
  makes the phone's fetch of that request throw outside the per-item handler
  (`AppModel.swift:567`).

The first three need no credentials: `POST /v2/requesters` accepts a
self-signed proposal from anyone who can reach the broker. Each lasts for the
600-second proposal lifetime and can be renewed. The fourth needs an enrolled
requester and lasts up to 300 seconds per request.

## Why it matters

One small request every ten minutes, from any party that can reach the broker
origin, blocks every approval type on the phone with a misleading connectivity
message and no remedy on the phone. Nothing is released; it fails closed. An
agent that depends on approvals mostly denies itself, but it also blocks every
other requester and the operator's own use.

## What would close this

- One undecodable enrollment or request does not prevent the others from
  loading. Each item is decoded and handled on its own, and the enrollment
  fetch cannot stop the approval fetch.
- The phone shows that an item was rejected and why, instead of reporting the
  broker as unreachable.
- The broker and phone accept the same labels and key text, with shared
  fixtures for the zero-width-space label, the CRLF key and the
  lone-surrogate escape.
- The pending-enrollment response is bounded so that valid entries cannot
  exceed the phone's response limit.
- Regression tests on both sides for each of the four inputs.
