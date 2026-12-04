# 0027 — AWS denial uploads skip the PRO-048 note bounds

**Found:** Documentation drift review of the AWS release routes
**Affects:** `internal/broker/aws_requests.go` (`validAWSDecision`)

## What happens

`POST /v2/approvals/{id}/result` rejects a supplied `denialReason` that is empty,
whitespace-only, over 4096 bytes or invalid UTF-8 (`internal/broker/results.go`,
PRO-048). `POST /v2/aws/approvals/{id}/result` decodes the same `api.Decision`
but `validAWSDecision` never checks `denialReason`. Within the 64 KiB body
limit it stores an empty, whitespace-only or oversized note, and the shared
state response returns it to the requester. This was found by reading the code;
no test sends such a note to the AWS route.

## Why it matters

Only the routed phone can upload a denial, so the impact is bounded. But the
AWS route breaks a protocol requirement that the SSH and vault route enforces,
and requesters receive notes larger than the contract allows.

## What would close this

- The AWS decision route applies PRO-048's note rules and answers
  `bad_request` exactly as the SSH and vault route does.
- Regression cases in `internal/broker/aws_requests_test.go` cover an empty,
  whitespace-only, 4097-byte and valid note.
- Remove the known-gap note under the AWS release routes in
  [AWS request reference](../docs/reference/aws-requests.md).
