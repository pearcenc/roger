# 0028 — Let requesters choose an SSH certificate duration

**Found:** Operator discussion of agent SSH acquisition, approval polling and certificate reuse
**Affects:** requester CLI, signed SSH intent, broker request validation, iPhone review and SSH certificate signing

## What happens

Every SSH certificate currently expires five minutes after approval. The CLI's
`--timeout` sets the deadline for obtaining approval. The requester cannot
choose how long the issued certificate permits new logins.

## Why it matters

An agent may need to open several connections during a task. The operator
should see the requested login window before approving the certificate.

## What would close this

- The requester can ask for a certificate duration. Default to 20 minutes and
  allow up to six hours. Reject invalid or over-limit durations with a clear
  error. Keep the approval timeout independent.
- Bind the effective duration to the signed requester intent. The broker and
  phone enforce the bounds, and the phone displays the duration before approval.
  Set certificate expiry to the approval time plus the approved duration.
- Preserve the reviewed host, account and source restrictions. Explain that the
  same certificate can authenticate multiple connections before expiry and that
  existing sessions may continue afterward. Any future CLI reuse must use the
  certificate's original expiry without extending it.
- Document the fresh setup for any incompatible clients or stored requests
  under the [pre-1.0 reset policy](../README.md#reset-upgrade-and-remove).
  Update the affected contracts and Go/Swift fixtures, and cover the default,
  six-hour boundary, out-of-range requests and signed-duration tampering.
