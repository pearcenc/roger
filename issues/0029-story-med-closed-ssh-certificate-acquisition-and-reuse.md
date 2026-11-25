# 0029 — Acquire and reuse SSH certificates across CLI invocations

**Found:** Operator discussion of the agent SSH workflow for personal use
**Affects:** requester CLI, local requester state and iPhone SSH approval review
**Depends on:** #0028

## What happens

`roger hosts` lists granted targets. `roger ssh` generates a fresh key,
waits for phone approval, connects, and removes the key and certificate when
it exits. An agent cannot submit a request, return later to check its status,
and reuse the resulting access through Roger for a series of connections.

## Why it matters

An agent can continue working while the operator reviews a request. One
approval can cover several connections to the same target during the
approved login window.

## What would close this

- Provide machine-readable host discovery and a nonblocking acquisition
  command. Return a request ID and pending status immediately after submission,
  or ready status with the expiry when matching access is already available.
- Let a later CLI process check approval by request ID and distinguish pending,
  ready, denied and expired. Show access status and expiry for each cached
  account and source scope so agents can select the intended credential.
- Preserve the pending key across CLI invocations in private local storage.
  Reuse the signed certificate only for the same requester identity, broker,
  host, account and exact canonical source scope. Use its original expiry and
  remove expired credentials. Keep the existing host-key verification.
- Let the agent invoke SSH through Roger with the approved credential. Verify
  two separate connections from one approval, refusal to reuse across scopes,
  and fresh approval for new connections after expiration.
- The phone review states the host, account, source restrictions and requested
  login window and explains that approval permits repeated logins during that
  window.

## Outcome

Implemented machine-readable discovery, nonblocking `roger acquire`, resumable
`roger access` status, and exact-scope certificate reuse by `roger ssh`. Private
leaf keys persist only in requester-local private runtime state, are bound to
the requester key and broker origin, and are removed after signed expiry.
