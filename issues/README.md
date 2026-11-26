# Open work

Each issue is a Markdown file named
`NNNN-<feature|story|bug>-<low|med|high>-<new|in-progress|paused|closed>-<slug>.md`.
The filename owns type, importance and state; dependencies use permanent numbers.

See [the tracking process](../docs/issue-tracking.md) for allocation, templates,
priorities and closure. `NEXT_ID` is the allocator. Specs and README do not carry
parallel progress lists. Historical work is available through Git.

## Roadmap

### Personal SSH access goes live first

1. [Make SSH approval request-driven (#0030)](0030-feature-med-new-request-driven-ssh-approval.md),
   including the trusted broker's single-phone pairing and shared protocol cutover.
2. [Verify SSH recovery, rotation and revocation (#0003)](0003-story-med-new-rotation-revocation-and-recovery.md)
   after the request-driven SSH change is complete.
   Before relying on Roger on the first host, verify independent admin access
   and complete the [per-host SSH rollout checks](../docs/spec/04-ssh-policy-and-hosts.md#4-host-configuration).

### 1Password goes live after request-driven approval

1. [Make 1Password approval request-driven (#0031)](0031-feature-med-new-request-driven-secret-approval.md),
   using the shared registration flow from #0030 and removing the last bundled phone policy.
2. Close the [stale catalog mutation bug (#0011)](0011-bug-med-new-catalog-mutation-replay.md)
   by removing the catalog APIs with #0031.
3. [Validate phone custody and run-time vault approval (#0001)](0001-story-med-new-device-validation.md)
   and [requester privacy and delivery faults (#0002)](0002-story-med-new-requester-privacy-and-fault-validation.md).
4. [Validate pinned 1Password SDK provider failures (#0010)](0010-story-med-new-provider-failure-validation.md),
   then assess [requester secret-memory cleanup (#0005)](0005-story-med-new-secret-memory-erasure.md)
   and [ciphertext expiry during iOS suspension (#0006)](0006-story-low-new-suspended-ciphertext-expiry.md).

[Wasm headroom (#0007)](0007-story-low-new-runtime-headroom-measurements.md),
[token lifecycle (#0008)](0008-story-low-new-optional-token-lifecycle-checks.md)
and [push and pairing (#0009)](0009-story-low-new-optional-push-and-pairing-checks.md)
remain optional.

## Cross-cutting documentation

After the request-driven SSH and 1Password changes, [replace the numbered
specification tree with current design and reference documentation
(#0032)](0032-story-med-new-replace-specification-tree.md). The existing
`docs/spec/` tree remains authoritative for current code until that cutover.

## Paused

[AWS Roles Anywhere (#0012)](0012-feature-med-paused-aws-roles-anywhere.md)
and all its follow-ups are paused until the operator resumes the feature. This
covers [enrollment and anchor reconciliation (#0019)](0019-story-med-paused-aws-enrollment-and-anchor-reconciliation.md),
[device fault and accessibility checks (#0018)](0018-story-med-paused-aws-device-fault-and-accessibility-checks.md),
[leaf renewal validation (#0023)](0023-story-med-paused-aws-leaf-renewal-device-validation.md),
[denial-note bounds (#0027)](0027-bug-low-paused-aws-denial-note-bounds.md)
and [HTTPS loopback exploration (#0015)](0015-story-low-paused-https-loopback-callback.md).
Remaining AWS hardening and Caddy/ACME integration are tracked in #0012.

```sh
ls issues/[0-9]*-new-*
ls issues/[0-9]*-paused-*
ls issues/[0-9]*-bug-*
rg 'Depends on:.*#0028' issues
```
