# Open work

Each issue is a Markdown file named
`NNNN-<feature|story|bug>-<low|med|high>-<new|in-progress|paused|closed>-<slug>.md`.
The filename owns type, importance and state; dependencies use permanent numbers.

See [the tracking process](../docs/issue-tracking.md) for allocation, templates,
priorities and closure. `NEXT_ID` is the allocator. Engineering docs and README do not carry
parallel progress lists. Historical work is available through Git.

## Roadmap

### Personal SSH access goes live first

[Verify SSH recovery, rotation and revocation (#0003)](0003-story-med-new-rotation-revocation-and-recovery.md).
Before relying on Roger on the first host, verify independent admin access and
complete the [per-host SSH rollout checks](../docs/design/ssh.md#4-host-configuration).

### Roger-backed local sudo authentication

- [Secure requester provisioning during host activation (#0042)](0042-bug-high-new-secure-requester-provisioning.md)
- [Offer a first-party macOS sudo integration (#0043)](0043-feature-med-in-progress-offer-macos-sudo-integration.md)
- [Evaluate direct phone proof for macOS sudo (#0045)](0045-story-low-new-evaluate-direct-sudo-proof.md)

[Approve sudo credential windows through Roger (#0039)](0039-feature-high-new-roger-backed-sudo-authentication.md)
adds a dedicated approval operation, PAM module and constrained same-host SSH
callback. It requires independent administrator recovery and pinned macOS PAM,
sudo and OpenSSH validation before any agent sudo rule is activated.

### 1Password goes live after request-driven approval

1. [Validate phone custody and run-time vault approval (#0001)](0001-story-med-new-device-validation.md)
   and [requester privacy and delivery faults (#0002)](0002-story-med-new-requester-privacy-and-fault-validation.md).
2. [Validate pinned 1Password SDK provider failures (#0010)](0010-story-med-new-provider-failure-validation.md),
   then assess [requester secret-memory cleanup (#0005)](0005-story-med-new-secret-memory-erasure.md)
   and [ciphertext expiry during iOS suspension (#0006)](0006-story-low-new-suspended-ciphertext-expiry.md).

[Wasm headroom (#0007)](0007-story-low-new-runtime-headroom-measurements.md),
[token lifecycle (#0008)](0008-story-low-new-optional-token-lifecycle-checks.md)
and [push and pairing (#0009)](0009-story-low-new-optional-push-and-pairing-checks.md)
remain optional.

### Post-quantum readiness

- [Inventory and plan the post-quantum transition (#0047)](0047-story-med-new-post-quantum-readiness.md)
- [Verify post-quantum broker TLS from iOS (#0048)](0048-story-med-new-verify-ios-post-quantum-tls.md)
- [Upgrade vault result sealing (#0049)](0049-story-med-new-post-quantum-vault-sealing.md)
- [Upgrade Roger phone transport signatures (#0050)](0050-story-med-new-post-quantum-phone-signatures.md)
- [Upgrade local vault-token wrapping (#0051)](0051-story-med-new-post-quantum-vault-token-wrapping.md)

## Paused

[AWS Roles Anywhere (#0012)](0012-feature-med-paused-aws-roles-anywhere.md)
and all its follow-ups are paused until the operator resumes the feature. This
covers [enrollment and anchor reconciliation (#0019)](0019-story-med-paused-aws-enrollment-and-anchor-reconciliation.md),
[device fault and accessibility checks (#0018)](0018-story-med-paused-aws-device-fault-and-accessibility-checks.md),
[leaf renewal validation (#0023)](0023-story-med-paused-aws-leaf-renewal-device-validation.md),
[denial-note bounds (#0027)](0027-bug-low-paused-aws-denial-note-bounds.md)
and [HTTPS loopback exploration (#0015)](0015-story-low-paused-https-loopback-callback.md).
Remaining AWS hardening and Caddy/ACME integration are tracked in #0012.
The [same-account multi-role profile design (#0038)](0038-story-med-paused-design-same-account-aws-role-selection.md)
is part of that paused work.

```sh
ls issues/[0-9]*-new-*
ls issues/[0-9]*-paused-*
ls issues/[0-9]*-bug-*
rg 'Depends on:.*#0033' issues
```
