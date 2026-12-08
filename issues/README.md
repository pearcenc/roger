# Open work

Each issue is a Markdown file named
`NNNN-<feature|story|bug>-<low|med|high>-<new|in-progress|paused|closed>-<slug>.md`.
The filename owns type, importance and state; dependencies use permanent numbers.

See [the tracking process](../docs/issue-tracking.md) for allocation, templates,
priorities and closure. `NEXT_ID` is the allocator. Engineering docs and README do not carry
parallel progress lists. Historical work is available through Git.

## Roadmap

### Local quality and security checks

- [Evaluate potential CI checks locally (#0061)](0061-feature-low-new-evaluate-ci-checks-locally.md)
  - [Evaluate workflow and shell linting (#0062)](0062-story-low-new-lint-workflows-and-shell.md)
  - [Evaluate secret scanning (#0063)](0063-story-low-new-scan-for-secrets.md)
  - [Evaluate bounded Go fuzzing (#0064)](0064-story-low-new-run-go-fuzz-targets.md)
  - [Evaluate repeat Go vulnerability scanning (#0065)](0065-story-low-new-rerun-go-vulnerability-scan.md)
  - [Evaluate sanitizers for the PAM C tests (#0066)](0066-story-low-new-sanitize-pam-tests.md)
  - [Evaluate local dependency review (#0067)](0067-story-low-new-review-dependency-changes-locally.md)
  - [Evaluate Swift formatting checks (#0068)](0068-story-low-new-lint-swift-format.md)
  - [Evaluate local CodeQL analysis (#0069)](0069-story-low-new-evaluate-local-codeql.md)
  - [Measure Go test coverage locally (#0070)](0070-story-low-new-measure-go-coverage.md)
  - [Measure Swift test coverage locally (#0071)](0071-story-low-new-measure-swift-coverage.md)

### Distribution

- [Include license notices with distributed binaries (#0060)](0060-story-med-new-package-license-notices.md)

### Phone approvals

- [Verify the foreground approval queue on iPhone (#0053)](0053-story-med-new-verify-foreground-approval-queue.md)

### Roger-backed local sudo authentication

- [Validate Roger sudo authentication on macOS (#0039)](0039-feature-high-in-progress-roger-backed-sudo-authentication.md)
- [Validate Roger’s nix-darwin sudo module (#0043)](0043-feature-med-in-progress-offer-macos-sudo-integration.md)
- [Evaluate direct phone proof for macOS sudo (#0045)](0045-story-low-new-evaluate-direct-sudo-proof.md)

### 1Password validation and hardening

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

- [Plan Roger’s post-quantum cryptography migration (#0047)](0047-story-med-new-post-quantum-readiness.md)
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
The remaining credential-release hardening and validation are tracked in #0012.
The [same-account multi-role profile design (#0038)](0038-story-med-paused-design-same-account-aws-role-selection.md)
is part of that paused work.

```sh
ls issues/[0-9]*-new-*
ls issues/[0-9]*-paused-*
ls issues/[0-9]*-bug-*
rg 'Depends on:.*#0012' issues
```
