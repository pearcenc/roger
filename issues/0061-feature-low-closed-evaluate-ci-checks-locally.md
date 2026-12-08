# 0061 — Evaluate potential CI checks locally

**Found:** Review of Roger’s quality and security checks
**Affects:** Local engineering workflow and test tooling

## What happens

Roger has maintained Go, Swift, Nix, and documentation checks. The proposed
checks have no recorded local baseline for findings, runtime, or usefulness.
See the [testing guide](../docs/testing/README.md) for current coverage.

## Why it matters

A local baseline shows which checks catch actionable issues and which mainly
add setup, runtime, or noise.

## What would close this

- Complete or record a specific limitation for each local trial in #0062
  through #0071. Run on a developer workstation against a recorded revision
  using synthetic fixtures. Keep workflow files, CI and build servers, merge
  settings, and live deployment state out of the trials.
- For each trial, record the revision, platform, tool version, scope, elapsed
  time, result, actionable findings, and meaningful exclusions or false
  positives. Distinguish clean runs, failures, partial runs, and unrun checks.
  Keep raw output under ignored `build/` and retain only a short sanitized
  baseline in the issue outcome.
- Use each check’s signal and cost to recommend whether to consider it for CI,
  keep it as an optional local check, or drop it.
  Any CI rollout is a separate decision.

## Outcome

Measured the clean checkout of `5d9d874135b72aa3ffa511a2d40889336900fd4f` on
Apple silicon, macOS 27.0.1. Times are local wall-clock measurements and
exclude tool acquisition. Raw logs and generated artifacts are under ignored
`build/feature61-local/`. CI adoption is an operator decision.

| Trial | Local result | Recommendation |
| --- | --- | --- |
| [Workflow and shell lint](0062-story-low-closed-lint-workflows-and-shell.md) | Both workflows passed. ShellCheck flagged 24 diagnostics. | Add Actionlint now. Add ShellCheck after triage. |
| [Secret scan](0063-story-low-closed-scan-for-secrets.md) | 40 synthetic fixture matches, zero actionable in the measured scope. The deleted synthetic credential was detected in history. | Add Gitleaks for PR ranges after tuning exact fixture exceptions. |
| [Go fuzzing](0064-story-low-closed-run-go-fuzz-targets.md) | Six targets passed twice, about 2.23M and 2.45M executions in 40s and 34s. | Optional scheduled or local run. |
| [Go vulnerability scan](0065-story-low-closed-rerun-go-vulnerability-scan.md) | Zero reachable findings, one module-level advisory, about 2s. | Retain the existing CI check. Consider a scheduled rerun for advisory drift. |
| [PAM sanitizers](0066-story-low-closed-sanitize-pam-tests.md) | Both standalone tests passed under ASan and UBSan in 1.14s. | Add to the existing macOS check. |
| [Dependency review](0067-story-low-closed-review-dependency-changes-locally.md) | Inventory and history diff worked. License and advisory coverage was partial. | Optional review when dependency pins change. |
| [Swift formatting](0068-story-low-closed-lint-swift-format.md) | 17,694 default diagnostics, 10,559 with four-space indentation. | Defer whole-tree enforcement. Try selected rules or changed lines first. |
| [CodeQL](0069-story-low-closed-evaluate-local-codeql.md) | Unrun. GitHub confirmed Code Security is disabled for this private repository. | Defer until entitlement can be established. |
| [Go coverage](0070-story-low-closed-measure-go-coverage.md) | Race tests passed. 64.5% package-local and 68.1% cross-package statement coverage. | Publish an advisory report. |
| [Swift coverage](0071-story-low-closed-measure-swift-coverage.md) | 154 host tests passed. Only three app files had host coverage mappings. | Publish advisory library coverage. |
