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
