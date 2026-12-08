# 0072 — Add hosted CI quality checks

**Found:** Operator decision after the feature #0061 local trials\
**Affects:** GitHub Actions workflow and maintainers' test commands\
**Depends on:** #0061

## What happens

The hosted build and test workflow lacks workflow security auditing,
ShellCheck, Swift formatting, coverage gates and PAM sanitizers.

## What would close this

- Run zizmor, ShellCheck, Swift formatting, Go and Swift coverage, and PAM
  sanitizers on GitHub-hosted runners for pull requests and pushes to `main`.
- Enforce a 70% aggregate threshold each for Go statement and Swift line coverage.

## Outcome

Added zizmor and ShellCheck on Ubuntu and Swift formatting and PAM sanitizers on
macOS. Both hosted language jobs collect and gate coverage. The
[testing guide](../docs/testing/README.md#automated-checks) describes their
coverage scope and local commands. The first successful hosted run reported
74.76% Go coverage and 85.63% Swift coverage. Workflow audit, ShellCheck, Swift
formatting, PAM sanitizers, and the combined coverage result have individual
PR check entries. The CI check summary lists all six outcomes in one place.
