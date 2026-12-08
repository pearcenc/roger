# 0057 — Remove the Grey Windows smoke check

**Found:** Operator review of CI before potential publication
**Affects:** Native builds workflow and actionlint configuration

## What happens

The native workflow runs a Grey job that reports the Windows guest version.
The check no longer serves a purpose for Roger.

## What would close this

Remove the Windows smoke job and its custom runner label configuration.
Keep the Go, Swift and Nix jobs in the native workflow.

## Outcome

Removed the smoke job from the [native workflow](../.github/workflows/native-build.yml)
and deleted the actionlint configuration that declared its runner label.
