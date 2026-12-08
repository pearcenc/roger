# 0073 — Validate hosted Nix package builds

**Found:** Review of the self-hosted native workflow\
**Affects:** Linux and macOS package checks

## What happens

The native workflow duplicates the hosted Go and Swift suites and relies on
self-hosted runners with Nix preinstalled for packaging.

## What would close this

- Run the maintained Nix suite on GitHub-hosted Linux x64 and macOS ARM64,
  including the packaged PAM smoke checks on macOS.
- Verify that manual dispatch on a branch runs both hosted jobs.
- Keep packaging on pushes to `main` and run the Go and Swift suites in the
  hosted build and protocol workflow.
