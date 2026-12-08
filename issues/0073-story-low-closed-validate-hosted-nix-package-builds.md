# 0073 — Validate hosted Nix package builds

**Found:** Review of the self-hosted native workflow\
**Affects:** Linux and macOS package checks

## What happens

The native workflow duplicates the hosted Go and Swift suites and relies on
self-hosted runners with Nix preinstalled for packaging.

## What would close this

- Run the maintained Nix suite on GitHub-hosted Linux x64 and macOS ARM64,
  including the packaged PAM smoke checks on macOS.
- Exercise both hosted jobs from a trial branch and keep manual branch dispatch available.
- Keep packaging on pushes to `main` and run the Go and Swift suites in the
  hosted build and protocol workflow.

## Outcome

Both GitHub-hosted package jobs passed at `0170938` using the checksum-verified
Nix 2.36.0 installer and the existing package suite. Linux x64 took 3m 09s and
macOS ARM64 took 2m 35s, including the packaged PAM checks. A temporary push
trigger started the run because the API credential lacked permission to
dispatch it. Manual dispatch remains configured. The trial trigger was removed.
[Hosted trial](https://github.com/pearcenc/roger/actions/runs/48127219206)
