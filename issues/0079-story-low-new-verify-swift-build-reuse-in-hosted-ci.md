# 0079 — Verify Swift build reuse on hosted macOS CI

**Found:** Timing review of hosted CI for PR #38
**Affects:** `.github/workflows/ci.yml`, `scripts/ci-swift.sh`, `fixtures/generate.py`

## What happens

The macOS job for PR #38 spent 85 seconds in the standalone debug build
and 92 seconds in three Swift fixture invocations. The new CI invocation
builds the macOS tests once and reuses that build for the Swift fixtures.
On one local Apple silicon comparison with fresh checkout build directories,
the full coverage-enabled script took 144 seconds, down from 176 seconds,
with identical coverage. The hosted workflow runs the Swift tests, the iPhone
release build, and the synthetic signing tests on separate runners. Linux
checks the Go fixture producers and macOS checks the Swift producers.
In a local run of the split jobs from fresh checkouts, the iPhone build was
the longest leg at 109 seconds. The Swift job passed with Go unavailable.

## Why it matters

The macOS job is the slowest required CI job. Build reuse can shorten the
wait for pull requests while preserving the coverage gate, fixture checks
and unsigned iPhone release build.

## What would close this

- Verify the combined macOS check requires the Swift tests, unsigned iPhone
  build, and signing and repository tests to pass. Verify the coverage gate
  and both platforms' fixture comparisons pass.
- Compare elapsed time from workflow start to the combined macOS check
  against recent runs with the same macOS runner image and Swift version.
  Confirm the Swift fixture invocations reuse the existing test build.
