# 0070 — Measure Go test coverage locally

**Found:** Review of potential Roger CI checks\
**Affects:** Go broker, requester, and shared packages\
**Depends on:** #0061

## What happens

The regular Go race suite and fault-tagged suite run without coverage reports.

## What would close this

- Collect first-party package coverage from the regular race suite. If collecting fault-tagged coverage, report it separately. Identify packages omitted on the local target and record uncovered lines or paths around approval expiry, identity binding, or sealed-result validation.
- Assess whether coverage reporting or a changed-lines check would guide useful regression tests.
- Record the baseline and recommendation using the local trial criteria in #0061.

## Outcome

Go 1.27.4. The shuffled race suite passed with coverage after a retry with
loopback access. Package-local coverage took 14.11s and was 64.5% of statements
overall, 78.2% broker, 61.5% requester CLI and 83.8% sealed. Cross-package
coverage passed in 13.69s at 68.1% overall. Across both runs the main expiry,
identity and sealed-result paths were exercised. Cross-package gaps include
SQLite expiry query/scan failures, malformed enrolled public-key handling
and the invalid intent setup return in sealed-result opening. Darwin omitted
the non-Darwin sudo stub. Fault-tagged cases and the opt-in real OpenSSH
test were outside scope. Publish coverage as advisory output to guide targeted
regression tests. Defer thresholds and changed-lines gating.
