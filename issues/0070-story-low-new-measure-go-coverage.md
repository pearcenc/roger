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
