# 0063 — Evaluate secret scanning

**Found:** Review of potential Roger CI checks\
**Affects:** Tracked files and Git commit ranges\
**Depends on:** #0061

## What happens

Roger uses synthetic fixtures and excludes local deployment material from Git. There is no maintained automated secret scan.

## What would close this

- Run the Gitleaks CLI with redaction on tracked content and on a representative Git commit range. Use an isolated synthetic history to verify detection when a fake secret is added and then removed in a later commit.
- Record actionable and false-positive counts. Describe any fixture allowlist narrowly. Keep matching values and raw reports out of the tracker.
- Record the baseline and recommendation using the local trial criteria in #0061.

## Outcome

Gitleaks 8.30.1 with full redaction flagged 40 `generic-api-key` matches
in the archived tracked tree (0.31s). All were public synthetic vectors or
test literals. Zero actionable findings. The 20-commit range
`cea41c1..5d9d874` was clean (0.24s). An isolated synthetic history detected
one fake PAT after deletion (0.22s), while the synthetic tip was clean (0.21s).
Scope was tracked content and the sampled patches, with default archive depth
and no analysis of the Wasm binary's internals. Consider PR-range scanning
with exceptions restricted to exact known fixture matches in their specific
files. Keep new findings visible in those files.
