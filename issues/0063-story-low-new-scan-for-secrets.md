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
