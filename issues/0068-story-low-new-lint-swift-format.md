# 0068 — Evaluate Swift formatting checks

**Found:** Review of potential Roger CI checks\
**Affects:** First-party Swift sources and tests\
**Depends on:** #0061

## What happens

The Swift suite compiles and tests Roger. It does not check formatting.

## What would close this

- Use the installed Swift toolchain formatter in lint-only mode on first-party Swift files. Record the tool version and findings by rule and source area.
- Assess whether a whole-tree check, a narrower rule set, or changed-file reporting would provide useful feedback with manageable churn.
- Record the baseline and recommendation using the local trial criteria in #0061.
