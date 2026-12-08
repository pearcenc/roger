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

## Outcome

Swift toolchain swift-format 6.4.4 linted 104 tracked Swift files in strict
lint-only mode in 2.41s. It failed with 17,694 diagnostics. Sources had
12,245, tests 5,053, and the manifest and scripts 396. The dominant rules were
indentation (11,940), semicolons (2,692) and line length (2,087). Four-space
indentation still yielded 10,559 diagnostics in 1.09s. Existing style accounts
for most of the baseline. Defer whole-tree enforcement. Try selected rules or
changed-line reporting before adopting a gate.
