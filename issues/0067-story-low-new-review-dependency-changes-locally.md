# 0067 — Evaluate local dependency review

**Found:** Review of potential Roger CI checks\
**Affects:** Go modules, SwiftPM pins, Nix inputs, and the vendored 1Password core\
**Depends on:** #0061

## What happens

GitHub Dependency Review is a hosted check. The existing local Go scan and vendored SDK digest verification answer different questions from reviewing an added or changed dependency.

## What would close this

- Select a local tool or reproducible inventory-and-diff procedure. Inventory the pinned dependencies and compare a representative historical dependency change using local Git revisions. Check advisory and license coverage, including unknowns and unsupported inputs.
- Record what the local review detects and where manual checks remain necessary. Refer binary notice packaging to #0060.
- Record the baseline and recommendation using the local trial criteria in #0061.
