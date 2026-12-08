# 0069 — Evaluate local CodeQL analysis

**Found:** Review of potential Roger CI checks\
**Affects:** Go and Swift application sources\
**Depends on:** #0061

## What happens

Go vet and Staticcheck already run in the Go suite. The potential additional findings from CodeQL have no local baseline.

## What would close this

- Check whether the installed tools and applicable CodeQL license permit local analysis. Where available, create and analyze Go and Swift databases locally with supported queries and the project toolchains.
- Record extraction coverage, setup and runtime cost, actionable findings, and overlap with existing checks. Record unavailable languages or tooling as untested.
- Record the baseline and recommendation using the local trial criteria in #0061.
