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

## Outcome

Unrun for both Go and Swift. CodeQL was absent from PATH. GitHub CLI 2.106.0 metadata
confirmed the repository is private and organization-owned (0.54s), and the
read-only setup endpoint confirmed Code Security is disabled (0.45s).
[GitHub's CodeQL CLI eligibility documentation](https://docs.github.com/en/code-security/concepts/code-scanning/codeql/codeql-cli)
requires the entitlement for private organization repositories. Go and Swift
extraction, query runtime, findings and overlap with existing checks are
unmeasured. Defer evaluation until eligibility is established.
