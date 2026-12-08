# 0075 — Validate CodeQL analysis of the Swift app

**Found:** GitHub CodeQL default setup after the repository became public\
**Affects:** Swift code scanning

## What happens

CodeQL default setup scans Go, C/C++, Python and GitHub Actions. The initial
Swift job exited 139 during autobuild on its hosted macOS runner, and GitHub
excluded Swift from the active configuration.
[Initial CodeQL run](https://github.com/pearcenc/roger/actions/runs/48170306693)

## What would close this

- Run CodeQL against a supported unsigned build of the Swift package and
  iPhone target, then verify the reported first-party analysis coverage.
- Keep the existing CodeQL scans active while evaluating an alternative build
  configuration.

## Outcome

The hosted Intel macOS job traced the unsigned arm64 iPhoneOS build, completed
Swift analysis, and verified that its database contained `RogerApp.swift`.
Default setup continued scanning the other languages during validation.
[Hosted validation run](https://github.com/pearcenc/roger/actions/runs/48171883594)
