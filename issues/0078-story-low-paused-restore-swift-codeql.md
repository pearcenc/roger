# 0078 — Restore Swift CodeQL analysis

**Found:** [Timed-out CodeQL run on main](https://github.com/pearcenc/roger/actions/runs/48287510262/job/148246033856)\
**Affects:** Swift code scanning

## What happens

Swift autobuild crashed on Apple Silicon. The traced unsigned iPhone release
build succeeded on Intel in 27 minutes 52 seconds, and GitHub cancelled analysis
at the 30-minute job limit. Swift scanning is paused pending a reliable runner
configuration. Related upstream reports cover [iOS builds on Apple Silicon](https://github.com/github/codeql-action/issues/2347)
and [slow Swift scans](https://github.com/github/codeql-action/issues/3870).

## What would close this

- A hosted Swift CodeQL run on a supported runner and toolchain completes
  within its job budget and reports `Sources/Roger/RogerApp.swift` in the
  analyzed database.
