# 0074 — Enable GitHub Dependency Review

**Found:** Public repository security setup\
**Affects:** Pull request dependency changes

## What happens

The Go suite scans the application and its dependencies. Pull requests need a
visible check for newly introduced vulnerabilities in dependencies recognized
by GitHub's dependency graph.

## What would close this

- Enable the dependency graph and run GitHub Dependency Review in pull request CI.

## Outcome

Enabled the dependency graph and added a SHA-pinned Dependency Review action
to pull request CI. The check uses read-only permissions and reports
vulnerabilities for dependency changes recognized by GitHub.
