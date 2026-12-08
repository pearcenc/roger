# 0062 — Evaluate workflow and shell linting

**Found:** Review of potential Roger CI checks\
**Affects:** GitHub Actions YAML and checked-in shell scripts\
**Depends on:** #0061

## What happens

Current workflows run tests and builds. No maintained job lints the workflow definitions or the standalone shell scripts.

## What would close this

- Run `actionlint` against both workflow files with local runner labels configured for the trial. Run ShellCheck on tracked shell scripts, including build, signing, and installer scripts.
- Record findings by tool and rule, including legitimate quoting or portability fixes and intentional constructs that would need narrow exclusions.
- Record the baseline and recommendation using the local trial criteria in #0061.
