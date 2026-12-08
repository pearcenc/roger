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

## Outcome

Actionlint 1.7.12 passed both workflow files in 0.04s with a trial-only
runner-label config and its ShellCheck integration enabled. ShellCheck 0.12.0
reported 24 diagnostics across three of 19 tracked shell scripts in 0.37s.
Review the generated Nix inputs (`SC2154`, `SC1091`), intentional literal
expansion in the interop sshd config (`SC2016`), and dynamic export and local
signing config (`SC2163`, `SC1091`, `SC2153`) for narrow annotations. Clean up
the empty-assignment spelling (`SC1007`) and review apparently unused variables
(`SC2034`), filename handling (`SC2012`) and the combined guard (`SC2015`).
The trial did not source local signing inputs or generated activation inputs.
Add Actionlint and baseline ShellCheck before enforcing it.
