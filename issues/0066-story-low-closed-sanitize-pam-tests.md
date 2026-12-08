# 0066 — Evaluate sanitizers for the PAM C tests

**Found:** Review of potential Roger CI checks\
**Affects:** macOS PAM bundle and standalone C tests\
**Depends on:** #0061

## What happens

The native Nix check exercises PAM bundle behavior. It does not run the standalone C tests under Clang sanitizers.

## What would close this

- Build and run the existing standalone tests with AddressSanitizer and UndefinedBehaviorSanitizer on macOS using synthetic fixtures. Leave the system PAM configuration and the installed sudo path untouched.
- Record which tests ran, any sanitizer diagnostics, and any behavior the standalone tests cannot exercise.
- Record the baseline and recommendation using the local trial criteria in #0061.

## Outcome

Apple Clang 21.0.0 built and ran `bundle_test.c` and `wait_test.c` with
AddressSanitizer and UndefinedBehaviorSanitizer in 1.14s total. Both passed
with no sanitizer diagnostics. The tests exercise bundle verification and
child-wait behavior on synthetic inputs. Installed PAM, sudo, the Go callback
and real authentication were outside this trial. Consider adding the two
standalone tests to the macOS check.
