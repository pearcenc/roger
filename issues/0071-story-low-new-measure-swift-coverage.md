# 0071 — Measure Swift test coverage locally

**Found:** Review of potential Roger CI checks\
**Affects:** RogerCore, OnePasswordCore, AWSAuth, and the app target\
**Depends on:** #0061

## What happens

Swift host tests run without coverage reports. The unsigned iPhone build is a compile check.

## What would close this

- Generate first-party target and file coverage with SwiftPM on macOS. Identify gaps around approval decisions, vault authorization, and SDK failure handling. Describe platform-specific code and hardware behavior the host run cannot measure.
- Assess whether coverage reporting or a changed-lines check would guide useful regression tests.
- Record the baseline and recommendation using the local trial criteria in #0061.
