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

## Outcome

Swift 6.4.2 and Apple LLVM 21.0.0. The macOS host suite passed 154 tests in
18.13s with normal SwiftPM sandbox and key permissions. SwiftPM's exported
JSON covered only one test binary on this toolchain. Exporting LLVM coverage
from all four test binaries took 0.07s and gave first-party line coverage of
94.1% RogerCore, 85.7% OnePasswordCore, 66.4% AWSAuth and 93.3% for the three
instrumented app files. The app has 24 tracked Swift source files. Gaps include
approval ledger error branches, hardware-backed vault authorization, and some
SDK failure paths such as generic runtime error classification. The host
only exercises software authorization callbacks. iOS UI, biometrics, Keychain
and Secure Enclave behavior require device validation. Consider advisory host
library coverage, with app/device coverage outside the denominator.
