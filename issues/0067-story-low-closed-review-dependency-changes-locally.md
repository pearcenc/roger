# 0067 — Evaluate local dependency review

**Found:** Review of potential Roger CI checks\
**Affects:** Go modules, SwiftPM pins, Nix inputs, and the vendored 1Password core\
**Depends on:** #0061

## What happens

GitHub Dependency Review is a hosted check. The existing local Go scan and vendored SDK digest verification answer different questions from reviewing an added or changed dependency.

## What would close this

- Select a local tool or reproducible inventory-and-diff procedure. Inventory the pinned dependencies and compare a representative historical dependency change using local Git revisions. Check advisory and license coverage, including unknowns and unsupported inputs.
- Record what the local review detects and where manual checks remain necessary. Refer binary notice packaging to #0060.
- Record the baseline and recommendation using the local trial criteria in #0061.

## Outcome

A Git/Python 3.15.2 inventory and comparison (0.38s) covered 22 explicit Go pins,
three SwiftPM pins, one Nix input and the vendored Wasm digest. At
`31c7af9^..31c7af9` it found Cobra, pflag and mousetrap additions. At
`8ea87ee^..8ea87ee` it found nixpkgs added. Go license-file heuristics
classified 40 of 48 selected modules, leaving eight unknown. SwiftPM cached
licenses showed WasmKit MIT and Apache 2.0 for the two Swift dependencies.
The vendored core carries an MIT license. The Go advisory check covered the
local application graph. OSV returned no indexed matches for the three Swift
commit queries and the upstream SDK release (0.39s). Swift indexing may be
incomplete, and a Go SDK advisory lookup establishes no Wasm-binary coverage.
Nix package closure advisories and licenses require separate review. Keep the
diff procedure optional for pin changes. Binary notices remain under #0060.
