# 0060 — Include license notices with distributed binaries

**Found:** Dependency review for Roger's MIT license
**Affects:** iPhone bundles, Go binaries and Nix packages

## What happens

The iPhone build bundles the 1Password SDK core's MIT license. It omits
WasmKit's MIT license and upstream notices, which include Apache-2.0
attributions. The Go build and Nix packages do not collect notices for
linked dependencies such as Cobra and the SQLite driver.

## Why it matters

Redistributed binaries need to carry the applicable license texts and notices
for the components they contain.

## What would close this

- Identify the license texts and attribution notices for the code included in
  each distributed artifact, including vendored and statically linked code.
- Include those files and Roger's MIT license with each redistributed
  artifact. Check the packaged output for the expected notices.
