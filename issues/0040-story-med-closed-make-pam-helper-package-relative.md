# 0040 — Make PAM helper discovery package-relative

**Found:** Operator review of the fixed PAM helper path while designing portable Homebrew and Nix packaging
**Affects:** native PAM module, `roger-pam` helper and proof entry points, PAM build and installation guidance, sudo design and tests
**Depends on:** #0039

## What happens

`pam_roger.so` compiles in `/private/etc/roger-pam/bin/roger-pam`, rejects any
other helper location and validates that fixed directory chain. The Go PAM
implementation separately fixes the proof-helper location under the same
prefix. This couples Roger's executable trust contract to one installation
layout even when a package manager can keep the module and helper together in
another root-controlled, immutable or versioned location.

The fixed path is one sufficient way to prevent an unprivileged user from
substituting root-executed code, but it is not the required security property.
The required property is that PAM selects the compatible Roger helper from a
path whose complete chain cannot be redirected or modified by the invoking
user.

## Why it matters

Traditional installers, a future Homebrew distribution and Nix use different
package roots. Requiring every installer to copy executable code into one
special prefix adds privileged mutable state, complicates atomic upgrades and
rollbacks, and can leave a new PAM module paired with an old helper. Relaxing
the rule without an equivalent validation contract would instead let a local
user substitute code that sudo executes as root.

## What would close this

- Define a self-contained macOS PAM bundle layout that co-locates
  `pam_roger.so` and `roger-pam`. Permit a traditional root-owned installation
  prefix and an immutable versioned package prefix without changing PAM
  protocol behavior. Keep the iPhone app, broker and public requester CLI out
  of this privileged bundle.
- Have the module find its own loaded image path and derive the supervisor as a
  fixed relative sibling. Do not search `PATH`, accept an environment-selected
  executable or invoke a shell. Resolve exactly one absolute candidate before
  spawning it with the existing minimal environment and descriptor policy.
- Validate every component of the selected path according to the documented
  threat model. Directories must be root-owned and not writable by group or
  other; the helper must be a root-owned regular file without group/other write
  or set-ID bits. Define and test the symlink policy explicitly. If symlinks are
  accepted, validate the resolved chain and prevent an unprivileged replacement
  race; if they remain forbidden, reject one at every component rather than
  relying on the final file alone.
- Couple module and helper compatibility with a checked protocol/build version,
  digest, signing requirement or an equivalently fail-closed mechanism. A
  partial manual upgrade must fail authentication rather than execute a
  mismatched helper. Preserve absolute-path execution after validation.
- Remove the separate hard-coded proof-helper executable location. Derive the
  proof entry point from the running helper's validated package location or
  define another packaging-neutral, root-controlled binding. Configuration,
  identity and runtime-state paths may remain separately fixed or configurable;
  document why they do not select privileged executable code.
- Specify installation behavior for non-Nix packages. A user-writable Homebrew
  Cellar must not become a root execution source; a formula, cask or signed
  installer may distribute the artifacts but must stage the PAM bundle in a
  root-controlled location before enabling it. Installation and upgrade must
  remain explicit operator actions and must not silently route sudo through
  Roger.
- Add native tests for module-relative discovery, traditional and immutable
  package layouts, ownership and mode failures, intermediate symlinks,
  incompatible helpers, substitution attempts and upgrade/rollback mismatch.
  Keep the existing PAM ABI/load probe and process sanitation checks.
- Update the sudo design, command reference, build scripts and recovery/removal
  guidance with the new executable identity invariant and installation layout.
  Preserve the independent administrator path and the rule that source changes
  do not authorize live PAM or sudo activation.

## Outcome

The native module verifies a root-controlled sibling helper against its embedded
SHA-256 digest before spawning it. The same helper provides the worker, callback
and zero-argument proof entry points. Native tests cover the path policy and
matching and mismatched bundles. The pinned-host activation checks remain in #0039.
