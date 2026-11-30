# 0041 — Publish Roger Nix flake packages

**Found:** Operator request to consume Roger from `dot-nix-darwin` like `cc_session_mon`
**Affects:** repository flake and lock file, Go and Darwin PAM packaging, CI, build documentation and downstream flake interface
**Depends on:** #0040

## What happens

Roger has maintained Go, Swift and native PAM build entry points but exposes no
Nix flake packages. A downstream flake must package a pinned source revision
itself or use locally installed binaries. That duplicates Roger's build
contract and cannot express the macOS-only PAM artifacts without also inheriting
the current fixed helper-path assumption.

The signed and provisioned iPhone app has a different build and release model:
it requires Xcode's iPhone SDK, operator signing inputs and optional device
installation. It must not be pulled into a Nix package evaluation or build.

## Why it matters

A first-party flake gives consumers reproducible named outputs for the requester,
broker and PAM artifacts, keeps the Go version and dependency hash with the
source, and lets `dot-nix-darwin` import the requester package directly. Keeping
the phone app and live authentication configuration outside those outputs
preserves the existing signing and activation boundaries.

## What would close this

- Add a locked Nix flake supporting `aarch64-darwin`, `x86_64-darwin`,
  `aarch64-linux` and `x86_64-linux`. Let downstream consumers make Roger's
  `nixpkgs` input follow their own compatible input without adding development
  dependencies to ordinary package evaluation.
- Export `packages.<system>.roger` for the requester CLI and make it
  `packages.<system>.default`. Export a separate portable
  `packages.<system>.roger-broker`; do not install the broker merely because a
  requester consumes the default package. Add matching `apps` outputs where
  they improve `nix run` without changing CLI behavior.
- Use the Go toolchain required by `go.mod`, `CGO_ENABLED=0`, the release version
  from `internal/version/VERSION` and a committed reproducible module/vendor
  hash. Include all tracked source, embedded migration/version files and
  synthetic fixtures required by package checks while excluding local build,
  signing, device and credential state.
- On Darwin only, export `packages.<system>.roger-pam` containing the native PAM
  module and Go helper in the package-relative layout established by #0040.
  Compile the native module with the Nix Darwin toolchain rather than depending
  on the operator's selected Xcode. Do not expose or evaluate this output on
  Linux.
- Do not build, sign, package or install the iPhone application from any Nix
  output. Keep `build.sh`, provisioning profiles, Apple identities, APNs
  entitlements and physical-device installation under the existing explicit
  Swift release workflow.
- Keep package production separate from host activation. No package or default
  module may enroll identities, create service accounts, write PAM/sudo/sshd
  policy, copy secrets, start the broker or change a running machine. If Roger
  later exports a nix-darwin or NixOS service module, make it opt-in and retain
  the recovery and ownership requirements of the enduring designs.
- Add Nix CI that checks flake formatting/evaluation and builds the portable
  requester and broker on Linux plus the Darwin packages, including
  `roger-pam`, on the trusted macOS runner. Keep the existing Go and Swift CI
  entry points authoritative for their broader race, fault, interoperability
  and unsigned-phone-build coverage.
- Document `nix build`, named package builds and a downstream input such as
  `github:pearcenc/roger`, including consumption through
  `roger.packages.${system}.default`. Verify a clean downstream flake can follow
  its `nixpkgs`, evaluate Roger and build the intended output without the iPhone
  SDK or signing inputs.

### Proposed package shape

The internal Nix file split may change during implementation, but the flake
should provide a consumer surface equivalent to this outline:

```nix
{
  description = "Roger approval broker and requester";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";

  outputs = { self, nixpkgs }:
    let
      systems = [
        "aarch64-darwin"
        "x86_64-darwin"
        "aarch64-linux"
        "x86_64-linux"
      ];
      forAllSystems = nixpkgs.lib.genAttrs systems;
    in
    {
      packages = forAllSystems (system:
        let
          pkgs = import nixpkgs { inherit system; };
          packages = import ./nix/packages.nix { inherit pkgs; };
        in
        {
          default = packages.roger;
          inherit (packages) roger roger-broker;
        }
        // pkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isDarwin {
          inherit (packages) roger-pam;
        });

      apps = forAllSystems (system: {
        default = {
          type = "app";
          program = "${self.packages.${system}.roger}/bin/roger";
        };
        roger-broker = {
          type = "app";
          program = "${self.packages.${system}.roger-broker}/bin/roger-broker";
        };
      });

      formatter = forAllSystems (system:
        nixpkgs.legacyPackages.${system}.nixfmt-rfc-style);
    };
}
```

Keep the default output small: it contains the requester only. The broker and
PAM bundle remain named opt-in outputs. An overlay may also expose these
packages, but downstream flakes must not need the overlay merely to consume a
package.

### Proposed Go package function

Share the source and dependency hash while keeping the requester and broker in
separate derivations. An implementation in `nix/packages.nix` can follow this
shape:

```nix
{ pkgs }:

let
  inherit (pkgs) lib;
  version = lib.removeSuffix "\n"
    (builtins.readFile ../internal/version/VERSION);
  vendorHash = lib.removeSuffix "\n"
    (builtins.readFile ./go-modules.sri);

  goSource = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../cmd
      ../internal
      ../fixtures
      ../go.mod
      ../go.sum
    ];
  };

  buildGoModule = pkgs.buildGoModule.override {
    go = pkgs.go_1_27;
  };

  mkGoPackage = { pname, subPackage }:
    buildGoModule {
      inherit pname version vendorHash;
      src = goSource;
      subPackages = [ subPackage ];
      env.CGO_ENABLED = 0;
    };

  roger = mkGoPackage {
    pname = "roger";
    subPackage = "cmd/roger";
  };

  roger-broker = mkGoPackage {
    pname = "roger-broker";
    subPackage = "cmd/roger-broker";
  };
in
{
  inherit roger roger-broker;
  roger-pam = pkgs.callPackage ./roger-pam.nix {
    inherit buildGoModule version vendorHash;
  };
}
```

Use the Go 1.27 package available in the selected `nixpkgs` revision, updating
the attribute name when Nixpkgs changes its versioned Go aliases. Do not silently
fall back to a toolchain older than the `go` and `toolchain` directives. The
committed `nix/go-modules.sri` is analogous to `cc_session_mon`'s dependency
hash file and must change with `go.mod` or `go.sum` when the vendor hash changes.

The filtered source includes `fixtures/` because Roger's Go tests read synthetic
vectors at run time. Keeping all of `internal/` includes the embedded
`internal/version/VERSION` and broker migrations. Expand the source set only
when a maintained build or check proves another tracked input is required.

### Proposed Darwin PAM package

`nix/roger-pam.nix` should use the same Go source and dependency hash, add
`pam/pam_roger.c`, and produce the package-relative bundle defined by #0040:

```text
$out/libexec/roger/pam_roger.so
$out/libexec/roger/roger-pam
```

The derivation can build the helper with `CGO_ENABLED=0`, then compile the native
module in `postInstall` with the Darwin stdenv compiler rather than `xcrun`:

```nix
buildGoModule {
  pname = "roger-pam";
  inherit version vendorHash;
  src = pamSource;
  subPackages = [ "cmd/roger-pam" ];
  env.CGO_ENABLED = 0;

  postInstall = ''
    mkdir -p "$out/libexec/roger"
    mv "$out/bin/roger-pam" "$out/libexec/roger/roger-pam"
    "$CC" -std=c17 -Wall -Wextra -Werror -bundle -lpam \
      -Wl,-exported_symbol,_pam_sm_authenticate \
      -Wl,-exported_symbol,_pam_sm_setcred \
      -o "$out/libexec/roger/pam_roger.so" pam/pam_roger.c
  '';
}
```

Assert the Darwin platform at evaluation time and set Darwin-only package
metadata. Package checks must load the built module and verify both PAM entry
points, but building this output must not copy it into `/Library`, `/etc` or
`/private/etc` and must not edit a PAM service.

### Downstream and CI examples

The intended downstream interface is:

```nix
inputs.roger = {
  url = "github:pearcenc/roger";
  inputs.nixpkgs.follows = "nixpkgs";
};

# In the consuming system module:
environment.systemPackages = [
  flakes.roger.packages.${system}.default
];
```

Exercise at least these commands in the appropriate CI matrix jobs:

```sh
nix flake check
nix build .#packages.x86_64-linux.roger
nix build .#packages.x86_64-linux.roger-broker
nix build .#packages.aarch64-darwin.roger
nix build .#packages.aarch64-darwin.roger-broker
nix build .#packages.aarch64-darwin.roger-pam
```

The macOS job must confirm that evaluating the Linux package set does not expose
`roger-pam`, and the Linux job must not fetch or require SwiftPM, Xcode, an iOS
SDK, signing configuration, `third_party/onepassword/core.wasm` or the phone app
sources.

## Outcome

The locked flake exposes the standalone requester and broker on four systems
and the PAM bundle on Darwin. All four package sets evaluated, the portable
packages built on both Linux architectures, and the Apple silicon builds
passed the PAM load check and the downstream flake build.
