{ pkgs }:

let
  inherit (pkgs) lib;
  inherit (lib) fileset;

  version = lib.removeSuffix "\n" (builtins.readFile ../internal/version/VERSION);
  vendorHash = lib.removeSuffix "\n" (builtins.readFile ./go-modules.sri);
  toolchainLine =
    lib.findFirst (lib.hasPrefix "toolchain go") (throw "Roger requires a pinned Go toolchain")
      (lib.splitString "\n" (builtins.readFile ../go.mod));
  requiredGo = lib.removePrefix "toolchain go" toolchainLine;
  go = pkgs.go_1_27;
  buildGoModule =
    assert lib.assertMsg (lib.versionAtLeast go.version requiredGo)
      "Roger requires Go ${requiredGo} or newer from the Go 1.27 series";
    pkgs.buildGoModule.override { inherit go; };

  goFiles = fileset.unions [
    ../cmd
    ../internal
    ../fixtures
    ../go.mod
    ../go.sum
  ];
  mkGoPackage =
    {
      pname,
      description,
      ...
    }@args:
    buildGoModule (
      removeAttrs args [ "description" ]
      // {
        inherit version vendorHash;
        src =
          args.src or (fileset.toSource {
            root = ../.;
            fileset = goFiles;
          });
        subPackages = [ "cmd/${pname}" ];
        env = {
          CGO_ENABLED = "0";
          GOTOOLCHAIN = "local";
        };
        meta = {
          inherit description;
        }
        // (args.meta or { });
      }
    );
in
{
  roger = mkGoPackage {
    pname = "roger";
    description = "Requester CLI for Roger approvals";
    postInstall = ''
      for skill in roger-ssh roger-sudo roger-secrets; do
        install -Dm444 ${../integrations/claude}/$skill/SKILL.md "$out/share/roger/skills/claude/$skill/SKILL.md"
        install -Dm444 ${../integrations/codex}/$skill/SKILL.md "$out/share/roger/skills/codex/$skill/SKILL.md"
      done
    '';
  };

  roger-broker = mkGoPackage {
    pname = "roger-broker";
    description = "Broker for Roger approvals";
  };
}
// lib.optionalAttrs pkgs.stdenv.hostPlatform.isDarwin {
  roger-pam = mkGoPackage {
    pname = "roger-pam";
    description = "Native macOS PAM module and helper for Roger sudo authentication";
    src = fileset.toSource {
      root = ../.;
      fileset = fileset.unions [
        goFiles
        ../pam
        ../scripts/build-pam-module.sh
      ];
    };
    # Hash the installed helper after fixup so stripping cannot invalidate the bundle.
    postFixup = ''
      bundle="$out/libexec/roger"
      mkdir -p "$bundle"
      mv "$out/bin/roger-pam" "$bundle/roger-pam"
      rmdir "$out/bin"
      # The packaged SDK strips PAM. Recover Apple's headers and linker stub so
      # PAM calls bind to the host library that supplied the PAM handle.
      mkdir -p pam-sdk
      ln -s ${pkgs.apple-sdk.src}/usr/include/security pam-sdk/security
      ROGER_PAM_LINK=${pkgs.apple-sdk.src}/usr/lib/libpam.tbd \
        bash scripts/build-pam-module.sh "$bundle" "$CC" -isystem "$PWD/pam-sdk"
    '';
    doInstallCheck = true;
    installCheckPhase = ''
      runHook preInstallCheck
      bundle="$out/libexec/roger"
      "$CC" -std=c17 -Wall -Wextra -Werror -o probe pam/probe.c pam/bundle.c
      ./probe "$bundle/pam_roger.so" "$bundle/roger-pam"
      "$CC" -std=c17 -Wall -Wextra -Werror -o bundle-test pam/bundle_test.c pam/bundle.c
      mkdir bundle-fixtures
      ./bundle-test "$PWD/bundle-fixtures"
      runHook postInstallCheck
    '';
    meta.platforms = lib.platforms.darwin;
  };
}
