{
  description = "Roger approval broker, requester, and macOS PAM bundle";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "aarch64-darwin"
        "aarch64-linux"
        "x86_64-linux"
      ];
      forAllSystems = nixpkgs.lib.genAttrs systems;
    in
    {
      packages = forAllSystems (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          packages = import ./nix/packages.nix { inherit pkgs; };
        in
        packages // { default = packages.roger; }
      );

      apps = forAllSystems (
        system:
        let
          packages = self.packages.${system};
          app = name: {
            type = "app";
            program = "${packages.${name}}/bin/${name}";
            meta.description = packages.${name}.meta.description;
          };
        in
        {
          default = app "roger";
          roger = app "roger";
          roger-broker = app "roger-broker";
        }
      );

      darwinModules.roger-sudo = import ./nix/roger-sudo.nix { rogerPackages = self.packages; };

      checks = forAllSystems (system: {
        roger-sudo-policy = import ./nix/roger-sudo-check.nix {
          inherit (nixpkgs) lib;
          pkgs = nixpkgs.legacyPackages.${system};
          rogerPackages = self.packages;
        };
      });

      formatter = forAllSystems (system: nixpkgs.legacyPackages.${system}.nixfmt);
    };
}
