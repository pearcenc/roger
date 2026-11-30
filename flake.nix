{
  description = "Roger approval broker, requester, and macOS PAM bundle";

  # This release supplies Go 1.27 on all four systems, including Intel macOS.
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-26.05-darwin";

  outputs =
    { self, nixpkgs }:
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

      formatter = forAllSystems (system: nixpkgs.legacyPackages.${system}.nixfmt);
    };
}
