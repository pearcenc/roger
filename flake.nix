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

      homeManagerModules.roger-skills =
        { pkgs, ... }:
        let
          requester = self.packages.${pkgs.stdenv.hostPlatform.system}.roger;
          skills = "${requester}/share/roger/skills";
        in
        {
          home.file.".claude/skills/roger/SKILL.md".source = "${skills}/claude/roger/SKILL.md";
          home.file.".agents/skills/roger/SKILL.md".source = "${skills}/codex/roger/SKILL.md";
        };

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
