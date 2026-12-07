#!/bin/bash
set -euo pipefail
cd -P "$(dirname "$0")/.."

nix() {
  command nix --extra-experimental-features 'nix-command flakes' "$@"
}

system="$(nix eval --impure --raw --expr builtins.currentSystem)"
nix fmt -- --check flake.nix nix/*.nix
nix flake check
for linux in aarch64-linux x86_64-linux; do
  test "$(nix eval --json ".#packages.$linux" --apply 'packages: packages ? roger-pam')" = false
done

packages=(roger roger-broker)
if [[ "$system" == *-darwin ]]; then
  nix flake check --all-systems --no-build
  packages+=(roger-pam)
fi
version="$(cat internal/version/VERSION)"
for package in "${packages[@]}"; do
  output="$(nix build --no-link --print-out-paths ".#packages.$system.$package")"
  if [[ "$package" == roger-pam ]]; then
    test -f "$output/libexec/roger/pam_roger.so"
    bash scripts/test-pam-callback.sh "$output/libexec/roger"
    test "$("$output/libexec/roger/roger-pam" --version)" = "$version"
  else
    test "$("$output/bin/$package" --version)" = "$package $version"
  fi
done
test "$(nix run . -- --version)" = "roger $version"
test "$(nix run .#roger-broker -- --version)" = "roger-broker $version"

consumer="$(mktemp -d)"
trap 'rm -rf "$consumer"' EXIT
consumer="$(cd "$consumer" && pwd -P)"
nixpkgs_rev="$(
  nix eval --impure --raw --expr '(builtins.fromJSON (builtins.readFile ./flake.lock)).nodes.nixpkgs.locked.rev'
)"
# Actions checks out one commit, so Nix cannot count its ancestors.
cat > "$consumer/flake.nix" <<EOF
{
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/$nixpkgs_rev";
  inputs.roger.url = "git+file://$PWD?shallow=1";
  inputs.roger.inputs.nixpkgs.follows = "nixpkgs";
  outputs = { self, nixpkgs, roger }: {
    packages.$system.default = roger.packages.$system.default;
  };
}
EOF
requester="$(nix build --no-link --print-out-paths "path:$consumer")"
test "$("$requester/bin/roger" --version)" = "roger $version"
test ! -e "$requester/bin/roger-broker"
