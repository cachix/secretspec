{
  description = "SecretSpec Nix integration";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      packageSystems = systems ++ [
        "aarch64-darwin"
        "x86_64-darwin"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      nixosModules.default =
        { lib, pkgs, ... }:
        {
          imports = [ ./nix/nixos.nix ];
          services.secretspec.package =
            lib.mkDefault
              self.packages.${pkgs.stdenv.hostPlatform.system}.default;
        };
      nixosModules.secretspec = self.nixosModules.default;

      homeModules.default =
        { lib, pkgs, ... }:
        {
          imports = [ ./nix/home-manager.nix ];
          services.secretspec.package =
            lib.mkDefault
              self.packages.${pkgs.stdenv.hostPlatform.system}.default;
        };
      homeModules.secretspec = self.homeModules.default;

      darwinModules.default =
        { lib, pkgs, ... }:
        {
          imports = [ ./nix/darwin.nix ];
          services.secretspec.package =
            lib.mkDefault
              self.packages.${pkgs.stdenv.hostPlatform.system}.default;
        };
      darwinModules.secretspec = self.darwinModules.default;

      packages = nixpkgs.lib.genAttrs packageSystems (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
        in
        {
          default = pkgs.callPackage ./nix/package.nix { };
        }
      );

      checks = forAllSystems (
        pkgs:
        let
          tests = import ./nix/tests { inherit pkgs; };
        in
        {
          nixos-systemd-creds = tests.systemd-creds;
          nixos-module-activation = tests.module-activation;
          nixos-module-refresh = tests.module-refresh;
          nixos-module-settings = tests.module-settings;
          nixos-module-extends = tests.module-extends;
          nixos-module-manifest-path = tests.module-manifest-path;
          nixos-exec-file = tests.exec-file;
        }
      );
    };
}
