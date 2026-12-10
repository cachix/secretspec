{
  description = "SecretSpec Nix integration tests";

  inputs = {
    # Reuse the nixpkgs locked by the main flake so these tests track the
    # modules under test.
    nixpkgs.follows = "secretspec/nixpkgs";

    home-manager = {
      url = "github:nix-community/home-manager/release-26.11";
      inputs.nixpkgs.follows = "nixpkgs";
    };

    nix-darwin = {
      url = "github:nix-darwin/nix-darwin/nix-darwin-26.11";
      inputs.nixpkgs.follows = "nixpkgs";
    };

    secretspec.url = "path:../../..";
  };

  outputs =
    {
      self,
      nixpkgs,
      home-manager,
      nix-darwin,
      secretspec,
    }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});

      darwinTest = nix-darwin.lib.darwinSystem {
        system = "aarch64-darwin";
        modules = [
          secretspec.darwinModules.default
          {
            nixpkgs.hostPlatform = "aarch64-darwin";
            system.stateVersion = 6;
            services.secretspec = {
              enable = true;
              buildFeatures = [ "cli" ];
              manifest = builtins.toFile "secretspec-darwin-test.toml" ''
                [project]
                name = "darwin-test"
                revision = "1.0"
                require_reason = false

                [providers]
                test-env = "env://"

                [profiles.default]
                TOKEN = { description = "test token", providers = ["test-env"] }
              '';
              profile = "default";
              refreshInterval = 3600;
              templates.config = {
                content = "token=@secretspec:TOKEN@";
              };
            };
          }
        ];
      };

      darwinPlan = import (secretspec.outPath + "/nix/plan.nix") {
        cfg = darwinTest.config.services.secretspec;
        inherit (nixpkgs) lib;
      };

      darwinActivation = darwinTest.config.system.activationScripts.postActivation.text;

      mkDarwinModuleCheck =
        pkgs:
        pkgs.runCommand "secretspec-darwin-module-check" { } ''
          ${pkgs.jq}/bin/jq -e '
            .schema == 1
            and .runtime_dir == "/run/secretspec"
            and .restart_units == true
            and (.systemd_creds == null)
            and (.systemctl == null)
            and .secrets[0].name == "TOKEN"
            and .secrets[0].owner == "root"
            and .secrets[0].group == "wheel"
            and .secrets[0].cache == false
            and .templates[0].name == "config"
          ' ${pkgs.writeText "secretspec-darwin-plan.json" (builtins.unsafeDiscardStringContext (builtins.toJSON darwinPlan))} >/dev/null
          ${pkgs.gnugrep}/bin/grep -q 'secretspec nixos refresh' ${pkgs.writeText "secretspec-darwin-activation" (builtins.unsafeDiscardStringContext darwinActivation)}
          ${pkgs.gnugrep}/bin/grep -q 'secretspec-darwin-plan.json' ${pkgs.writeText "secretspec-darwin-activation" (builtins.unsafeDiscardStringContext darwinActivation)}
          ${pkgs.gnugrep}/bin/grep -q 'secretspec-refresh' ${pkgs.writeText "secretspec-darwin-daemons.json" (builtins.toJSON (builtins.attrNames darwinTest.config.launchd.daemons))}
          touch $out
        '';
    in
    {
      packages = nixpkgs.lib.genAttrs [ "aarch64-darwin" "x86_64-darwin" ] (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
        in
        {
          default = pkgs.callPackage (secretspec.outPath + "/nix/package.nix") { };
          cli = pkgs.callPackage (secretspec.outPath + "/nix/package.nix") {
            buildFeatures = [ "cli" ];
          };
        }
      );

      darwinConfigurations = {
        test = darwinTest;
      };

      checks =
        forAllSystems (pkgs: {
          home-manager-module = import ./home-manager.nix {
            inherit pkgs home-manager secretspec;
          };
          darwin-plan-refresh = import ./darwin-plan.nix {
            inherit pkgs secretspec;
            planJSON = builtins.toJSON darwinPlan;
          };
          darwin-module-plan = mkDarwinModuleCheck pkgs;
        })
        // nixpkgs.lib.genAttrs [ "aarch64-darwin" ] (
          system:
          let
            pkgs = nixpkgs.legacyPackages.${system};
          in
          {
            darwin-module-plan = mkDarwinModuleCheck pkgs;
          }
        );
    };
}
