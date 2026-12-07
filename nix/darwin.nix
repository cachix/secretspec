{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.services.secretspec;

  plan = import ./plan.nix {
    inherit cfg lib;
  };

  planFile = pkgs.writeText "secretspec-darwin-plan.json" (builtins.toJSON plan);

  refreshArgs = [
    "${cfg.effectivePackage}/bin/secretspec"
    "nixos"
    "refresh"
    "--plan"
    (toString planFile)
    "--no-restart"
    "--caller"
    "secretspec-darwin"
    "--caller-operation"
    "refresh"
  ]
  ++ lib.optionals (cfg.reason != null) [
    "--reason"
    cfg.reason
  ];
  refreshCommand = lib.escapeShellArgs refreshArgs;

  units = lib.unique (
    lib.concatMap (secret: secret.units) (lib.attrValues cfg.secrets)
    ++ lib.concatMap (template: template.units) (lib.attrValues cfg.templates)
  );
in
{
  imports = [ ./options.nix ];

  config = lib.mkIf cfg.enable {
    # nix-darwin activation runs as root. The refresh process therefore owns
    # the runtime files; `wheel` is the primary group of root on macOS.
    services.secretspec.runtimeDir = lib.mkDefault "/run/secretspec";
    services.secretspec.cacheDir = lib.mkDefault "/var/lib/secretspec/cache";
    services.secretspec.credentialsDir = lib.mkDefault "/var/lib/secretspec/credentials";
    services.secretspec.defaultOwner = lib.mkDefault "root";
    services.secretspec.defaultGroup = lib.mkDefault "wheel";
    services.secretspec.defaultCache = lib.mkDefault false;
    services.secretspec.restartUnits = lib.mkDefault false;

    environment.systemPackages = [ cfg.effectivePackage ];
    environment.etc."secretspec/plan.json".source = planFile;

    # nix-darwin only runs the well-known activation fragments, so append the
    # refresh to postActivation instead of defining a new script name.
    system.activationScripts.postActivation.text = lib.mkAfter ''
      export PATH=${
        lib.makeBinPath (
          [
            pkgs.coreutils
          ]
          ++ cfg.extraPackages
        )
      }:$PATH
      ${refreshCommand}
    '';

    warnings =
      lib.optional (units != [ ])
        "services.secretspec: nix-darwin does not restart units after refresh. Restart the listed launchd jobs manually."
      ++
        lib.optional (lib.any (secret: secret.cache) (lib.attrValues cfg.secrets))
          "services.secretspec: encrypted cache requires systemd-creds, which is unavailable on nix-darwin; set `secrets.<name>.cache = false`.";
  };
}
