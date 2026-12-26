{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.services.secretspec;

  restartCommand = pkgs.writeShellScript "secretspec-restart-units" ''
    for unit in "$@"; do
      /bin/launchctl kickstart -k "system/$unit"
    done
  '';

  plan = import ./plan.nix {
    inherit cfg lib;
    restart_command = toString restartCommand;
  };

  planFile = pkgs.writeText "secretspec-darwin-plan.json" (builtins.toJSON plan);

  refreshArgs = [
    "${cfg.effectivePackage}/bin/secretspec"
    "nixos"
    "refresh"
    "--plan"
    (toString planFile)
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
in
{
  imports = [ ./options.nix ];

  options.services.secretspec.refreshInterval = lib.mkOption {
    type = lib.types.nullOr lib.types.int;
    default = null;
    description = ''
      Optional background refresh interval in seconds, implemented with a
      launchd daemon.
    '';
    example = 21600;
  };

  config = lib.mkIf cfg.enable {
    # nix-darwin activation runs as root. The refresh process therefore owns
    # the runtime files; `wheel` is the primary group of root on macOS.
    services.secretspec.runtimeDir = lib.mkDefault "/run/secretspec";
    services.secretspec.cacheDir = lib.mkDefault "/var/lib/secretspec/cache";
    services.secretspec.credentialsDir = lib.mkDefault "/var/lib/secretspec/credentials";
    services.secretspec.defaultOwner = lib.mkDefault "root";
    services.secretspec.defaultGroup = lib.mkDefault "wheel";
    services.secretspec.defaultCache = lib.mkDefault false;
    services.secretspec.restartUnits = lib.mkDefault true;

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

    launchd.daemons.secretspec-refresh = lib.mkIf (cfg.refreshInterval != null) {
      command = refreshCommand;
      serviceConfig = {
        RunAtLoad = false;
        StartInterval = cfg.refreshInterval;
      };
    };

    warnings =
      lib.optional (lib.any (secret: secret.cache) (lib.attrValues cfg.secrets))
        "services.secretspec: encrypted cache requires systemd-creds, which is unavailable on nix-darwin; set `secrets.<name>.cache = false`.";
  };
}
