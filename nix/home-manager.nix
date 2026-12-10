{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.services.secretspec;

  stateDir = "${config.xdg.stateHome}/secretspec";

  restartCommand =
    if pkgs.stdenv.isLinux then
      pkgs.writeShellScript "secretspec-restart-units" ''
        exec ${pkgs.systemd}/bin/systemctl --user try-restart "$@"
      ''
    else
      pkgs.writeShellScript "secretspec-restart-units" ''
        for unit in "$@"; do
          /bin/launchctl kickstart -k "gui/$(id -u)/$unit"
        done
      '';

  plan = import ./plan.nix {
    inherit cfg lib;
    restart_command = toString restartCommand;
  };

  planFile = pkgs.writeText "secretspec-home-manager-plan.json" (builtins.toJSON plan);

  refreshArgs = [
    "${cfg.effectivePackage}/bin/secretspec"
    "nixos"
    "refresh"
    "--plan"
    (toString planFile)
    "--no-elevate"
    "--caller"
    "secretspec-home-manager"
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
      Optional background refresh interval in seconds. Linux uses a systemd
      user timer; Darwin uses a launchd user agent.
    '';
    example = 21600;
  };

  config = lib.mkIf cfg.enable {
    # Home Manager runs refresh as the invoking user. Keep the generation in
    # the user's state directory and make files owned by that user by default;
    # the refresh process cannot chown files to root.
    services.secretspec.runtimeDir = lib.mkDefault stateDir;
    services.secretspec.cacheDir = lib.mkDefault "${stateDir}/cache";
    services.secretspec.credentialsDir = lib.mkDefault "${stateDir}/credentials";
    services.secretspec.defaultOwner = lib.mkDefault config.home.username;
    services.secretspec.defaultGroup = lib.mkDefault "";
    services.secretspec.defaultCache = lib.mkDefault false;
    services.secretspec.restartUnits = lib.mkDefault true;

    home.packages = [ cfg.effectivePackage ];

    home.activation.secretspec = lib.hm.dag.entryAfter [ "writeBoundary" ] ''
      run ${refreshCommand}
    '';

    systemd.user.services.secretspec-refresh =
      lib.mkIf (pkgs.stdenv.isLinux && cfg.refreshInterval != null)
        {
          Unit.Description = "Refresh SecretSpec secrets";
          Service = {
            Type = "oneshot";
            ExecStart = refreshCommand;
          };
        };

    systemd.user.timers.secretspec-refresh =
      lib.mkIf (pkgs.stdenv.isLinux && cfg.refreshInterval != null)
        {
          Timer = {
            Unit = "secretspec-refresh.service";
            OnBootSec = "5m";
            OnUnitActiveSec = "${toString cfg.refreshInterval}s";
          };
          Install.WantedBy = [ "timers.target" ];
        };

    launchd.agents.secretspec-refresh = lib.mkIf (pkgs.stdenv.isDarwin && cfg.refreshInterval != null) {
      enable = true;
      config = {
        ProgramArguments = refreshArgs;
        RunAtLoad = false;
        StartInterval = cfg.refreshInterval;
      };
    };

    warnings =
      lib.optional (lib.any (secret: secret.cache) (lib.attrValues cfg.secrets))
        "services.secretspec: encrypted cache requires systemd-creds and is not configured by the Home Manager module; set `secrets.<name>.cache = false` or use the NixOS module.";
  };
}
