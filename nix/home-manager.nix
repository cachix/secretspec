{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.services.secretspec;

  stateDir = "${config.xdg.stateHome}/secretspec";

  plan = import ./plan.nix {
    inherit cfg lib;
  };

  planFile = pkgs.writeText "secretspec-home-manager-plan.json" (builtins.toJSON plan);

  refreshArgs = [
    "${cfg.effectivePackage}/bin/secretspec"
    "nixos"
    "refresh"
    "--plan"
    (toString planFile)
    "--no-restart"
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

  units = lib.unique (
    lib.concatMap (secret: secret.units) (lib.attrValues cfg.secrets)
    ++ lib.concatMap (template: template.units) (lib.attrValues cfg.templates)
  );
in
{
  imports = [ ./options.nix ];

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
    services.secretspec.restartUnits = lib.mkDefault false;

    home.packages = [ cfg.effectivePackage ];

    home.activation.secretspec = lib.hm.dag.entryAfter [ "writeBoundary" ] ''
      run ${refreshCommand}
    '';

    warnings =
      lib.optional (units != [ ])
        "services.secretspec: Home Manager does not restart units after refresh. Restart the listed units manually."
      ++
        lib.optional (lib.any (secret: secret.cache) (lib.attrValues cfg.secrets))
          "services.secretspec: encrypted cache requires systemd-creds and is not configured by the Home Manager module; set `secrets.<name>.cache = false` or use the NixOS module.";
  };
}
