{
  config,
  lib,
  options,
  pkgs,
  ...
}:

let
  cfg = config.services.secretspec;

  plan = import ./plan.nix {
    inherit cfg lib;
    systemd_creds = "${config.systemd.package}/bin/systemd-creds";
    systemctl = "${config.systemd.package}/bin/systemctl";
  };

  planFile = pkgs.writeText "secretspec-nixos-plan.json" (builtins.toJSON plan);

  refreshArgs = [
    "${cfg.effectivePackage}/bin/secretspec"
    "nixos"
    "refresh"
    "--plan"
    (toString planFile)
  ]
  ++ [
    "--caller"
    "secretspec-nixos"
    "--caller-operation"
    "refresh"
  ]
  ++ lib.optionals (cfg.reason != null) [
    "--reason"
    cfg.reason
  ];
  refreshCommand = lib.escapeShellArgs refreshArgs;
  activationCommand = lib.escapeShellArgs (refreshArgs ++ [ "--no-restart" ]);

  units = lib.unique (
    lib.concatMap (secret: secret.units) (lib.attrValues cfg.secrets)
    ++ lib.concatMap (template: template.units) (lib.attrValues cfg.templates)
  );
in
{
  imports = [ ./options.nix ];

  options.services.secretspec = {
    refreshInterval = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = ''
        Optional systemd timer interval for background refreshes, such as
        `"6h"`. The initial refresh still runs at activation (or from the
        systemd oneshot when `useSystemdActivation` is enabled).
      '';
      example = "6h";
    };

    useSystemdActivation = lib.mkOption {
      type = lib.types.bool;
      default =
        (options.systemd ? sysusers && config.systemd.sysusers.enable)
        || (options.services ? userborn && config.services.userborn.enable);
      defaultText = lib.literalExpression ''
        `systemd.sysusers.enable || services.userborn.enable`
      '';
      description = ''
        Run refresh from a systemd oneshot instead of a NixOS activation
        script. Defaults to true when systemd-sysusers or userborn manages
        users and groups, because the ordinary `users` activation script no
        longer creates them. Enable it explicitly when consumers need automatic
        restarts on switch, supervised unit status, or the systemd ordering
        benefits.
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    environment.etc."secretspec/plan.json".source = planFile;

    environment.systemPackages = [ cfg.effectivePackage ];

    system.activationScripts.secretspec = lib.mkIf (!cfg.useSystemdActivation) {
      deps = [
        "specialfs"
        "users"
        "groups"
      ];
      text = ''
        export PATH=${
          lib.makeBinPath (
            [
              config.systemd.package
              pkgs.coreutils
            ]
            ++ cfg.extraPackages
          )
        }:$PATH
        ${activationCommand}
      '';
    };

    warnings =
      lib.optional (units != [ ] && !cfg.useSystemdActivation)
        "services.secretspec: units are configured but useSystemdActivation is false; activation mode installs secrets without restarting units. Enable systemd activation or run `secretspec nixos refresh` to restart consumers.";

    systemd.tmpfiles.rules = lib.unique (
      [
        "d ${cfg.runtimeDir} 0755 root root -"
        "d ${cfg.cacheDir} 0700 root root -"
        "d ${cfg.credentialsDir} 0700 root root -"
      ]
      ++ lib.optional (dirOf cfg.cacheDir != "/") "d ${dirOf cfg.cacheDir} 0755 root root -"
      ++ lib.optional (dirOf cfg.credentialsDir != "/") "d ${dirOf cfg.credentialsDir} 0755 root root -"
    );

    systemd.services = lib.mkMerge (
      [
        {
          secretspec = {
            description = "Provision SecretSpec secrets";
            wantedBy = lib.optional cfg.useSystemdActivation "multi-user.target";
            after = [
              "local-fs.target"
            ]
            ++ lib.optional (
              options.systemd ? sysusers && config.systemd.sysusers.enable
            ) "systemd-sysusers.service"
            ++ lib.optional (options.services ? userborn && config.services.userborn.enable) "userborn.service";
            path = [
              config.systemd.package
              pkgs.coreutils
            ]
            ++ cfg.extraPackages;
            serviceConfig = {
              Type = "oneshot";
              ExecStart = refreshCommand;
              UMask = "0077";
              NoNewPrivileges = true;
              PrivateTmp = true;
              ProtectHome = true;
              ProtectSystem = "strict";
              ProtectKernelTunables = true;
              ProtectKernelModules = true;
              ProtectControlGroups = true;
              RestrictAddressFamilies = [
                "AF_UNIX"
                "AF_INET"
                "AF_INET6"
              ];
              ReadWritePaths = [
                cfg.runtimeDir
                cfg.cacheDir
                cfg.credentialsDir
              ];
            };
          };
        }
      ]
      ++ lib.optionals cfg.useSystemdActivation [
        (lib.genAttrs (map (unit: lib.removeSuffix ".service" unit) units) (unit: {
          # nix-daemon must still start when provisioning fails: otherwise a
          # bad credential leaves no working Nix to repair the system with.
          requires = lib.optional (unit != "nix-daemon") "secretspec.service";
          wants = lib.optional (unit == "nix-daemon") "secretspec.service";
          after = [ "secretspec.service" ];
        }))
      ]
    );

    systemd.timers.secretspec = lib.mkIf (cfg.refreshInterval != null) {
      wantedBy = [ "timers.target" ];
      timerConfig = {
        Unit = "secretspec.service";
        OnBootSec = "5m";
        OnUnitActiveSec = cfg.refreshInterval;
      };
    };
  };
}
