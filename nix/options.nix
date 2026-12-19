{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.services.secretspec;

  tomlFormat = pkgs.formats.toml { };

  manifestProfileSecrets =
    data:
    let
      profiles = data.profiles or { };
      selected = profiles.${cfg.profile} or { };
      selectedDefaults = selected.defaults or { };
      selectedRequired = lib.attrByPath [ "required" ] null selectedDefaults;
      inheritDefault = lib.attrByPath [ "inherit" ] true selectedDefaults;
      secrets =
        if cfg.profile == "default" || !inheritDefault then
          selected
        else
          lib.recursiveUpdate (profiles.default or { }) selected;
      requiredFor =
        secret:
        let
          required = secret.required or null;
        in
        if builtins.isBool required then
          required
        else if builtins.isAttrs required then
          # Grouped requiredness is evaluated by SecretSpec itself, not by the
          # per-secret Nix plan. Keep members non-blocking.
          false
        else if builtins.isBool selectedRequired then
          selectedRequired
        else if secret ? default || selectedDefaults ? default then
          false
        else
          true;
    in
    lib.mapAttrs (name: secret: secret // { __required = requiredFor secret; }) (
      lib.filterAttrs (name: _: name != "defaults") secrets
    );

  isStoreFile =
    file:
    lib.hasPrefix "${builtins.storeDir}/" file
    && !(lib.hasInfix "/../" file)
    && !(lib.hasSuffix "/.." file);

  # A generated manifest can contain store paths in its `extends` list. This
  # parse is only used to read secret names and `required` flags, so discard
  # context on the temporary string; the manifest path itself stays referenced
  # by the plan, preserving its store closure. Only store-backed parents are
  # followed, keeping evaluation pure.
  readManifestSecrets =
    path: seen:
    let
      pathString = toString path;
    in
    if builtins.elem pathString seen then
      { }
    else
      let
        data = builtins.fromTOML (builtins.unsafeDiscardStringContext (builtins.readFile path));
        extends = (data.project or { }).extends or [ ];
        readExtended =
          extend:
          let
            candidate = if lib.hasPrefix "/" extend then extend else "${dirOf pathString}/${extend}";
            file = if lib.hasSuffix ".toml" candidate then candidate else "${candidate}/secretspec.toml";
          in
          if isStoreFile file && builtins.pathExists file then
            readManifestSecrets file (seen ++ [ pathString ])
          else
            { };
      in
      if extends == [ ] then
        manifestProfileSecrets data
      else
        let
          parentSecrets = lib.foldl' (secrets: parent: secrets // parent) { } (map readExtended extends);
        in
        parentSecrets // manifestProfileSecrets data;

  manifestSecrets = readManifestSecrets cfg.manifestPath [ ];
in
{
  options.services.secretspec = {
    enable = lib.mkEnableOption "SecretSpec secret provisioning";

    package = lib.mkPackageOption pkgs "secretspec" { };

    buildFeatures = lib.mkOption {
      type = lib.types.nullOr (lib.types.listOf lib.types.str);
      default = null;
      description = ''
        Provider features to compile into the selected package. This is applied
        with `package.override`, so it works with the SecretSpec flake package.
        Leave null to use the package as provided.
      '';
      example = [
        "cli"
        "sops"
      ];
    };

    effectivePackage = lib.mkOption {
      type = lib.types.package;
      readOnly = true;
      internal = true;
      description = "Package after applying `buildFeatures`.";
      default =
        if cfg.buildFeatures == null then
          cfg.package
        else
          cfg.package.override { inherit (cfg) buildFeatures; };
    };

    extraPackages = lib.mkOption {
      type = lib.types.listOf lib.types.package;
      default = [ ];
      description = ''
        Provider CLI tools made available to refresh. Add only the CLI required
        by the selected provider. They are added to the refresh command `PATH`
        and recorded in the plan so manual refresh and
        `secretspec nixos exec` use the same tools.
      '';
    };

    manifest = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      default = null;
      description = ''
        Path to the value-free `secretspec.toml` declaring the secrets.
        The manifest is copied to the Nix store, so it must not contain secret
        values or credentials. Set `settings` instead to define the manifest in
        Nix.
      '';
      example = lib.literalExpression "./secretspec.toml";
    };

    settings = lib.mkOption {
      type = lib.types.nullOr lib.types.attrs;
      default = null;
      description = ''
        A value-free SecretSpec manifest expressed as a Nix attribute set. It is
        generated as `secretspec.toml` in the Nix store with
        `pkgs.formats.toml`, so it is never written into the user's
        configuration directory. Set `manifest` instead to use a checked-in
        file.
      '';
    };

    manifestPath = lib.mkOption {
      type = lib.types.path;
      readOnly = true;
      internal = true;
      description = "Manifest path used by the generated plan.";
      default =
        if cfg.manifest != null then
          if builtins.isPath cfg.manifest then "${cfg.manifest}" else cfg.manifest
        else if cfg.settings != null then
          tomlFormat.generate "secretspec.toml" cfg.settings
        else
          throw "services.secretspec: set either manifest or settings";
    };

    profile = lib.mkOption {
      type = lib.types.str;
      default = "default";
      description = "SecretSpec profile to resolve.";
    };

    reason = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = ''
        Access reason passed to providers that audit reads. Required by
        manifests whose `project.require_reason` policy is enabled.
      '';
      example = "NixOS system activation";
    };

    runtimeDir = lib.mkOption {
      type = lib.types.str;
      default = "/run/secretspec";
      description = ''
        Directory holding the current secret generation. Consumers should
        reference the read-only `secrets.<name>.path` or
        `templates.<name>.path` options rather than constructing paths.
      '';
    };

    cacheDir = lib.mkOption {
      type = lib.types.str;
      default = "/var/lib/secretspec/cache";
      description = ''
        Directory holding the encrypted last-known-good values. It is used when
        a provider is unreachable so a boot does not require vault access.
        This is currently supported by the NixOS module.
      '';
    };

    credentialsDir = lib.mkOption {
      type = lib.types.str;
      default = "/var/lib/secretspec/credentials";
      description = ''
        Directory holding host-sealed provider credentials created by
        `secretspec nixos link`. This is currently supported by the NixOS
        module.
      '';
    };

    restartUnits = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = ''
        Restart units declared by changed secrets and templates. This applies
        when the platform can restart consumers automatically.
      '';
    };

    defaultOwner = lib.mkOption {
      type = lib.types.str;
      default = "root";
      description = ''
        Default owner for secrets and templates. Platform modules may override
        this, for example with the invoking Home Manager user.
      '';
    };

    defaultGroup = lib.mkOption {
      type = lib.types.str;
      default = "root";
      description = ''
        Default group for secrets and templates. Platform modules may override
        this, for example with `wheel` on nix-darwin.
      '';
    };

    defaultCache = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = ''
        Default encrypted-cache setting for secrets. Platform modules without
        `systemd-creds` set this to false.
      '';
    };

    secrets = lib.mkOption {
      type = lib.types.attrsOf (
        lib.types.submodule (
          { name, ... }: {
            options = {
              path = lib.mkOption {
                type = lib.types.str;
                readOnly = true;
                description = "Runtime path of the resolved value.";
                default = "${cfg.runtimeDir}/current/secrets/${name}";
              };

              cachePath = lib.mkOption {
                type = lib.types.str;
                readOnly = true;
                description = ''
                  Path of the host-encrypted cache entry. Use it with systemd's
                  `LoadCredentialEncrypted=` for an at-rest-encrypted credential.
                '';
                default = "${cfg.cacheDir}/${name}.cred";
              };

              placeholder = lib.mkOption {
                type = lib.types.str;
                readOnly = true;
                description = ''
                  Placeholder for `templates.<name>.content`. The refresh
                  command replaces it with the resolved value.
                '';
                default = "@secretspec:${name}@";
              };

              owner = lib.mkOption {
                type = lib.types.str;
                default = cfg.defaultOwner;
                description = ''
                  Owner of the runtime file. Leave empty to keep the owner of
                  the process running the refresh.
                '';
              };

              group = lib.mkOption {
                type = lib.types.str;
                default = cfg.defaultGroup;
                description = ''
                  Group of the runtime file. Leave empty to keep the group of
                  the process running the refresh.
                '';
              };

              mode = lib.mkOption {
                type = lib.types.str;
                default = "0400";
                description = "Octal mode of the runtime file.";
              };

              cache = lib.mkOption {
                type = lib.types.bool;
                default = cfg.defaultCache;
                description = "Encrypt and retain the value for offline boots.";
              };

              required = lib.mkOption {
                type = lib.types.bool;
                default = true;
                description = ''
                  Abort the refresh when this secret is missing and has no
                  cached value. Set to false for optional secrets.
                '';
              };

              units = lib.mkOption {
                type = lib.types.listOf lib.types.str;
                default = [ ];
                description = ''
                  Full unit names restarted when this secret changes. On
                  systemd platforms these are systemd unit names; on
                  nix-darwin and Home Manager on Darwin they are launchd job
                  labels. In NixOS systemd activation mode they are also ordered
                  after `secretspec.service`.
                '';
              };
            };
          }
        )
      );

      default = { };
      description = ''
        Secrets to provision. Each value becomes a file under
        `${cfg.runtimeDir}/current/secrets/` and is available through
        `config.services.secretspec.secrets.<name>.path`. Secret names are read
        from the selected manifest profile; entries here are overrides only.
      '';
    };

    templates = lib.mkOption {
      type = lib.types.attrsOf (
        lib.types.submodule (
          { name, ... }: {
            options = {
              path = lib.mkOption {
                type = lib.types.str;
                readOnly = true;
                description = "Runtime path of the rendered template.";
                default = "${cfg.runtimeDir}/current/templates/${name}";
              };

              content = lib.mkOption {
                type = lib.types.str;
                description = ''
                  Template text. Use
                  `config.services.secretspec.secrets.<name>.placeholder` for
                  values that must not enter the Nix store.
                '';
              };

              owner = lib.mkOption {
                type = lib.types.str;
                default = cfg.defaultOwner;
                description = ''
                  Owner of the rendered template. Leave empty to keep the owner
                  of the process running the refresh.
                '';
              };

              group = lib.mkOption {
                type = lib.types.str;
                default = cfg.defaultGroup;
                description = ''
                  Group of the rendered template. Leave empty to keep the group
                  of the process running the refresh.
                '';
              };

              mode = lib.mkOption {
                type = lib.types.str;
                default = "0400";
                description = "Octal mode of the rendered template.";
              };

              units = lib.mkOption {
                type = lib.types.listOf lib.types.str;
                default = [ ];
                description = "Units restarted when this template changes.";
              };
            };
          }
        )
      );

      default = { };
      description = ''
        Rendered configuration files for programs that cannot consume a plain
        runtime file directly. Templates are written to
        `${cfg.runtimeDir}/current/templates/`.
      '';
    };
  };

  config = {
    services.secretspec.secrets = lib.mkIf cfg.enable (
      lib.mapAttrs (_: secret: {
        required = lib.mkDefault secret.__required;
      }) manifestSecrets
    );

    assertions = [
      {
        assertion = !(cfg.manifest != null && cfg.settings != null);
        message = "services.secretspec: set only one of manifest or settings";
      }
      {
        assertion = !cfg.enable || cfg.manifest != null || cfg.settings != null;
        message = "services.secretspec: set manifest or settings when the module is enabled";
      }
      {
        assertion = builtins.match "[A-Za-z_][A-Za-z0-9_]*" cfg.profile != null;
        message = "services.secretspec.profile must be a simple profile name";
      }
      {
        assertion = builtins.intersectAttrs cfg.secrets cfg.templates == { };
        message = "services.secretspec secret and template names must not collide";
      }
    ]
    ++ lib.concatLists (
      lib.mapAttrsToList (name: _: [
        {
          assertion = builtins.match "[A-Za-z_][A-Za-z0-9_]*" name != null;
          message = "services.secretspec secret name '${name}' is not a valid SecretSpec key";
        }
      ]) cfg.secrets
    )
    ++ lib.concatLists (
      lib.mapAttrsToList (name: template: [
        {
          assertion = builtins.match "[A-Za-z0-9._-]+" name != null && name != "." && name != "..";
          message = "services.secretspec template name '${name}' is not a valid filename";
        }
        {
          assertion = builtins.match "0[0-7]{3}" template.mode != null;
          message = "services.secretspec.templates.${name}.mode must be an octal mode such as 0400";
        }
      ]) cfg.templates
    )
    ++ lib.concatLists (
      lib.mapAttrsToList (name: secret: [
        {
          assertion = builtins.match "0[0-7]{3}" secret.mode != null;
          message = "services.secretspec.secrets.${name}.mode must be an octal mode such as 0400";
        }
      ]) cfg.secrets
    );
  };
}
