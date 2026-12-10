{
  cfg,
  lib,
  systemd_creds ? null,
  systemctl ? null,
  restart_command ? null,
  restart_units ? cfg.restartUnits,
}:

{
  schema = 1;
  manifest = toString cfg.manifestPath;
  profile = cfg.profile;
  runtime_dir = cfg.runtimeDir;
  cache_dir = cfg.cacheDir;
  credentials_dir = cfg.credentialsDir;
  path = lib.makeBinPath cfg.extraPackages;
  restart_units = restart_units;
  secrets = lib.mapAttrsToList (name: secret: {
    inherit name;
    inherit (secret)
      owner
      group
      mode
      cache
      required
      units
      ;
  }) cfg.secrets;
  templates = lib.mapAttrsToList (name: template: {
    inherit name;
    inherit (template)
      content
      owner
      group
      mode
      units
      ;
  }) cfg.templates;
}
// lib.optionalAttrs (systemd_creds != null) { inherit systemd_creds; }
// lib.optionalAttrs (systemctl != null) { inherit systemctl; }
// lib.optionalAttrs (restart_command != null) { inherit restart_command; }
