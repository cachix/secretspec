{
  pkgs,
  home-manager,
  secretspec,
}:

let
  manifest = pkgs.writeText "secretspec-home-manager-test.toml" ''
    [project]
    name = "home-manager-test"
    revision = "1.0"
    require_reason = false

    [providers]
    test-env = "env://"

    [profiles.default]
    TOKEN = { description = "test token", providers = ["test-env"] }
    OPTIONAL = { description = "optional test value", providers = ["test-env"], required = false }
  '';

  nixosTest = if pkgs ? testers then pkgs.testers.nixosTest else pkgs.nixosTest;
in
nixosTest {
  name = "secretspec-home-manager";

  nodes.machine =
    { ... }:
    {
      imports = [ home-manager.nixosModules.home-manager ];
      system.stateVersion = "26.05";

      users.users.alice = {
        isNormalUser = true;
        home = "/home/alice";
      };
      users.users.bob = {
        isNormalUser = true;
        home = "/home/bob";
      };

      home-manager.useGlobalPkgs = true;
      home-manager.useUserPackages = true;
      home-manager.users.alice =
        { config, lib, ... }:
        {
          imports = [ secretspec.homeModules.default ];
          home.stateVersion = "26.05";

          services.secretspec = {
            enable = true;
            buildFeatures = [ "cli" ];
            manifest = manifest;
            profile = "default";
            refreshInterval = 3600;
            templates.config = {
              content = "token=@secretspec:TOKEN@";
            };
          };

          # The environment provider reads TOKEN from the refresh process.
          # Home Manager activation blocks share a shell, so this export is
          # visible to the generated secretspec activation command.
          home.activation.secretspecTestEnvironment = lib.hm.dag.entryBefore [ "secretspec" ] ''
            export TOKEN=hm-secret
          '';
        };
    };

  testScript = ''
    machine.wait_for_unit("home-manager-alice.service")
    machine.succeed("test \"$(sudo -u alice cat /home/alice/.local/state/secretspec/current/secrets/TOKEN)\" = hm-secret")
    machine.succeed("test \"$(sudo -u alice cat /home/alice/.local/state/secretspec/current/templates/config)\" = token=hm-secret")
    machine.succeed("test \"$(stat -c %a /home/alice/.local/state/secretspec/current/secrets/TOKEN)\" = 400")
    machine.succeed("test \"$(stat -c %U /home/alice/.local/state/secretspec/current/secrets/TOKEN)\" = alice")
    machine.succeed("test -e /home/alice/.config/systemd/user/secretspec-refresh.timer")
    machine.succeed("test ! -e /home/alice/.local/state/secretspec/current/secrets/OPTIONAL")
    machine.fail("sudo -u bob cat /home/alice/.local/state/secretspec/current/secrets/TOKEN")
  '';
}
