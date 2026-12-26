{
  pkgs,
  secretspec,
  planJSON,
}:

let
  secretspecPackage = secretspec.packages.${pkgs.stdenv.hostPlatform.system}.default.override {
    buildFeatures = [
      "cli"
    ];
  };

  planFile = pkgs.writeText "secretspec-darwin-plan.json" planJSON;

  nixosTest = if pkgs ? testers then pkgs.testers.nixosTest else pkgs.nixosTest;
in
nixosTest {
  name = "secretspec-darwin-plan";

  nodes.machine =
    { ... }:
    {
      system.stateVersion = "26.05";

      # nix-darwin has no macOS VM in CI, so exercise its value-free plan with
      # the real CLI on Linux. The refresh runs as root, as it does during
      # nix-darwin activation. The flake's darwin-module-plan check separately
      # evaluates the nix-darwin module and its activation script.
      systemd.services.secretspec-darwin = {
        wantedBy = [ "multi-user.target" ];
        environment.TOKEN = "darwin-secret";
        serviceConfig = {
          Type = "oneshot";
          ExecStart = "${secretspecPackage}/bin/secretspec nixos refresh --plan ${planFile} --no-restart";
        };
      };

      systemd.services.consumer = {
        wantedBy = [ "multi-user.target" ];
        after = [ "secretspec-darwin.service" ];
        requires = [ "secretspec-darwin.service" ];
        serviceConfig = {
          Type = "oneshot";
          RemainAfterExit = true;
          ExecStart = "${pkgs.bash}/bin/bash -c 'cat /run/secretspec/current/secrets/TOKEN > /run/secret.out; cat /run/secretspec/current/templates/config >> /run/secret.out'";
        };
      };
    };

  testScript = ''
    machine.wait_for_unit("consumer.service")
    machine.succeed("test \"$(cat /run/secret.out)\" = darwin-secrettoken=darwin-secret")
    machine.succeed("test \"$(stat -c %a /run/secretspec/current/secrets/TOKEN)\" = 400")
    machine.fail("sudo -u nobody cat /run/secretspec/current/secrets/TOKEN")
  '';
}
