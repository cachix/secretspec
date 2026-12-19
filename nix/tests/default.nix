# NixOS VM tests for the SecretSpec integration.
#
# Run one test with:
#   nix-build nix/tests -A systemd-creds
#   nix-build nix/tests -A module-activation
#   nix-build nix/tests -A module-refresh
#   nix-build nix/tests -A module-settings
#   nix-build nix/tests -A module-extends
#   nix-build nix/tests -A module-manifest-path
#   nix-build nix/tests -A exec-file
#
# These are NixOS VM tests and can run on non-NixOS Linux hosts. The
# systemd-creds test uses the host credential key, not TPM2.
{
  pkgs ? import <nixpkgs> { },
}:

let
  fakeSecretspec = pkgs.writeShellScriptBin "secretspec" ''
    if [ "$1" = "nixos" ] && [ "$2" = "refresh" ]; then
      mkdir -p /run/secretspec/current/secrets /run/secretspec/current/templates
      printf 'fake-value' > /run/secretspec/current/secrets/TOKEN
      chmod 0400 /run/secretspec/current/secrets/TOKEN
      printf 'token=fake-value' > /run/secretspec/current/templates/config
      chmod 0400 /run/secretspec/current/templates/config
      exit 0
    fi
    echo "unexpected arguments: $*" >&2
    exit 1
  '';

  secretspecPackage = pkgs.callPackage ../package.nix {
    buildFeatures = [
      "cli"
    ];
  };

  manifest = pkgs.writeText "secretspec.toml" ''
    [project]
    name = "nixos-test"
    revision = "1.0"
    require_reason = false

    [profiles.default]
    TOKEN = { description = "test" }
  '';

  extendsParent = pkgs.writeText "secretspec-parent.toml" ''
    [project]
    name = "nixos-extends-parent"
    revision = "1.0"
    require_reason = false

    [providers]
    test-env = "env://"

    [profiles.default]
    TOKEN = { description = "parent token", providers = ["test-env"] }
  '';

  extendsChild = pkgs.writeText "secretspec-child.toml" ''
    [project]
    name = "nixos-extends-child"
    revision = "1.0"
    require_reason = false
    extends = ["${extendsParent}"]

    [providers]
    test-env = "env://"

    [profiles.default]
    EXTRA = { description = "child token", providers = ["test-env"] }
  '';

  nixosTest = if pkgs ? testers then pkgs.testers.nixosTest else pkgs.nixosTest;
in
{
  # Real systemd-creds encryption/decryption with the host key. This validates
  # that LoadCredentialEncrypted can consume the cache format on a NixOS guest
  # without requiring physical TPM hardware.
  systemd-creds = nixosTest {
    name = "secretspec-systemd-creds";
    nodes.machine = { config, pkgs, ... }: {
      systemd.services.credential-setup = {
        wantedBy = [ "multi-user.target" ];
        before = [ "secret.service" ];
        serviceConfig = {
          Type = "oneshot";
          RemainAfterExit = true;
          ExecStart = "${pkgs.bash}/bin/bash -c 'printf secret-value | ${config.systemd.package}/bin/systemd-creds encrypt --with-key=host --name test - /run/secret.cred'";
        };
      };
      systemd.services.secret = {
        wantedBy = [ "multi-user.target" ];
        after = [ "credential-setup.service" ];
        requires = [ "credential-setup.service" ];
        serviceConfig = {
          Type = "oneshot";
          RemainAfterExit = true;
          LoadCredentialEncrypted = [ "test:/run/secret.cred" ];
          ExecStart = "${pkgs.bash}/bin/bash -c 'cat \"$CREDENTIALS_DIRECTORY/test\" > /run/secret.out'";
        };
      };
    };
    testScript = ''
      machine.wait_for_unit("secret.service")
      machine.succeed("test \"$(cat /run/secret.out)\" = secret-value")
    '';
  };

  # Module wiring: activation mode creates the runtime files before consumers.
  # The package is a stub so this test does not depend on a released binary;
  # Rust behavior is covered by the crate tests.
  module-activation = nixosTest {
    name = "secretspec-module-activation";
    nodes.machine = { config, pkgs, ... }: {
      imports = [ ../../nix/nixos.nix ];
      system.stateVersion = "26.05";
      services.secretspec = {
        enable = true;
        package = fakeSecretspec;
        manifest = manifest;
        profile = "default";
        secrets.TOKEN = { };
        templates.config.content = "token=@secretspec:TOKEN@";
      };
      systemd.services.consumer = {
        wantedBy = [ "multi-user.target" ];
        after = [ "secretspec.service" ];
        requires = [ "secretspec.service" ];
        serviceConfig = {
          Type = "oneshot";
          RemainAfterExit = true;
          ExecStart = "${pkgs.bash}/bin/bash -c 'cat /run/secretspec/current/secrets/TOKEN > /run/secret.out; cat /run/secretspec/current/templates/config >> /run/secret.out'";
        };
      };
    };
    testScript = ''
      machine.wait_for_unit("consumer.service")
      machine.succeed("test \"$(cat /run/secret.out)\" = fake-valuetoken=fake-value")
    '';
  };

  # Exercise the actual CLI and NixOS module together. The environment provider
  # supplies a deterministic test value, avoiding external provider services.
  module-refresh = nixosTest {
    name = "secretspec-module-refresh";
    nodes.machine = { pkgs, ... }: {
      imports = [ ../../nix/nixos.nix ];
      system.stateVersion = "26.05";

      services.secretspec = {
        enable = true;
        package = secretspecPackage;
        manifest = pkgs.writeText "secretspec-refresh-test.toml" ''
          [project]
          name = "nixos-refresh-test"
          revision = "1.0"
          require_reason = false

          [providers]
          test-env = "env://"

          [profiles.default]
          TOKEN = { description = "test token", providers = ["test-env"] }
          OPTIONAL = { description = "optional test value", providers = ["test-env"], required = false }
        '';
        profile = "default";
        useSystemdActivation = true;
        refreshInterval = 3600;
        secrets.TOKEN = {
          cache = false;
          owner = "nobody";
          units = [ "consumer.service" ];
        };
        secrets.OPTIONAL = {
          cache = false;
          required = false;
        };
        templates.config = {
          content = "token=@secretspec:TOKEN@";
          units = [ "consumer.service" ];
        };
      };

      # Keep the test deterministic and local: the real SecretSpec CLI resolves
      # TOKEN through its environment provider inside the oneshot service.
      systemd.services.secretspec.environment.TOKEN = "vm-secret";

      systemd.services.consumer = {
        wantedBy = [ "multi-user.target" ];
        after = [ "secretspec.service" ];
        requires = [ "secretspec.service" ];
        serviceConfig = {
          Type = "oneshot";
          RemainAfterExit = true;
          ExecStart = "${pkgs.bash}/bin/bash -c 'cat /run/secretspec/current/secrets/TOKEN > /run/secret.out; cat /run/secretspec/current/templates/config >> /run/secret.out'";
        };
      };
    };
    testScript = ''
      machine.wait_for_unit("consumer.service")
      machine.succeed("test \"$(cat /run/secret.out)\" = vm-secrettoken=vm-secret")
      machine.succeed("sudo -u nobody cat /run/secretspec/current/secrets/TOKEN > /run/nobody.out")
      machine.succeed("test \"$(cat /run/nobody.out)\" = vm-secret")
      machine.succeed("test ! -e /run/secretspec/current/secrets/OPTIONAL")
      machine.succeed("systemctl cat secretspec.timer >/dev/null")
      machine.succeed("test \"$(systemctl show secretspec.service --property=Result --value)\" = success")
    '';
  };

  # The manifest can be built from a value-free Nix attribute set.
  module-settings = nixosTest {
    name = "secretspec-module-settings";
    nodes.machine = { pkgs, ... }: {
      imports = [ ../../nix/nixos.nix ];
      system.stateVersion = "26.05";

      services.secretspec = {
        enable = true;
        package = secretspecPackage;
        useSystemdActivation = true;
        settings = {
          project = {
            name = "nixos-settings-test";
            revision = "1.0";
            require_reason = false;
          };
          providers = {
            test-env = "env://";
          };
          profiles.default.TOKEN = {
            description = "settings token";
            providers = [ "test-env" ];
          };
        };
      };

      systemd.services.secretspec.environment.TOKEN = "settings-secret";

      systemd.services.consumer = {
        wantedBy = [ "multi-user.target" ];
        after = [ "secretspec.service" ];
        requires = [ "secretspec.service" ];
        serviceConfig = {
          Type = "oneshot";
          RemainAfterExit = true;
          ExecStart = "${pkgs.bash}/bin/bash -c 'cat /run/secretspec/current/secrets/TOKEN > /run/secret.out'";
        };
      };
    };
    testScript = ''
      machine.wait_for_unit("consumer.service")
      machine.succeed("test \"$(cat /run/secret.out)\" = settings-secret")
      machine.succeed("test \"$(stat -c %a /run/secretspec/current/secrets/TOKEN)\" = 400")
    '';
  };

  # Secret names declared in an extended manifest must be discovered too.
  module-extends = nixosTest {
    name = "secretspec-module-extends";
    nodes.machine = { pkgs, ... }: {
      imports = [ ../../nix/nixos.nix ];
      system.stateVersion = "26.05";

      services.secretspec = {
        enable = true;
        package = secretspecPackage;
        manifest = extendsChild;
        useSystemdActivation = true;
      };

      systemd.services.secretspec.environment.TOKEN = "parent-secret";
      systemd.services.secretspec.environment.EXTRA = "child-secret";

      systemd.services.consumer = {
        wantedBy = [ "multi-user.target" ];
        after = [ "secretspec.service" ];
        requires = [ "secretspec.service" ];
        serviceConfig = {
          Type = "oneshot";
          RemainAfterExit = true;
          ExecStart = "${pkgs.bash}/bin/bash -c 'cat /run/secretspec/current/secrets/TOKEN > /run/parent.out; cat /run/secretspec/current/secrets/EXTRA > /run/child.out'";
        };
      };
    };
    testScript = ''
      machine.wait_for_unit("consumer.service")
      machine.succeed("test \"$(cat /run/parent.out)\" = parent-secret")
      machine.succeed("test \"$(cat /run/child.out)\" = child-secret")
      machine.succeed("test \"$(stat -c %a /run/secretspec/current/secrets/TOKEN)\" = 400")
      machine.succeed("test \"$(stat -c %a /run/secretspec/current/secrets/EXTRA)\" = 400")
    '';
  };

  # A bare path manifest is copied into the store and provisioned normally.
  module-manifest-path = nixosTest {
    name = "secretspec-module-manifest-path";
    nodes.machine = { pkgs, ... }: {
      imports = [ ../../nix/nixos.nix ];
      system.stateVersion = "26.05";

      services.secretspec = {
        enable = true;
        package = secretspecPackage;
        manifest = ./module-manifest-path.toml;
        useSystemdActivation = true;
      };

      systemd.services.secretspec.environment.TOKEN = "path-secret";

      systemd.services.consumer = {
        wantedBy = [ "multi-user.target" ];
        after = [ "secretspec.service" ];
        requires = [ "secretspec.service" ];
        serviceConfig = {
          Type = "oneshot";
          RemainAfterExit = true;
          ExecStart = "${pkgs.bash}/bin/bash -c 'cat /run/secretspec/current/secrets/TOKEN > /run/secret.out'";
        };
      };
    };
    testScript = ''
      machine.wait_for_unit("consumer.service")
      machine.succeed("test \"$(cat /run/secret.out)\" = path-secret")
      machine.succeed("test \"$(stat -c %a /run/secretspec/current/secrets/TOKEN)\" = 400")
    '';
  };

  # A local manifest bootstraps `nixos exec` before a plan is installed.
  exec-file = nixosTest {
    name = "secretspec-exec-file";
    nodes.machine = { pkgs, ... }: {
      system.stateVersion = "26.05";
      environment.systemPackages = [ secretspecPackage ];
      environment.etc."exec-file-test.toml".text = ''
        [project]
        name = "exec-file-test"
        revision = "1.0"
        require_reason = false

        [providers]
        test-env = "env://"

        [profiles.default]
        TOKEN = { description = "default token", providers = ["test-env"] }

        [profiles.production]
        TOKEN = { description = "production token", providers = ["test-env"] }
      '';
    };
    testScript = ''
      machine.succeed("test ! -e /etc/secretspec/plan.json")
      machine.succeed(
          "TOKEN=exec-file-secret secretspec nixos exec --file /etc/exec-file-test.toml "
          "--profile production -- sh -c "
          "'test \"$SECRETSPEC_PROFILE\" = production && test -f \"$SECRETSPEC_FILE\" && exec secretspec check'"
      )
      machine.succeed("mkdir -p /tmp/bootstrap && cp /etc/exec-file-test.toml /tmp/bootstrap/secretspec.toml")
      machine.succeed(
          "cd /tmp/bootstrap && TOKEN=exec-file-secret secretspec nixos exec --profile production -- sh -c "
          "'test \"$SECRETSPEC_PROFILE\" = production && test -f \"$SECRETSPEC_FILE\" && exec secretspec check'"
      )
    '';
  };
}
