#![cfg(feature = "cli")]

use std::fs;
use std::path::Path;
use std::process::Command;

const SECRET_NAME: &str = "SECRETSPEC_DIAGNOSTIC_TOKEN";
const SECRET_VALUE: &str = "dummy-secret-do-not-log";

fn check(project: &Path, provider: &str, fallback: bool) {
    fs::write(
        project.join("secretspec.toml"),
        format!(
            r#"[project]
name = "diagnostic-test"
revision = "1.0"
require_reason = false

[profiles.default]
{SECRET_NAME} = {{ description = "test token", providers = ["{provider}", "env://"] }}
"#
        ),
    )
    .unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_secretspec"));
    command
        .args(["check", "--no-prompt"])
        .current_dir(project)
        .env("HOME", project)
        .env("XDG_CONFIG_HOME", project.join("config"))
        .env("XDG_STATE_HOME", project.join("state"))
        .env("APPDATA", project.join("config"))
        .env("LOCALAPPDATA", project.join("state"))
        .env_remove("SECRETSPEC_PROVIDER")
        .env_remove("SECRETSPEC_PROFILE")
        .env_remove("SECRETSPEC_SCOPE")
        .env_remove("SECRETSPEC_REASON")
        .env_remove(SECRET_NAME);
    if fallback {
        command.env(SECRET_NAME, "fallback-value");
    }
    let output = command.output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(if fallback { 0 } else { 1 }),
        "{stderr}"
    );
    assert!(!stdout.contains(SECRET_VALUE), "{stdout}");
    assert!(!stderr.contains(SECRET_VALUE), "{stderr}");
    assert!(!stdout.contains("fallback-value"), "{stdout}");
    assert!(!stderr.contains("fallback-value"), "{stderr}");
    assert!(stderr.contains("warning:"), "{stderr}");
    assert!(
        stderr.contains("dotenv syntax error at line 1, column"),
        "{stderr}"
    );
    assert!(
        fallback || stderr.contains("Failed to check secrets"),
        "{stderr}"
    );
}

#[test]
fn dotenv_diagnostics_hide_values_even_when_fallback_succeeds() {
    let project = tempfile::tempdir().unwrap();
    for input in [
        format!("{SECRET_NAME}=\"{SECRET_VALUE}\n"),
        format!("{SECRET_VALUE}\n"),
    ] {
        fs::write(project.path().join(".env"), input).unwrap();
        for fallback in [false, true] {
            check(project.path(), "dotenv://.env", fallback);
        }
    }
}

#[cfg(feature = "age")]
#[test]
fn age_diagnostics_hide_decrypted_values_even_when_fallback_succeeds() {
    use std::io::Write;

    let project = tempfile::tempdir().unwrap();
    let identity = age::x25519::Identity::generate();
    let recipient = identity.to_public();
    use age::secrecy::ExposeSecret;
    fs::write(
        project.path().join("identity.txt"),
        identity.to_string().expose_secret(),
    )
    .unwrap();
    for input in [
        format!("{SECRET_NAME}=\"{SECRET_VALUE}\n"),
        format!("{SECRET_VALUE}\n"),
    ] {
        let encryptor =
            age::Encryptor::with_recipients(std::iter::once(&recipient as &dyn age::Recipient))
                .unwrap();
        let mut encrypted = Vec::new();
        let mut writer = encryptor.wrap_output(&mut encrypted).unwrap();
        writer.write_all(input.as_bytes()).unwrap();
        writer.finish().unwrap();
        fs::write(project.path().join("secrets.age"), encrypted).unwrap();
        for fallback in [false, true] {
            check(
                project.path(),
                "age://secrets.age?identity=identity.txt",
                fallback,
            );
        }
    }
}
