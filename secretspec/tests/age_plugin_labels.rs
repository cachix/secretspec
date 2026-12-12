#![cfg(all(feature = "cli", feature = "age", unix))]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

// Answers the recipient-v1 state machine with one stanza and no `labels`
// command, like a classical plugin recipient
const UNLABELED_PLUGIN: &str = r#"#!/bin/sh
[ "$1" = "--age-plugin=recipient-v1" ] || exit 1
while IFS= read -r line; do
  if [ "$line" = "-> done" ]; then
    IFS= read -r _
    break
  fi
done
printf -- '-> recipient-stanza 0 unlabeled\nAAAA\n'
IFS= read -r _
IFS= read -r _
printf -- '-> done\n\n'
"#;

const UNLABELED_RECIPIENT: &str =
    "age1unlabeled1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqaqgsfn";

#[test]
fn single_unlabeled_plugin_recipient_cannot_write() {
    let project = tempfile::tempdir().unwrap();
    let bin = project.path().join("bin");
    fs::create_dir(&bin).unwrap();
    let plugin = bin.join("age-plugin-unlabeled");
    fs::write(&plugin, UNLABELED_PLUGIN).unwrap();
    fs::set_permissions(&plugin, fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(
        project.path().join("roster.txt"),
        format!("{UNLABELED_RECIPIENT}\n"),
    )
    .unwrap();
    fs::write(
        project.path().join("secretspec.toml"),
        r#"[project]
name = "age-plugin-labels"
revision = "1.0"
require_reason = false

[profiles.default]
API_KEY = { description = "An API key" }
"#,
    )
    .unwrap();

    let path = std::env::join_paths(
        std::iter::once(bin).chain(std::env::split_paths(&std::env::var_os("PATH").unwrap())),
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_secretspec"))
        .args([
            "set",
            "API_KEY",
            "value",
            "--provider",
            "age://secrets.age?recipients-file=roster.txt",
        ])
        .current_dir(project.path())
        .env("PATH", path)
        .env("HOME", project.path())
        .env("XDG_CONFIG_HOME", project.path().join("config"))
        .env("XDG_STATE_HOME", project.path().join("state"))
        .env("NO_COLOR", "1")
        .env_remove("AGE_IDENTITY")
        .env_remove("SECRETSPEC_FILE")
        .env_remove("SECRETSPEC_PROVIDER")
        .env_remove("SECRETSPEC_PROFILE")
        .env_remove("SECRETSPEC_SCOPE")
        .env_remove("SECRETSPEC_REASON")
        .output()
        .unwrap();

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    let message = stderr
        .split_whitespace()
        .filter(|word| !matches!(*word, "×" | "│" | "╰─▶"))
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        message.contains(&format!(
            "The age recipient {UNLABELED_RECIPIENT} is not post-quantum"
        )),
        "{stderr}"
    );
    assert!(!project.path().join("secrets.age").exists());
}
