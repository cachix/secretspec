use serde_json::{Value, json};
use std::fs;
use std::io::Write;
use std::process::{Command, Output, Stdio};
use tempfile::TempDir;

const CLI: &str = env!("CARGO_BIN_EXE_secretspec");
const CARGO: &str = env!("CARGO_BIN_EXE_cargo-credential-secretspec");
const TF: &str = env!("CARGO_BIN_EXE_terraform-credentials-secretspec");

struct Fixture(TempDir);

impl Fixture {
    fn new() -> Self {
        let home = TempDir::new().unwrap();
        fs::write(
            home.path().join("secretspec.toml"),
            "invalid project manifest",
        )
        .unwrap();
        let config = home.path().join("config/secretspec");
        #[cfg(windows)]
        let config = config.join("config");
        fs::create_dir_all(&config).unwrap();
        fs::write(
            config.join("config.toml"),
            format!(
                "[defaults]\nprovider = 'file://{}'\n[audit]\npath = '{}'\n",
                home.path().join("store").display(),
                home.path().join("audit.log").display()
            ),
        )
        .unwrap();
        Self(home)
    }

    fn run(&self, exe: &str, args: &[&str], input: &str) -> Output {
        let home = self.0.path();
        let mut child = Command::new(exe)
            .args(args)
            .current_dir(home)
            .env("HOME", home)
            .env("USERPROFILE", home)
            .env("XDG_CONFIG_HOME", home.join("config"))
            .env("XDG_STATE_HOME", home.join("state"))
            .env("APPDATA", home.join("config"))
            .env("LOCALAPPDATA", home.join("state"))
            .env("CARGO_HOME", home.join(".cargo"))
            .env("TF_CLI_CONFIG_FILE", home.join(".terraformrc"))
            .env("AWS_CONFIG_FILE", home.join("aws-config"))
            .env("SECRETSPEC_PROVIDER", "null")
            .env("SECRETSPEC_FILE", home.join("secretspec.toml"))
            .env("SECRETSPEC_PROFILE", "unused")
            .env("SECRETSPEC_SCOPE", "unused")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    }

    fn success(&self, exe: &str, args: &[&str], input: &str) -> String {
        let out = self.run(exe, args, input);
        assert!(
            out.status.success(),
            "{args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    }
    fn failure(&self, exe: &str, args: &[&str], input: &str) {
        let out = self.run(exe, args, input);
        assert!(!out.status.success(), "{args:?} unexpectedly succeeded");
        assert!(out.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&out.stderr).contains("sensitive-example"));
    }
    fn cargo(&self, requests: Vec<Value>) -> Vec<Value> {
        let input: String = requests.iter().map(|r| format!("{r}\n")).collect();
        let stdout = self.success(CARGO, &["--cargo-plugin"], &input);
        let mut lines = stdout
            .lines()
            .map(|l| serde_json::from_str::<Value>(l).unwrap());
        assert_eq!(lines.next().unwrap(), json!({"v":[1]}));
        let result: Vec<_> = lines.collect();
        assert_eq!(result.len(), requests.len());
        result
    }
}

#[test]
fn cargo_session_supports_login_get_and_logout_by_index_not_name() {
    let f = Fixture::new();
    let request = |kind: &str, url: &str| json!({"v":1,"kind":kind,"registry":{"index-url":url,"name":"same"},"args":[]});
    let url = "sparse+https://EXAMPLE.org/index/";
    let mut login = request("login", url);
    login["token"] = json!("fake-token");
    let r = f.cargo(vec![
        login,
        request("get", "sparse+https://example.org/index/"),
        request("get", "sparse+https://example.org/other/"),
        request("get", "file:///tmp/index"),
        request("logout", url),
        request("get", url),
        request("logout", url),
    ]);
    assert_eq!(r[0], json!({"Ok":{"kind":"login"}}));
    assert_eq!(
        r[1],
        json!({"Ok":{"kind":"get","token":"fake-token","cache":"session","operation_independent":true}})
    );
    for i in [2, 5, 6] {
        assert_eq!(r[i]["Err"]["kind"], "not-found");
    }
    assert_eq!(r[3]["Err"]["kind"], "url-not-supported");
    assert_eq!(r[4]["Ok"]["kind"], "logout");
}

#[test]
fn cargo_cli_uses_same_store_and_rejects_malformed_requests() {
    let f = Fixture::new();
    f.success(CLI, &["cargo", "login"], "crates-token\n");
    let request =
        json!({"v":1,"kind":"get","registry":{"index-url":"sparse+https://index.crates.io/"}});
    assert_eq!(
        f.cargo(vec![request.clone()])[0]["Ok"]["token"],
        "crates-token"
    );
    f.success(CLI, &["cargo", "logout"], "");
    assert_eq!(f.cargo(vec![request])[0]["Err"]["kind"], "not-found");
    let output = f.success(CARGO, &["--cargo-plugin"], "sensitive-example\n");
    assert!(output.contains("other") && !output.contains("sensitive-example"));
    f.failure(
        CLI,
        &[
            "cargo",
            "login",
            "--index-url",
            "https://sensitive-example@invalid/",
        ],
        "",
    );
}

#[test]
fn terraform_replaces_credentials_and_rejects_unknown_fields_without_losing_token() {
    let f = Fixture::new();
    let get =
        || serde_json::from_str::<Value>(&f.success(TF, &["get", "example.org"], "")).unwrap();
    assert_eq!(get(), json!({}));
    f.success(CLI, &["terraform", "login", "example.org"], "old");
    assert_eq!(get(), json!({"token":"old"}));
    let out = f.run(TF, &["store", "EXAMPLE.org:443"], r#"{"token":"new"}"#);
    assert!(
        out.status.success() && out.stderr.is_empty() && out.stdout.is_empty(),
        "{out:?}"
    );
    f.failure(
        TF,
        &["store", "example.org"],
        r#"{"token":"sensitive-example","extension":true}"#,
    );
    f.failure(
        TF,
        &["store", "example.org"],
        r#"{"token":"sensitive-example\nother"}"#,
    );
    f.failure(TF, &["get", "user:pass@example.org"], "");
    f.failure(TF, &["unknown", "example.org"], "");
    assert_eq!(get(), json!({"token":"new"}));
    assert_eq!(f.success(TF, &["get", "example.org:8443"], ""), "{}");
    assert_eq!(f.success(TF, &["forget", "example.org"], ""), "");
    assert_eq!(f.success(TF, &["forget", "example.org"], ""), "");
    assert_eq!(get(), json!({}));
}

#[test]
fn aws_profile_isolated_atomic_and_secret_safe() {
    let f = Fixture::new();
    let login = ["aws", "login", "--profile", "production"];
    let get = ["aws", "credentials", "--profile", "production"];
    let value = json!({"Version":1,"AccessKeyId":"fake-id","SecretAccessKey":"sensitive-example",
                     "SessionToken":"fake-session","Expiration":"2099-01-01T00:00:00Z"});
    let out = f.run(CLI, &login, &value.to_string());
    assert!(out.status.success() && out.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&out.stderr).contains("sensitive-example"));
    f.failure(CLI, &["aws", "credentials"], "");
    f.failure(CLI, &login, r#"{"SecretAccessKey":"sensitive-example"}"#);
    f.failure(CLI, &login, &value.to_string().replace("2099", "2000"));
    let actual: Value = serde_json::from_str(&f.success(CLI, &get, "")).unwrap();
    assert_eq!(actual, value);
    f.success(
        CLI,
        &login,
        r#"{"AccessKeyId":"new","SecretAccessKey":"new-secret"}"#,
    );
    assert_eq!(
        serde_json::from_str::<Value>(&f.success(CLI, &get, "")).unwrap(),
        json!({"Version":1,"AccessKeyId":"new","SecretAccessKey":"new-secret"})
    );
    f.success(CLI, &["aws", "logout", "--profile", "production"], "");
    f.failure(CLI, &get, "");
}

#[test]
fn cargo_config_preserves_other_providers_and_legacy_path() {
    let f = Fixture::new();
    let path = f.0.path().join(".cargo/config");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let original = "# keep\n[registry]\nglobal-credential-providers = [\"cargo:token\"]\n";
    fs::write(&path, original).unwrap();
    for _ in 0..2 {
        f.success(CLI, &["cargo", "configure", "--yes"], "");
    }
    let text = fs::read_to_string(&path).unwrap();
    assert_eq!(text.matches("cargo-credential-secretspec").count(), 1);
    assert!(text.contains("cargo:token"));
    f.success(CLI, &["cargo", "unconfigure", "--yes"], "");
    assert_eq!(fs::read_to_string(&path).unwrap(), original);
}

#[test]
fn aws_config_preserves_neighbors_and_rejects_collisions() {
    let f = Fixture::new();
    let path = f.0.path().join("aws-config");
    let original = "[default]\r\ncredential_process = other\r\n[profile work]\r\ns3 =\r\n  max_concurrent_requests = 10\r\n";
    fs::write(&path, original).unwrap();
    f.failure(CLI, &["aws", "configure", "--yes"], "");
    f.failure(
        CLI,
        &["aws", "configure", "--profile", "work\n[bad]", "--yes"],
        "",
    );
    for _ in 0..2 {
        f.success(CLI, &["aws", "configure", "--profile", "work", "--yes"], "");
    }
    assert_eq!(
        fs::read_to_string(&path)
            .unwrap()
            .matches("aws credentials --profile work")
            .count(),
        1
    );
    f.success(
        CLI,
        &["aws", "unconfigure", "--profile", "work", "--yes"],
        "",
    );
    assert_eq!(fs::read_to_string(path).unwrap(), original);
}

#[cfg(unix)]
#[test]
fn terraform_manages_only_its_link_and_block_preserving_symlinks() {
    let f = Fixture::new();
    let home = f.0.path();
    let rc = home.join(".terraformrc");
    let file = home.join("real-config");
    std::os::unix::fs::symlink(&file, &rc).unwrap();
    fs::write(&file, "credentials_helper \"other\" {}\n").unwrap();
    f.failure(CLI, &["terraform", "configure", "--yes"], "");
    let original = "disable_checkpoint = true\n";
    fs::write(&file, original).unwrap();
    let link = home.join(".terraform.d/plugins/terraform-credentials-secretspec");
    for _ in 0..2 {
        f.success(CLI, &["terraform", "configure", "--yes"], "");
    }
    assert!(rc.is_symlink() && link.is_symlink());
    assert_eq!(
        fs::read_to_string(&file)
            .unwrap()
            .matches("credentials_helper")
            .count(),
        1
    );
    f.success(CLI, &["terraform", "unconfigure", "--yes"], "");
    assert_eq!(fs::read_to_string(&file).unwrap(), original);
    assert!(!link.is_symlink());
}

#[test]
fn first_store_is_quiet_and_audited_without_the_value() {
    let f = Fixture::new();
    let out = f.run(
        TF,
        &["store", "example.org"],
        r#"{"token":"sensitive-example"}"#,
    );
    assert!(
        out.status.success() && out.stderr.is_empty() && out.stdout.is_empty(),
        "{out:?}"
    );
    let log = fs::read_to_string(f.0.path().join("audit.log")).unwrap();
    assert!(log.contains("example.org") && log.contains("terraform"));
    assert!(!log.contains("sensitive-example"));
}

#[cfg(unix)]
#[test]
fn terraform_leaves_preexisting_plugin_links_alone() {
    let f = Fixture::new();
    let home = f.0.path();
    let link = home.join(".terraform.d/plugins/terraform-credentials-secretspec");
    fs::create_dir_all(link.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(TF, &link).unwrap();
    f.failure(CLI, &["terraform", "configure", "--yes"], "");
    assert!(link.is_symlink());
    assert!(!home.join(".terraformrc").exists());
}

#[test]
fn configuration_requires_consent_and_an_embedded_spec() {
    let f = Fixture::new();
    for tool in ["aws", "cargo", "terraform"] {
        f.failure(CLI, &[tool, "configure"], "");
        f.failure(
            CLI,
            &["--file", "secretspec.toml", tool, "configure", "--yes"],
            "",
        );
    }
    for path in ["aws-config", ".cargo/config.toml", ".terraformrc"] {
        assert!(!f.0.path().join(path).exists());
    }
}

#[test]
fn cargo_rejects_unsupported_versions_and_actions_without_mutating_the_store() {
    let f = Fixture::new();
    let request = |version, kind: &str| {
        json!({"v":version,"kind":kind,
        "registry":{"index-url":"https://example.org/index"},"token":"sensitive-example"})
    };
    let out = f.cargo(vec![
        request(2, "login"),
        request(1, "unknown"),
        request(1, "get"),
    ]);
    for response in &out[..2] {
        assert_eq!(response, &json!({"Err":{"kind":"operation-not-supported"}}));
    }
    assert_eq!(out[2], json!({"Err":{"kind":"not-found"}}));
}

#[test]
fn cargo_keeps_distinct_index_paths_separate() {
    let f = Fixture::new();
    let get = |url: &str| json!({"v":1,"kind":"get","registry":{"index-url":url}});
    for (first, second) in [
        (
            "sparse+https://registry.example.org/index/",
            "sparse+https://registry.example.org/index//",
        ),
        (
            "sparse+https://index.crates.io/",
            "sparse+https://index.crates.io//",
        ),
        (
            "https://registry.example.org/git",
            "https://registry.example.org/git/",
        ),
    ] {
        f.success(CLI, &["cargo", "login", "--index-url", first], "dummy");
        let responses = f.cargo(vec![get(first), get(second)]);
        assert_eq!(responses[0]["Ok"]["token"], "dummy");
        assert_eq!(responses[1]["Err"]["kind"], "not-found");
    }
}

#[test]
fn terraform_compares_idna_names_without_expanding_numeric_labels() {
    let f = Fixture::new();
    f.success(CLI, &["terraform", "login", "127.0.0.1"], "dummy");
    for host in ["127.1", "0x7f000001", "0177.0.0.1", "2130706433"] {
        assert_eq!(f.success(TF, &["get", host], ""), "{}");
    }
    f.success(CLI, &["terraform", "login", "bücher.example:8443"], "dummy");
    assert_eq!(
        f.success(TF, &["get", "xn--bcher-kva.example:8443"], ""),
        r#"{"token":"dummy"}"#
    );
    for host in [
        "",
        "invalid..example",
        "example.org:0",
        "example.org:65536",
        "user@example.org",
        "example.org/path",
    ] {
        f.failure(TF, &["get", host], "");
    }
}

#[test]
fn aws_preserves_indented_options_and_refuses_a_changed_command() {
    let f = Fixture::new();
    let path = f.0.path().join("aws-config");
    let original =
        "[profile work]\n  region = eu-west-2\n  output = json\n[default]\nregion = us-east-1\n";
    fs::write(&path, original).unwrap();
    let configure = ["aws", "configure", "--profile", "work", "--yes"];
    let unconfigure = ["aws", "unconfigure", "--profile", "work", "--yes"];
    f.success(CLI, &configure, "");
    let text = fs::read_to_string(&path).unwrap();
    assert!(text.starts_with("[profile work]\n  region = eu-west-2\n  output = json\n"));
    assert!(text.contains("aws credentials --profile work\n[default]"));
    f.success(CLI, &unconfigure, "");
    assert_eq!(fs::read_to_string(&path).unwrap(), original);
    let modified = text.replace("aws credentials --profile work", "custom-process");
    fs::write(&path, &modified).unwrap();
    f.failure(CLI, &configure, "");
    f.failure(CLI, &unconfigure, "");
    assert_eq!(fs::read_to_string(&path).unwrap(), modified);
}

#[cfg(unix)]
#[test]
fn refresh_managed_paths_after_upgrade_without_overwriting_a_changed_link() {
    let f = Fixture::new();
    let home = f.0.path();
    // Simulate an older installation without copying the debug binaries.
    let marker = |value: &str| {
        use sha2::{Digest, Sha256};
        format!(
            "# Managed by SecretSpec {:x}",
            Sha256::digest(value.as_bytes())
        )
    };
    let path = home.join("aws-config");
    let old = r#"credential_process = "/old/bin/secretspec" aws credentials --profile default"#;
    fs::write(&path, format!("[default]\n{}\n{old}\n", marker(old))).unwrap();
    f.success(CLI, &["aws", "configure", "--yes"], "");
    let refreshed = fs::read_to_string(&path).unwrap();
    assert!(!refreshed.contains("/old/bin"));
    assert_eq!(refreshed.matches("credential_process").count(), 1);
    let rc = home.join(".terraformrc");
    let link = home.join(".terraform.d/plugins/terraform-credentials-secretspec");
    let previous = "/old/bin/terraform-credentials-secretspec";
    fs::create_dir_all(link.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(previous, &link).unwrap();
    fs::write(
        &rc,
        format!(
            "{}\r\ncredentials_helper \"secretspec\" {{\r\n  args = []\r\n}}\r\n",
            marker(previous)
        ),
    )
    .unwrap();
    f.success(CLI, &["terraform", "configure", "--yes"], "");
    assert_eq!(fs::read_link(&link).unwrap(), fs::canonicalize(TF).unwrap());
    let saved = fs::read_to_string(&rc).unwrap();
    fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink("/other/terraform-credentials-secretspec", &link).unwrap();
    for action in ["configure", "unconfigure"] {
        f.failure(CLI, &["terraform", action, "--yes"], "");
    }
    assert_eq!(fs::read_to_string(&rc).unwrap(), saved);
    assert_eq!(
        fs::read_link(&link).unwrap(),
        std::path::Path::new("/other/terraform-credentials-secretspec")
    );
}
