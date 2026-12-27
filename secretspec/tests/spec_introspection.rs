use secretspec::{Profile, Secret, SecretDeclaration, Spec};

#[test]
fn rust_scopes_are_global_and_keep_member_order() {
    let spec = Spec::builder("example")
        .secret("API_KEY", Secret::required("API key"))
        .profile(
            "production",
            Profile::new().secret("TOKEN", Secret::optional("Deployment token")),
        )
        .scope("deploy", ["TOKEN", "API_KEY"])
        .scope("api", ["API_KEY"])
        .build()
        .unwrap();

    assert_eq!(spec.scopes().collect::<Vec<_>>(), ["api", "deploy"]);
    assert_eq!(spec.scope_members("deploy").unwrap(), ["TOKEN", "API_KEY"]);
    assert!(spec.scope_members("unknown").is_none());
    assert_eq!(
        spec.declared_secrets("production")
            .unwrap()
            .collect::<Vec<_>>(),
        ["TOKEN"]
    );
    let token: SecretDeclaration<'_> = spec.declared_secret("production", "TOKEN").unwrap();
    assert_eq!(token.description(), Some("Deployment token"));
    assert_eq!(token.required_setting(), Some(false));
    assert_eq!(
        spec.declared_secret("default", "API_KEY")
            .unwrap()
            .required_setting(),
        Some(true)
    );
}

#[test]
fn local_fields_exclude_defaults_and_inherited_values() {
    let spec = Spec::from_toml(
        r#"
[project]
name = "example"
revision = "1.0"

[profiles.default]
TOKEN = { description = "API token", required = true }
SHARED = { description = "Shared token" }

[profiles.dev]
defaults = { required = false }
TOKEN = { required = false }
LOCAL = { description = "Local token" }

[profiles.ci]
"#,
    )
    .unwrap();

    assert_eq!(spec.scopes().len(), 0);
    assert!(spec.scope_members("missing").is_none());
    assert_eq!(
        spec.secrets("dev").unwrap().collect::<Vec<_>>(),
        ["LOCAL", "SHARED", "TOKEN"]
    );
    assert_eq!(
        spec.declared_secrets("dev").unwrap().collect::<Vec<_>>(),
        ["LOCAL", "TOKEN"]
    );
    assert_eq!(spec.declared_secrets("ci").unwrap().len(), 0);
    assert!(spec.declared_secrets("missing").is_none());
    assert!(spec.declared_secret("missing", "TOKEN").is_none());
    assert!(spec.declared_secret("dev", "SHARED").is_none());
    let token = spec.declared_secret("dev", "TOKEN").unwrap();
    assert_eq!(token.description(), None);
    assert_eq!(token.required_setting(), Some(false));
    assert_eq!(
        spec.declared_secret("dev", "LOCAL")
            .unwrap()
            .required_setting(),
        None
    );
}

#[test]
fn presence_groups_have_no_individual_required_setting() {
    let spec = Spec::builder("example")
        .secret("A", Secret::new("First").at_least_one(["auth"]))
        .secret("B", Secret::new("Second").at_least_one(["auth"]))
        .build()
        .unwrap();
    assert_eq!(
        spec.declared_secret("default", "A")
            .unwrap()
            .required_setting(),
        None
    );
}

#[test]
fn extended_scopes_are_visible_but_parent_secrets_are_not_local() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("base.toml"),
        r#"
[project]
name = "example"
revision = "1.0"
[profiles.default]
TOKEN = { description = "Parent token" }
[scopes.api]
secrets = ["TOKEN"]
"#,
    )
    .unwrap();
    let path = dir.path().join("secretspec.toml");
    std::fs::write(
        &path,
        r#"
[project]
name = "example"
revision = "1.0"
extends = ["base.toml"]
[profiles.default]
LOCAL = { description = "Child token" }
"#,
    )
    .unwrap();

    let spec = Spec::try_from(path.as_path()).unwrap();
    assert_eq!(spec.scopes().collect::<Vec<_>>(), ["api"]);
    assert_eq!(spec.scope_members("api").unwrap(), ["TOKEN"]);
    assert_eq!(
        spec.declared_secrets("default")
            .unwrap()
            .collect::<Vec<_>>(),
        ["LOCAL"]
    );
    assert!(spec.declared_secret("default", "TOKEN").is_none());

    let edited = spec
        .into_builder()
        .add_secret("default", "TOKEN", Secret::optional("Child override"))
        .build()
        .unwrap();
    assert_eq!(
        edited
            .declared_secret("default", "TOKEN")
            .unwrap()
            .description(),
        Some("Child override")
    );
}
