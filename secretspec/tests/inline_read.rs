use secretspec::{NamedResolution, SecretSpecError, Secrets, Spec};

#[test]
fn read_only_inline_resolution_refuses_generation_and_file_dependencies() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("provider.env");
    let spec = Spec::from_toml(
        r#"
        [project]
        name = "read-only"
        revision = "1.0"
        [profiles.default]
        GENERATED = { description = "Generated if absent", type = "hex", generate = { bytes = 32 } }
        FILE = { description = "File only", as_path = true }
        DERIVED = { description = "Uses a path", composed = "path=${FILE}" }
        ABSENT = { description = "Unprovisioned", required = false }
        "#,
    )
    .unwrap();
    let mut secrets = Secrets::from_spec(spec)
        .unwrap()
        .with_reason("test read".to_owned());
    secrets.set_provider(format!("dotenv://{}", store.display()));
    secrets.set_profile("default");
    assert!(matches!(
        secrets.resolve_named_bytes_read_only("GENERATED"),
        Err(SecretSpecError::ProducedValueWriteRefused(_))
    ));
    assert!(!store.exists());
    assert!(matches!(
        secrets.resolve_named_bytes_read_only("ABSENT"),
        Ok(NamedResolution::Missing { required: false })
    ));
    assert!(matches!(
        secrets.resolve_named_bytes_read_only("UNDECLARED"),
        Ok(NamedResolution::Undeclared)
    ));

    // Materialization is refused for the dependency too, before any
    // backing value is read or any temporary file owner is acquired.
    secrets.set_text("FILE", "fixture").unwrap();
    for name in ["FILE", "DERIVED"] {
        assert!(matches!(
            secrets.resolve_named_bytes_read_only(name),
            Err(SecretSpecError::ProviderOperationFailed(_))
        ));
    }

    secrets.set_text("GENERATED", "already stored").unwrap();
    assert!(matches!(secrets.resolve_named_bytes_read_only("GENERATED"),
        Ok(NamedResolution::Resolved(secret))
            if secret.value.as_ref().unwrap().expose_secret() == b"already stored"));
}

#[test]
fn read_only_inline_resolution_preserves_empty_and_stale_caches() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("store.env");
    let cache = dir.path().join("cache.env");
    let store_uri = toml::Value::String(format!("dotenv://{}", store.display()));
    let cache_uri = toml::Value::String(format!("dotenv://{}", cache.display()));
    let resolver = |max_age| {
        let spec = Spec::from_toml(&format!(r#"
            [project]
            name = "cache-read"
            revision = "1.0"
            [providers]
            cache = {cache_uri}
            source = {{ uri = {store_uri}, cache = {{ provider = "cache", max_age = "{max_age}" }} }}
            [profiles.default]
            TOKEN = {{ description = "cached", providers = ["source"] }}
        "#)).unwrap();
        Secrets::from_spec(spec)
            .unwrap()
            .with_reason("test cache read".to_owned())
    };

    std::fs::write(&store, "TOKEN=first\n").unwrap();
    let original = resolver("8h");
    assert!(matches!(
        original.resolve_named_bytes_read_only("TOKEN"),
        Ok(NamedResolution::Resolved(_))
    ));
    assert!(!cache.exists());
    original.resolve_named_bytes("TOKEN").unwrap();
    let baseline = std::fs::read(&cache).unwrap();

    // A changed cache lifetime invalidates this entry. Read the current value
    // without either deleting the stale envelope or replacing its bytes.
    std::fs::write(&store, "TOKEN=second\n").unwrap();
    assert!(
        matches!(resolver("1h").resolve_named_bytes_read_only("TOKEN"),
        Ok(NamedResolution::Resolved(secret)) if secret.value.as_ref().unwrap().expose_secret() == b"second")
    );
    assert_eq!(std::fs::read(&cache).unwrap(), baseline);
}
