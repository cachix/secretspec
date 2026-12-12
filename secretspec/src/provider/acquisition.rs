//! Internal atomic acquisition capability. The registered scheme fixes the acquisition
//! policy. A projection identifies one target within an alias and one returned field.
use super::bootstrap::BootstrapEnvironment;
use super::{Address, ProviderCredentials, ProviderUrl, ProviderValue};
use crate::supervision::{Expiration, RunDeadline, Timestamp};
use crate::{Result, SecretBytes, SecretSpecError};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Write;

#[derive(Debug)]
pub(crate) struct Projection {
    /// Provider-defined identity including every effective issuance parameter
    /// that can vary within this alias. Must contain no credentials.
    pub target: String,
    pub field: String,
}

pub(crate) struct Registration {
    pub scheme: &'static str,
    pub credentials: &'static [&'static str],
    pub outputs: &'static [&'static str],
    /// Pure and non-interactive. Validate provider options and coordinates here.
    pub plan: fn(&ProviderUrl, Address<'_>) -> Result<Projection>,
    /// Returns a client bound to a single authenticated principal/grant.
    /// Any authentication authority it owns is released with the client.
    /// Bind exclusively to the planned endpoint. Read ambient credentials through
    /// the supplied environment view before returning the authenticated client.
    pub authenticate: fn(
        &ProviderUrl,
        ProviderCredentials,
        &mut BootstrapEnvironment<'_>,
    ) -> Result<Box<dyn Issuer>>,
}

#[linkme::distributed_slice]
pub(crate) static ISSUERS: [Registration];

pub(crate) fn registration(spec: &str) -> Option<&'static Registration> {
    let (scheme, _) = super::registry::split_spec(spec);
    ISSUERS.iter().find(|entry| entry.scheme == scheme)
}

/// All groups issued with this client share its authenticated principal. The client
/// and its generations belong to this resolution only. No cross-client cache lookup.
pub(crate) trait Issuer: Send + Sync {
    /// Dispatch once. On a lost reply report an uncertain outcome. A provider with
    /// a partial response must preserve its cleanup handle even when decoding fails.
    fn issue(&self, target: &str) -> std::result::Result<Generation, IssueFailure>;

    /// Called once per owned handle, including on an incomplete generation.
    fn revoke(&self, handle: &SecretBytes) -> Result<()>;
}

/// A definitely rejected request, a created resource with a usable cleanup
/// handle, or a dispatched operation for which no handle was recovered.
#[cfg_attr(
    not(test),
    allow(dead_code, reason = "constructed by issuer implementations")
)]
pub(crate) enum IssueFailure {
    // Keep backend diagnostics out of the public error path. Responses may
    // echo an authentication credential, a partial output or a cleanup handle.
    NotApplied,
    Applied { handle: SecretBytes },
    Unknown,
}

pub(crate) struct Generation {
    pub fields: HashMap<String, SecretBytes>,
    pub expiration: Expiration,
    /// Set only when expiry of the parent also invalidates this generation.
    pub invalidating_parent_expires_at_unix_ms: Option<u64>,
    pub cleanup_handle: Option<SecretBytes>,
}

/// Owns the client before the first mutation and each handle before validating
/// any fields. Ordinary errors (including later aliases and spawn failures)
/// therefore follow the same cleanup path as a successful child exit.
pub(crate) struct IssuedGenerations {
    client: Box<dyn Issuer>,
    handles: Vec<SecretBytes>,
    pub bootstrap_env_names: BTreeSet<String>,
    pub deadline: Option<RunDeadline>,
}

impl Drop for IssuedGenerations {
    fn drop(&mut self) {
        for handle in self.handles.drain(..).rev() {
            if self.client.revoke(&handle).is_err() {
                let _ = writeln!(
                    std::io::stderr().lock(),
                    "Warning: dynamic credential cleanup could not be confirmed"
                );
            }
        }
    }
}

impl Registration {
    pub fn acquire(
        &self,
        client: Box<dyn Issuer>,
        bootstrap_env_names: BTreeSet<String>,
        policy: &crate::config::IssuancePolicy,
        groups: BTreeMap<&str, Vec<(&str, &str)>>,
    ) -> Result<(IssuedGenerations, HashMap<String, ProviderValue>)> {
        let mut owner = IssuedGenerations {
            client,
            handles: vec![],
            bootstrap_env_names,
            deadline: None,
        };
        let mut values = HashMap::new();
        for (target, members) in groups {
            let request = Timestamp::now()?;
            let generation = match owner.client.issue(target) {
                Ok(generation) => generation,
                Err(IssueFailure::NotApplied) => {
                    return Err(SecretSpecError::ProviderOperationFailed(
                        "dynamic issuance failed before creating a credential".into(),
                    ));
                }
                Err(IssueFailure::Applied { handle }) => {
                    owner.handles.push(handle);
                    return Err(SecretSpecError::ProviderOperationFailed(
                        "issuer created a credential but could not deliver it".into(),
                    ));
                }
                Err(IssueFailure::Unknown) => {
                    return Err(SecretSpecError::ProviderOperationFailed(
                        "dynamic issuance outcome is unknown; a credential may remain active"
                            .into(),
                    ));
                }
            };
            owner.handles.extend(generation.cleanup_handle);
            if generation.fields.len() != self.outputs.len()
                || self
                    .outputs
                    .iter()
                    .any(|field| !generation.fields.contains_key(*field))
            {
                return Err(SecretSpecError::ProviderOperationFailed(
                    "issuer returned an incomplete or unexpected output set".into(),
                ));
            }
            let expires = generation
                .expiration
                .resolve(request, generation.invalidating_parent_expires_at_unix_ms)?;
            let deadline = RunDeadline::new(expires, policy);
            let deadline = owner
                .deadline
                .map_or(deadline, |prior| prior.combine(deadline));
            deadline.check_start()?;
            owner.deadline = Some(deadline);
            for (name, field) in members {
                values.insert(
                    name.to_owned(),
                    ProviderValue::new(generation.fields[field].clone(), Some(expires.unix_ms())),
                );
            }
        }
        Ok((owner, values))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Secrets, Spec};
    use std::cell::RefCell;

    // The coordinator owns each issuer on the calling thread. Each test has
    // an independent backend transcript, including repeated sessions in a test.
    thread_local! {
        static EVENTS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    }

    fn record(action: &str) -> usize {
        EVENTS.with_borrow_mut(|events| {
            events.push(action.into());
            events.len()
        })
    }

    fn events() -> Vec<String> {
        EVENTS.with_borrow(Clone::clone)
    }

    #[linkme::distributed_slice(ISSUERS)]
    static FAKE: Registration = Registration {
        scheme: "test-issuance",
        credentials: &["token"],
        outputs: &["username", "password"],
        plan: |_, address| {
            let Address::Native(address) = address else {
                return Err(SecretSpecError::ProviderOperationFailed(
                    "expected native target".into(),
                ));
            };
            Ok(Projection {
                target: address.item.clone(),
                field: address.field.clone().unwrap_or_default(),
            })
        },
        authenticate: |url, credentials, env| {
            if url.host().as_deref() == Some("authenticated") {
                assert_eq!(
                    credentials.get("token"),
                    Some(&SecretBytes::from_utf8("operator token"))
                );
                assert_eq!(
                    env.credential("SS_ISSUER_PARENT"),
                    Some(SecretBytes::from_utf8("parent identity"))
                );
                assert!(env.credential("SS_ISSUER_UNRELATED").is_none());
            }
            let grant = record("login");
            Ok(Box::new(FakeIssuer(grant)))
        },
    };

    struct FakeIssuer(usize);

    impl Issuer for FakeIssuer {
        fn issue(&self, target: &str) -> std::result::Result<Generation, IssueFailure> {
            let serial = record(&format!("issue {target}"));
            let handle = SecretBytes::from_utf8(target);
            match target {
                "lost" => return Err(IssueFailure::Unknown),
                "denied" => return Err(IssueFailure::NotApplied),
                "undecodable" => return Err(IssueFailure::Applied { handle }),
                _ => {}
            }
            let mut fields = HashMap::new();
            for name in FAKE.outputs {
                if target != "partial" || *name == "username" {
                    fields.insert(
                        (*name).into(),
                        SecretBytes::from_utf8(format!("{}-{serial}-{name}", self.0)),
                    );
                }
            }
            Ok(Generation {
                fields,
                expiration: match target {
                    "expired" => Expiration::At(0),
                    "unknown" => Expiration::Unknown,
                    "short" => Expiration::After(std::time::Duration::from_secs(2)),
                    _ => Expiration::After(std::time::Duration::from_secs(300)),
                },
                invalidating_parent_expires_at_unix_ms: (target == "parent").then_some(0),
                cleanup_handle: Some(handle),
            })
        }

        fn revoke(&self, handle: &SecretBytes) -> Result<()> {
            record(&format!("revoke {}", handle.try_as_utf8()?));
            Ok(())
        }
    }

    fn spec(declarations: &str) -> Secrets {
        let global = r#"
[defaults.providers]
db = "test-issuance://"
other = "test-issuance://"
[issuance.db]
targets = ["orders", "worker", "partial", "undecodable", "expired", "unknown", "parent", "short", "lost", "denied", "already-issued"]
[issuance.other]
targets = ["orders"]
"#;
        configured(declarations, "", global)
    }

    fn configured(declarations: &str, providers: &str, global: &str) -> Secrets {
        let manifest = format!(
            r#"
[project]
name = "orders"
revision = "1.0"
[profiles.default]
{declarations}
{providers}
"#
        );
        let (config, _) = Spec::from_toml(&manifest).unwrap().into_parts();
        Secrets::new(config, Some(toml::from_str(global).unwrap()), None, None)
            .with_reason("test atomic acquisition")
    }

    const USER: &str = r#"DB_USER = { description = "login", providers = ["db"], ref = { item = "orders", field = "username" } }"#;
    const PASSWORD: &str = r#"DB_PASSWORD = { description = "password", providers = ["db"], refs = { db = { item = "orders", field = "password" } } }"#;

    const GRANT: &str = r#"
[defaults.providers.db]
uri = "test-issuance://authenticated"
credentials = { token = { provider = "bootstrap", ref = { item = "SS_ISSUER_TOKEN" } } }
[defaults.providers]
bootstrap = "env://"
[issuance.db]
targets = ["orders"]
ambient_env = ["SS_ISSUER_PARENT", "SS_ISSUER_UNUSED"]
"#;

    #[test]
    fn login_checks_the_operator_destination_before_offering_a_prompt() {
        let _lock = crate::tests::scrub_resolution_env();
        let directory = tempfile::tempdir().unwrap();
        let location = url::Url::from_directory_path(directory.path()).unwrap();
        let trusted = GRANT.replace("env://", location.as_str());
        let project = trusted.replace("defaults.providers", "providers");
        for (providers, global) in [
            (project.clone(), ""),
            (
                project.replace("://authenticated", "://elsewhere"),
                trusted.as_str(),
            ),
            (project.replace("SS_ISSUER_TOKEN", "another-item"), &trusted),
            ("[providers]\nbootstrap = 'file:./project'".into(), &trusted),
        ] {
            let secrets = configured(USER, &providers, global);
            assert!(secrets.declared_provider_credentials("db").is_err());
        }
        let readonly = configured(USER, "", GRANT);
        assert!(
            readonly
                .declared_provider_credentials("db")
                .unwrap_err()
                .to_string()
                .contains("read-only")
        );
        let secrets = configured(USER, "", &trusted);
        let credentials = secrets.declared_provider_credentials("db").unwrap();
        assert_eq!(credentials.len(), 1);
        assert_eq!(
            credentials[0].1.reference.as_ref().unwrap().item,
            "SS_ISSUER_TOKEN"
        );
        assert!(events().is_empty());
    }

    #[test]
    fn issuer_credentials_cannot_be_read_through_the_storage_broker() {
        let _lock = crate::tests::scrub_resolution_env();
        let _token = crate::tests::EnvVarGuard::set("SS_ISSUER_TOKEN", "operator token");
        let secrets = configured(USER, "", GRANT);
        assert!(
            secrets
                .resolve_provider_credentials("db", "default")
                .is_err()
        );
        assert!(events().is_empty());
    }

    #[test]
    fn preflights_every_grant_before_reading_any_bootstrap_credential() {
        let _lock = crate::tests::scrub_resolution_env();
        let other = USER
            .replace("DB_USER", "LATER")
            .replace(r#""db""#, r#""other""#);
        let all = format!("{USER}\n{other}");
        let project_only = GRANT.replace("defaults.providers", "providers");
        let project_override = |from: &str, to: &str| {
            project_only
                .split("[issuance.db]")
                .next()
                .unwrap()
                .replace(from, to)
        };
        for (declarations, project, operator) in [
            (USER.to_string(), project_only.clone(), ""),
            (USER.replace("orders", "admin"), String::new(), GRANT),
            (
                USER.to_string(),
                project_override("://authenticated", "://elsewhere"),
                GRANT,
            ),
            (
                USER.to_string(),
                project_override("SS_ISSUER_TOKEN", "OTHER_TOKEN"),
                GRANT,
            ),
            (
                USER.to_string(),
                r#"[providers]
bootstrap = "systemd-credential://""#
                    .into(),
                GRANT,
            ),
            (
                all,
                r#"[providers]
other = "test-issuance://elsewhere""#
                    .into(),
                GRANT,
            ),
        ] {
            let mut secrets = configured(&declarations, &project, operator);
            let (logger, lines) = crate::audit::test_support::collecting_logger();
            secrets.set_audit_for_test(logger);
            let error = secrets.run_command(vec!["unused".into()]).unwrap_err();
            assert!(
                error.to_string().contains("issuer authorization denied"),
                "{error}"
            );
            assert!(events().is_empty());
            assert!(
                lines
                    .lock()
                    .unwrap()
                    .iter()
                    .all(|line| !line.contains(r#""credential""#))
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn run_scrubs_consumed_issuer_and_source_inputs_then_applies_declared_values() {
        use crate::tests::EnvVarGuard;
        let _lock = crate::tests::scrub_resolution_env();
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(directory.path().join("SS_ISSUER_TOKEN"), "operator token").unwrap();
        let _dir = EnvVarGuard::set("CREDENTIALS_DIRECTORY", directory.path());
        let _token = EnvVarGuard::set("SS_ISSUER_TOKEN", "operator token");
        let _parent = EnvVarGuard::set("SS_ISSUER_PARENT", "parent identity");
        let _unused = EnvVarGuard::set("SS_ISSUER_UNUSED", "permitted but unused");
        let _other = EnvVarGuard::set("SS_ISSUER_UNRELATED", "outside issuer policy");
        for (source, assertions) in [
            (
                "env://",
                r#"test -z "${SS_ISSUER_TOKEN+x}" && test -n "$CREDENTIALS_DIRECTORY""#,
            ),
            (
                "systemd-credential://",
                r#"test -z "${CREDENTIALS_DIRECTORY+x}" && test "$SS_ISSUER_TOKEN" = "operator token""#,
            ),
            (
                &format!("file://{}", directory.path().display()),
                r#"test -n "$CREDENTIALS_DIRECTORY" && test -n "$SS_ISSUER_TOKEN""#,
            ),
        ] {
            let global = GRANT.replace("env://", source);
            let secrets = configured(USER, "", &global);
            let script = format!(
                r#"{assertions} && test -z "${{SS_ISSUER_PARENT+x}}" && test "$SS_ISSUER_UNUSED" = "permitted but unused" && test "$SS_ISSUER_UNRELATED" = "outside issuer policy" && test -n "$DB_USER""#
            );
            assert_eq!(run(&secrets, &script).unwrap(), 0);
        }
        let secrets = configured(
            &format!(
                "{USER}\n{}",
                PASSWORD.replace("DB_PASSWORD", "SS_ISSUER_TOKEN")
            ),
            "",
            GRANT,
        );
        assert_eq!(run(&secrets, r#"test "${SS_ISSUER_TOKEN%-password}" = "${DB_USER%-username}" && test -z "${SS_ISSUER_PARENT+x}""#).unwrap(), 0);
        assert_eq!(
            std::env::var("SS_ISSUER_PARENT").unwrap(),
            "parent identity"
        );
    }

    #[test]
    fn project_cannot_convert_an_operator_issuer_into_a_storage_route() {
        let _lock = crate::tests::scrub_resolution_env();
        for (project, message) in [
            (
                "[providers]\ndb = 'env://'",
                "cannot be redirected to storage",
            ),
            (
                "[providers.db]\nfallback = ['env']\ncache = {provider='dotenv', max_age='1h'}",
                "cannot use a storage cache",
            ),
        ] {
            let secrets = configured(USER, project, GRANT);
            let error = secrets.run_command(vec!["unused".into()]).unwrap_err();
            assert!(error.to_string().contains(message), "{error}");
            assert!(events().is_empty());
        }
    }

    #[test]
    fn credential_source_errors_keep_inherited_values_out_of_diagnostics_and_audit() {
        let _lock = crate::tests::scrub_resolution_env();
        let private_path = "private-bootstrap-location";
        let _directory = crate::tests::EnvVarGuard::set("CREDENTIALS_DIRECTORY", private_path);
        let mut secrets = configured(USER, "", &GRANT.replace("env://", "systemd-credential://"));
        let (logger, lines) = crate::audit::test_support::collecting_logger();
        secrets.set_audit_for_test(logger);
        let error = secrets.run_command(vec!["unused".into()]).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("could not read issuer credential 'token'")
        );
        assert!(!format!("{error} {error:?}").contains(private_path));
        let log = lines.lock().unwrap().join("\n");
        assert!(log.contains(r#""credential""#));
        assert!(!log.contains(private_path));
        assert!(events().is_empty());
    }

    #[test]
    fn rejects_untracked_or_project_relative_sources_before_authentication() {
        let _lock = crate::tests::scrub_resolution_env();
        for (source, message) in [
            ("dotenv://", "tracked issuer credential reads"),
            ("file:./tokens", "absolute directory"),
        ] {
            let secrets = configured(USER, "", &GRANT.replace("env://", source));
            let error = secrets.run_command(vec!["unused".into()]).unwrap_err();
            assert!(error.to_string().contains(message), "{error}");
            assert!(events().is_empty());
        }
    }

    #[test]
    fn inspection_validates_fields_without_authentication() {
        let _env = crate::tests::scrub_resolution_env();
        let secrets = spec(&format!("{USER}\n{PASSWORD}"));
        let report = secrets.report().unwrap();
        assert!(report.all_required_present());
        assert_eq!(report.secrets.len(), 2);
        assert!(report.secrets.iter().all(|secret| secret.issuable));
        let mut output = Vec::new();
        secrets.check_with_writer(true, &mut output).unwrap();
        assert!(
            String::from_utf8(output)
                .unwrap()
                .contains("issuable, unchecked")
        );
        assert!(
            spec(&PASSWORD.replace("field = \"password\"", "field = \"typo\""))
                .report()
                .is_err()
        );
        assert!(events().is_empty());
    }

    #[test]
    fn stored_reads_and_interactive_ipc_cannot_dispatch_an_issuance() {
        let _env = crate::tests::scrub_resolution_env();
        let secrets = spec(USER);
        assert!(secrets.resolve_named_bytes("DB_USER").is_err());
        #[cfg(feature = "cli")]
        {
            let purpose = crate::secrets::IpcAuditPurpose {
                consumer: "test".into(),
                operation: "get".into(),
                host: None,
                path: None,
            };
            assert!(
                secrets
                    .resolve_named_owned_for_ipc("DB_USER", purpose, true)
                    .is_err()
            );
        }
        let mut overridden = spec(USER);
        overridden.set_provider("env");
        assert!(overridden.report().is_err());
        assert!(events().is_empty());
    }

    #[test]
    fn storage_caches_cannot_satisfy_an_acquisition() {
        let _env = crate::tests::scrub_resolution_env();
        let manifest = USER.replace("[\"db\"]", "[\"cached\"]");
        let secrets = spec(&format!(
            "{manifest}\n[providers.cached]\nfallback = ['db']\ncache = {{ provider = 'dotenv://', max_age = '1h' }}"
        ));
        assert!(
            secrets
                .report()
                .unwrap_err()
                .to_string()
                .contains("storage cache")
        );
        assert!(events().is_empty());
    }

    #[cfg(unix)]
    fn run(secrets: &Secrets, script: &str) -> Result<i32> {
        secrets.run_command(vec!["sh".into(), "-c".into(), script.into()])
    }

    #[cfg(unix)]
    #[test]
    fn one_generation_per_target_within_an_authenticated_session() {
        let _env = crate::tests::scrub_resolution_env();
        let secrets = spec(&format!(
            "{USER}\n{PASSWORD}\nOTHER = {{description='other role',providers=['db'],ref={{item='worker',field='username'}}}}"
        ));
        let script = r#"test "${DB_USER%-username}" = "${DB_PASSWORD%-password}" && test "${OTHER%-username}" != "${DB_USER%-username}""#;
        assert_eq!(run(&secrets, script).unwrap(), 0);
        assert_eq!(run(&secrets, script).unwrap(), 0);
        assert_eq!(
            events(),
            [
                "login",
                "issue orders",
                "issue worker",
                "revoke worker",
                "revoke orders"
            ]
            .repeat(2)
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_scoped_composition_uses_only_its_dependency_group() {
        let _env = crate::tests::scrub_resolution_env();
        let mut secrets = spec(&format!(
            r#"{USER}
{PASSWORD}
DSN = {{ description = "connection", composed = "${{DB_USER}}:${{DB_PASSWORD}}" }}
UNUSED = {{ description = "other role", providers = ["db"], ref = {{item="lost",field="username"}} }}
[scopes.app]
secrets = ["DSN"]"#
        ));
        secrets.set_scope("app");
        let report = secrets.report().unwrap();
        assert_eq!(report.secrets.len(), 1);
        assert!(report.secrets[0].issuable);
        assert!(events().is_empty());
        assert_eq!(run(&secrets, r#"test "$DSN" = "1-2-username:1-2-password" && test -z "${DB_USER+x}${DB_PASSWORD+x}""#).unwrap(), 0);
        assert_eq!(events(), ["login", "issue orders", "revoke orders"]);
    }

    #[cfg(unix)]
    #[test]
    fn distinct_aliases_do_not_share_an_authenticated_generation() {
        let _env = crate::tests::scrub_resolution_env();
        let secrets = spec(&format!("{USER}\n{}", PASSWORD.replace("db", "other")));
        assert_eq!(
            run(
                &secrets,
                r#"test "${DB_USER%-username}" != "${DB_PASSWORD%-password}""#
            )
            .unwrap(),
            0
        );
        assert_eq!(events().iter().filter(|e| *e == "login").count(), 2);
        assert_eq!(events().iter().filter(|e| *e == "issue orders").count(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn run_terminates_the_child_and_revokes_after_graceful_exit() {
        let _lock = crate::tests::scrub_resolution_env();
        let global = r#"
[defaults.providers]
db = "test-issuance://"
[issuance.db]
targets = ["short"]
startup_reserve_ms = 100
shutdown_grace_ms = 850
"#;
        let secrets = configured(&USER.replace("orders", "short"), "", global);
        let temp = tempfile::tempdir().unwrap();
        let marker = temp.path().join("stopped");
        let script = r#"trap 'echo stopped > "$1"; exit 0' TERM
            for i in 1 2 3 4 5 6 7 8 9 10 11 12; do sleep 0.25; done"#;
        let error = secrets
            .run_command(vec![
                "sh".into(),
                "-c".into(),
                script.into(),
                "sh".into(),
                marker.to_str().unwrap().into(),
            ])
            .unwrap_err();
        assert!(error.to_string().contains("shutdown deadline"), "{error}");
        assert_eq!(std::fs::read_to_string(marker).unwrap(), "stopped\n");
        assert_eq!(events(), ["login", "issue short", "revoke short"]);
    }

    #[cfg(unix)]
    #[test]
    fn rechecks_combined_reserves_before_spawn_and_cleans_up_every_alias() {
        let _lock = crate::tests::scrub_resolution_env();
        let global = r#"
[defaults.providers]
db = "test-issuance://"
other = "test-issuance://"
[issuance.db]
targets = ["short"]
startup_reserve_ms = 100
shutdown_grace_ms = 100
[issuance.other]
targets = ["orders"]
"#;
        let declarations = format!(
            "{}\n{}",
            USER.replace("orders", "short"),
            PASSWORD.replace("db", "other")
        );
        let secrets = configured(&declarations, "", global);
        let error = run(&secrets, "exit 0").unwrap_err();
        assert!(
            error.to_string().contains("startup and shutdown reserves"),
            "{error}"
        );
        assert!(events().contains(&"revoke short".to_string()));
        assert!(events().contains(&"revoke orders".to_string()));
    }

    #[cfg(unix)]
    #[test]
    fn partial_groups_roll_back_and_lost_replies_are_never_replayed() {
        let _env = crate::tests::scrub_resolution_env();
        for (target, cleaned) in [
            ("partial", true),
            ("undecodable", true),
            ("expired", true),
            ("unknown", true),
            ("parent", true),
            ("short", true),
            ("lost", false),
            ("denied", false),
        ] {
            EVENTS.with_borrow_mut(Vec::clear);
            let secrets = spec(&format!(
                "{}\n{}",
                USER.replace("orders", "already-issued"),
                PASSWORD.replace("orders", target)
            ));
            let temp = tempfile::tempdir().unwrap();
            let marker = temp.path().join("child-started");
            let command = vec![
                "sh".into(),
                "-c".into(),
                r#": > "$1""#.into(),
                "sh".into(),
                marker.to_str().unwrap().into(),
            ];
            let error = secrets.run_command(command).unwrap_err();
            if target == "undecodable" {
                assert!(error.to_string().contains("could not deliver"));
                assert!(!format!("{error} {error:?}").contains(target));
            }
            assert!(!marker.exists());
            let mut expected = vec![
                "login".to_owned(),
                "issue already-issued".into(),
                format!("issue {target}"),
            ];
            if cleaned {
                expected.push(format!("revoke {target}"));
            }
            expected.push("revoke already-issued".into());
            assert_eq!(events(), expected);
        }
    }

    #[cfg(unix)]
    #[test]
    fn refuses_split_fallback_before_dispatch_and_revokes_on_spawn_failure() {
        let _env = crate::tests::scrub_resolution_env();
        let secrets = spec(&format!(
            "{USER}\n{}",
            PASSWORD.replace("[\"db\"]", "[\"db\", \"env\"]")
        ));
        assert!(run(&secrets, "exit 0").is_err());
        assert!(events().is_empty());
        assert!(
            spec(USER)
                .run_command(vec!["/nonexistent/secretspec-acquisition-test".into()])
                .is_err()
        );
        assert_eq!(events(), ["login", "issue orders", "revoke orders"]);
    }
}
