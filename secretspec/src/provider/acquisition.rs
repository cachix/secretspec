//! Internal atomic acquisition capability. The registered scheme fixes the acquisition
//! policy. A projection identifies one target within an alias and one returned field.
use super::{Address, ProviderCredentials, ProviderUrl, ProviderValue};
use crate::{Result, SecretBytes, SecretSpecError};
use std::collections::{BTreeMap, HashMap};
use std::io::Write;
use std::time::{SystemTime, UNIX_EPOCH};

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
    pub authenticate: fn(&ProviderUrl, ProviderCredentials) -> Result<Box<dyn Issuer>>,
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
    NotApplied(SecretSpecError),
    Applied {
        handle: SecretBytes,
        error: SecretSpecError,
    },
    Unknown,
}

pub(crate) struct Generation {
    pub fields: HashMap<String, SecretBytes>,
    pub expires_at_unix_ms: Option<u64>,
    pub cleanup_handle: Option<SecretBytes>,
}

/// Owns the client before the first mutation and each handle before validating
/// any fields. Ordinary errors (including later aliases and spawn failures)
/// therefore follow the same cleanup path as a successful child exit.
pub(crate) struct IssuedGenerations {
    client: Box<dyn Issuer>,
    handles: Vec<SecretBytes>,
    earliest_expiration_ms: u64,
}

impl IssuedGenerations {
    pub fn check_expiration(&self) -> Result<()> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| SecretSpecError::ProviderOperationFailed("invalid system clock".into()))?;
        if u128::from(self.earliest_expiration_ms) <= now.as_millis() {
            return Err(SecretSpecError::ProviderOperationFailed(
                "issued generation expired before delivery".into(),
            ));
        }
        Ok(())
    }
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
        groups: BTreeMap<&str, Vec<(&str, &str)>>,
    ) -> Result<(IssuedGenerations, HashMap<String, ProviderValue>)> {
        let mut owner = IssuedGenerations {
            client,
            handles: vec![],
            earliest_expiration_ms: u64::MAX,
        };
        let mut values = HashMap::new();
        for (target, members) in groups {
            let generation = match owner.client.issue(target) {
                Ok(generation) => generation,
                Err(IssueFailure::NotApplied(error)) => return Err(error),
                Err(IssueFailure::Applied { handle, error }) => {
                    owner.handles.push(handle);
                    return Err(error);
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
            let expires = generation.expires_at_unix_ms.ok_or_else(|| {
                SecretSpecError::ProviderOperationFailed(
                    "supervised acquisition requires a known expiration".into(),
                )
            })?;
            owner.earliest_expiration_ms = owner.earliest_expiration_ms.min(expires);
            owner.check_expiration()?;
            for (name, field) in members {
                values.insert(
                    name.to_owned(),
                    ProviderValue::new(
                        generation.fields[field].clone(),
                        generation.expires_at_unix_ms,
                    ),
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
        credentials: &[],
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
        authenticate: |_, _| {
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
                "denied" => {
                    return Err(IssueFailure::NotApplied(
                        SecretSpecError::ProviderOperationFailed("denied".into()),
                    ));
                }
                "undecodable" => {
                    return Err(IssueFailure::Applied {
                        handle,
                        error: SecretSpecError::ProviderOperationFailed(
                            "malformed response".into(),
                        ),
                    });
                }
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
                expires_at_unix_ms: Some(if target == "expired" { 0 } else { u64::MAX }),
                cleanup_handle: Some(handle),
            })
        }

        fn revoke(&self, handle: &SecretBytes) -> Result<()> {
            record(&format!("revoke {}", handle.try_as_utf8()?));
            Ok(())
        }
    }

    fn spec(declarations: &str) -> Secrets {
        let manifest = format!(
            r#"
[project]
name = "orders"
revision = "1.0"
[providers]
db = "test-issuance://"
other = "test-issuance://"
[profiles.default]
{declarations}
"#
        );
        let (config, _) = Spec::from_toml(&manifest).unwrap().into_parts();
        Secrets::new(config, None, None, None).with_reason("test atomic acquisition")
    }

    const USER: &str = r#"DB_USER = { description = "login", providers = ["db"], ref = { item = "orders", field = "username" } }"#;
    const PASSWORD: &str = r#"DB_PASSWORD = { description = "password", providers = ["db"], refs = { db = { item = "orders", field = "password" } } }"#;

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
    fn partial_groups_roll_back_and_lost_replies_are_never_replayed() {
        let _env = crate::tests::scrub_resolution_env();
        for (target, cleaned) in [
            ("partial", true),
            ("undecodable", true),
            ("expired", true),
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
            assert!(secrets.run_command(command).is_err());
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
