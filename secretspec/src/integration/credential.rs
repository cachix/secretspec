//! Single-record stores for native credential protocols. No project discovery:
//! a checkout must never get to choose the provider or redirect a login.
use crate::config::GlobalConfig;
use crate::{CallerContext, NamedResolution, RequireReason, Secret, Secrets, Spec};
use miette::{Result, miette};
use secrecy::SecretString;
use sha2::{Digest, Sha256};

pub(crate) const MAX_INPUT: u64 = 1024 * 1024;

pub(crate) struct Credential {
    pub(crate) secrets: Secrets,
    name: String,
}

impl Credential {
    pub(crate) fn new(tool: &str, target: &str, operation: &str) -> Result<Self> {
        // Include the tool and target in the key too, for flat providers.
        let digest = Sha256::digest(format!("{tool}\0{target}"));
        let id = data_encoding::HEXLOWER.encode(&digest);
        let name = format!("{}_CREDENTIAL_{id}", tool.to_ascii_uppercase());
        let spec = Spec::builder(format!("{tool}-credential-{id}"))
            .require_reason(RequireReason::Never)
            .secret(name.clone(), Secret::required(format!("{tool} credential")))
            .build()
            .map_err(|_| miette!("Failed to build embedded credential spec"))?;
        let path = GlobalConfig::path().map_err(|_| miette!("Cannot locate SecretSpec config"))?;
        let dir = path
            .parent()
            .ok_or_else(|| miette!("Missing config directory"))?;
        let mut secrets = Secrets::from_helper_spec(spec, dir)
            .map_err(|_| miette!("Cannot initialize SecretSpec credential store"))?
            .with_caller(
                CallerContext::new(tool)
                    .with_resource(target)
                    .with_operation(operation),
            );
        secrets.set_profile("default");
        if secrets.configured_default_provider_spec().is_none() {
            return Err(miette!(
                "Choose a default provider with `secretspec config init` first"
            ));
        }
        Ok(Self { secrets, name })
    }

    pub(crate) fn get(&self) -> Result<Option<SecretString>> {
        match self.secrets.resolve_named(&self.name) {
            Ok(NamedResolution::Missing { .. }) => Ok(None),
            Ok(NamedResolution::Resolved(secret)) => secret
                .value
                .filter(|value| valid_value(value))
                .map(|value| Some(SecretString::from(value)))
                .ok_or_else(|| miette!("Stored credential is not valid inline text")),
            _ => Err(miette!("SecretSpec failed to retrieve the credential")),
        }
    }

    pub(crate) fn store(&self, value: &str) -> Result<()> {
        if !valid_value(value) {
            return Err(miette!("Expected a non-empty single-line credential"));
        }
        self.secrets
            .set_text(&self.name, value)
            .map_err(|_| miette!("SecretSpec failed to store the credential"))
    }

    pub(crate) fn forget(&self) -> Result<bool> {
        let deleted = self
            .secrets
            .delete(&self.name)
            .map_err(|_| miette!("SecretSpec failed to delete the credential"))?;
        if self.get()?.is_some() {
            return Err(miette!(
                "Credential still resolves after deletion. Check fallback providers."
            ));
        }
        Ok(deleted)
    }
}

pub(crate) fn valid_value(value: &str) -> bool {
    !value.trim().is_empty() && !value.contains(char::is_control)
}
