//! Credential reads during issuance run with explicit, per-alias environment inputs.
use super::env::{EnvConfig, EnvProvider};
use super::file::{FileConfig, FileProvider};
use super::systemd_credential::{
    CREDENTIALS_DIRECTORY_ENV, SystemdCredentialConfig, SystemdCredentialProvider,
};
use super::{Address, Provider, flat_item, provider_url_from_spec};
use crate::{Result, SecretBytes, SecretSpecError};
use std::collections::BTreeSet;
use std::ffi::OsString;

/// Issuers must use this view for inherited authentication inputs. SDK clients
/// must disable implicit environment/endpoint discovery and credential fallback.
pub(crate) struct BootstrapEnvironment<'a> {
    permitted: &'a BTreeSet<String>,
    consumed: BTreeSet<String>,
}

impl<'a> BootstrapEnvironment<'a> {
    pub fn new(permitted: &'a BTreeSet<String>) -> Self {
        Self {
            permitted,
            consumed: BTreeSet::new(),
        }
    }

    pub fn into_names(self) -> BTreeSet<String> {
        self.consumed
    }

    fn read(&mut self, name: &str) -> Option<OsString> {
        let value = std::env::var_os(name)?;
        self.consumed.insert(name.to_owned());
        Some(value)
    }

    /// The issuer sees only explicitly permitted names and receives raw bytes.
    #[cfg_attr(not(test), allow(dead_code, reason = "used by issuer implementations"))]
    pub fn credential(&mut self, name: &str) -> Option<SecretBytes> {
        if self.permitted.contains(name) {
            self.read(name)
                .map(|value| SecretBytes::from_vec(value.into_encoded_bytes()))
        } else {
            None
        }
    }
}

/// A source whose credential location can be pinned before I/O and whose
/// complete ambient input is known. Additional source types must account for
/// SDK and subprocess authentication as well as environment reads in Rust.
pub(crate) enum BootstrapSource {
    Env(String),
    Systemd,
    File(FileProvider),
}

impl BootstrapSource {
    pub fn plan(spec: &str, address: Address<'_>) -> Result<Self> {
        let url = provider_url_from_spec(spec)?;
        super::reject_uri_credential(&url)?;
        match url.scheme() {
            "env" => {
                let provider = EnvProvider::new(EnvConfig::try_from(&url)?);
                let name = flat_item(&provider, address)?;
                if name.is_empty() || name.contains(['=', '\0']) {
                    return Err(SecretSpecError::ProviderOperationFailed(
                        "invalid issuer credential environment name".into(),
                    ));
                }
                Ok(Self::Env(name.into_owned()))
            }
            "systemd-credential" => {
                SystemdCredentialConfig::try_from(&url)?;
                Ok(Self::Systemd)
            }
            "file" => {
                let config = FileConfig::try_from(&url)?;
                if !config.directory.is_absolute() || !matches!(address, Address::Native(_)) {
                    return Err(SecretSpecError::ProviderOperationFailed(
                        "file issuer credentials require an absolute directory and a pinned ref"
                            .into(),
                    ));
                }
                Ok(Self::File(FileProvider::new(config)))
            }
            _ => Err(SecretSpecError::ProviderOperationFailed(
                "this provider does not support tracked issuer credential reads".into(),
            )),
        }
    }

    #[cfg(any(feature = "cli", test))]
    pub fn check_writable(&self, address: Address<'_>) -> Result<()> {
        match self {
            Self::File(provider) => provider.check_writable(address),
            Self::Env(_) | Self::Systemd => Err(SecretSpecError::ProviderOperationFailed(
                "the issuer's credential source is read-only".into(),
            )),
        }
    }

    pub fn read(
        &self,
        address: Address<'_>,
        env: &mut BootstrapEnvironment<'_>,
    ) -> Result<Option<SecretBytes>> {
        match self {
            Self::Env(name) => Ok(env
                .read(name)
                .map(|v| SecretBytes::from_vec(v.into_encoded_bytes()))),
            Self::Systemd => {
                let directory = env.read(CREDENTIALS_DIRECTORY_ENV).map(Into::into);
                SystemdCredentialProvider::with_directory(directory).get(address)
            }
            Self::File(provider) => provider.get(address),
        }
    }
}
