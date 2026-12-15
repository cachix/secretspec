//! AWS credential_process version 1. Keep each key pair and its optional
//! session fields in one provider record so a refresh replaces them together.
use super::credential::{Credential, MAX_INPUT, valid_value};
use crate::prompt::CheckedPrompt;
use miette::{IntoDiagnostic, Result, miette};
use secrecy::ExposeSecret;
use serde::{Deserialize, Serialize};
use std::io::{self, IsTerminal, Read, Write};

pub(crate) fn validate_profile(profile: &str) -> Result<()> {
    // This name will be used in both an INI section and a process command.
    if profile.is_empty()
        || profile.starts_with('-')
        || !profile
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.@+-".contains(&b))
    {
        return Err(miette!(
            "Invalid AWS profile name. Use letters, digits or _.@+-"
        ));
    }
    Ok(())
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct Credentials {
    #[serde(default = "version")]
    version: u8,
    access_key_id: String,
    secret_access_key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    session_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expiration: Option<String>,
}

fn version() -> u8 {
    1
}

impl Credentials {
    fn parse(bytes: &[u8]) -> Result<Self> {
        let value: Self = serde_json::from_slice(bytes).map_err(|_| {
            miette!("Expected AWS credential_process JSON with AccessKeyId and SecretAccessKey")
        })?;
        value.validate()?;
        Ok(value)
    }

    fn validate(&self) -> Result<()> {
        if self.version != 1
            || !valid_value(&self.access_key_id)
            || !valid_value(&self.secret_access_key)
            || self.session_token.as_ref().is_some_and(|t| !valid_value(t))
        {
            return Err(miette!("Invalid AWS version 1 credentials"));
        }
        if let Some(expiration) = &self.expiration {
            let time = expiration
                .parse::<jiff::Timestamp>()
                .map_err(|_| miette!("Expected an RFC 3339 expiration time"))?;
            if time <= jiff::Timestamp::now() {
                return Err(miette!("AWS credentials have expired"));
            }
        }
        Ok(())
    }
}

pub(crate) fn login(credential: &Credential) -> Result<()> {
    let value = if io::stdin().is_terminal() {
        let prompt = |message| {
            inquire::Password::new(message)
                .without_confirmation()
                .prompt_checked()
                .into_diagnostic()
        };
        let value = Credentials {
            version: 1,
            access_key_id: prompt("AWS access key ID:")?,
            secret_access_key: prompt("AWS secret access key:")?,
            session_token: None,
            expiration: None,
        };
        value.validate()?;
        value
    } else {
        let mut bytes = Vec::new();
        io::stdin()
            .take(MAX_INPUT + 1)
            .read_to_end(&mut bytes)
            .into_diagnostic()?;
        if bytes.len() as u64 > MAX_INPUT {
            return Err(miette!("AWS credentials too large"));
        }
        Credentials::parse(&bytes)?
    };
    credential.store(&serde_json::to_string(&value).into_diagnostic()?)
}

pub(crate) fn credentials(credential: &Credential) -> Result<()> {
    let stdout = io::stdout();
    if stdout.is_terminal() {
        return Err(miette!(
            "This command is for AWS credential_process. Refusing to print credentials to a terminal."
        ));
    }
    let stored = credential
        .get()?
        .ok_or_else(|| miette!("No AWS credentials found for this profile"))?;
    let value = Credentials::parse(stored.expose_secret().as_bytes())?;
    let mut output = stdout.lock();
    serde_json::to_writer(&mut output, &value).into_diagnostic()?;
    output.flush().into_diagnostic()
}
