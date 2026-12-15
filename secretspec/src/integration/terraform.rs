//! Terraform CLI host credentials (independent of Terraform provider credentials).
use super::credential::{Credential, MAX_INPUT};
use miette::{IntoDiagnostic, Result, miette};
use secrecy::ExposeSecret;
use serde::Deserialize;
use std::io::{self, Read, Write};
use std::process::ExitCode;

pub(crate) fn hostname(host: &str) -> Result<String> {
    let invalid = || miette!("Expected a Terraform hostname with optional port");
    if host.contains(['/', '@', '?', '#', '\\', '%'])
        || host.contains(char::is_whitespace)
        || host.contains(char::is_control)
        || host.ends_with(':')
    {
        return Err(invalid());
    }
    let url = url::Url::parse(&format!("https://{host}")).map_err(|_| invalid())?;
    Ok(url[url::Position::BeforeHost..url::Position::AfterPort].to_owned())
}

// Reject extensions rather than silently losing parts of a credential on store.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Token {
    token: String,
}

fn run(verb: &str, host: &str, mut input: impl Read, mut output: impl Write) -> Result<()> {
    if verb == "store" {
        let mut bytes = Vec::new();
        input
            .by_ref()
            .take(MAX_INPUT + 1)
            .read_to_end(&mut bytes)
            .into_diagnostic()?;
        if bytes.len() as u64 > MAX_INPUT {
            // Terraform requires reading through EOF even when rejecting a store.
            io::copy(&mut input, &mut io::sink()).into_diagnostic()?;
            return Err(miette!("Terraform credential request too large"));
        }
        let request: Token = serde_json::from_slice(&bytes)
            .map_err(|_| miette!("Expected a Terraform object containing only a token"))?;
        return Credential::new("terraform", &hostname(host)?, verb)?.store(&request.token);
    }
    let credential = Credential::new("terraform", &hostname(host)?, verb)?;
    match verb {
        "get" => {
            let value = match credential.get()? {
                Some(token) => serde_json::json!({"token":token.expose_secret()}),
                None => serde_json::json!({}),
            };
            serde_json::to_writer(&mut output, &value).into_diagnostic()?;
            output.flush().into_diagnostic()
        }
        "forget" => credential.forget().map(|_| ()),
        _ => Err(miette!(
            "Unsupported Terraform credentials helper operation"
        )),
    }
}

pub fn main() -> ExitCode {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [verb, host] = args.as_slice() else {
        eprintln!("Usage: terraform-credentials-secretspec <get|store|forget> HOST");
        return ExitCode::FAILURE;
    };
    match run(verb, host, io::stdin().lock(), io::stdout().lock()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
