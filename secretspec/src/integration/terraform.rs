//! Terraform CLI host credentials (independent of Terraform provider credentials).
use super::credential::{Credential, MAX_INPUT};
use miette::{IntoDiagnostic, Result, miette};
use secrecy::ExposeSecret;
use serde::Deserialize;
use std::io::{self, Read, Write};
use std::process::ExitCode;

pub(crate) fn hostname(host: &str) -> Result<String> {
    let invalid = || miette!("Expected a Terraform hostname with optional port");
    // Terraform compares IDNA names, not browser-style URLs. In particular,
    // a numeric label like 127.1 must not select the token for 127.0.0.1.
    let (name, port) = match host.split_once(':') {
        Some((name, port)) if port.bytes().all(|b| b.is_ascii_digit()) => {
            (name, port.parse::<u16>().map_err(|_| invalid())?)
        }
        Some(_) => return Err(invalid()),
        None => (host, 443),
    };
    let name = idna::domain_to_ascii_strict(name).map_err(|_| invalid())?;
    match port {
        0 => Err(invalid()),
        443 => Ok(name),
        _ => Ok(format!("{name}:{port}")),
    }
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
