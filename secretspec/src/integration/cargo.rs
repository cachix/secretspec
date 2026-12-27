//! Cargo credential provider protocol v1 (newline-delimited JSON).
use super::credential::{Credential, MAX_INPUT};
use crate::prompt::CheckedPrompt;
use miette::{Result, miette};
use secrecy::ExposeSecret;
use serde::Deserialize;
use serde_json::{Value, json};
use std::io::{self, BufRead, Read, Write};
use std::process::ExitCode;
use url::Url;

pub(crate) const CRATES_IO: &str = "https://github.com/rust-lang/crates.io-index";

pub(crate) fn index_url(index: &str) -> Result<String> {
    let (prefix, raw) = match index.strip_prefix("sparse+") {
        Some(url) => ("sparse+", url),
        None => ("", index),
    };
    let invalid =
        || miette!("Expected an HTTP(S) Cargo index URL without user info, query or fragment");
    let url = Url::parse(raw).map_err(|_| invalid())?;
    if !matches!(url.scheme(), "https" | "http")
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || raw.contains(['\\', '@'])
        || raw.contains(char::is_whitespace)
        || raw.contains(char::is_control)
    {
        return Err(invalid());
    }
    // Never collapse empty path segments. For sparse registries only, the
    // final slash is the required separator before config.json.
    let index = url.as_str();
    if prefix.is_empty() {
        return Ok(index.to_owned());
    }
    let base = index.strip_suffix('/').unwrap_or(index);
    if base == "https://index.crates.io" {
        Ok(CRATES_IO.to_owned())
    } else {
        Ok(format!("{prefix}{base}"))
    }
}

#[derive(Deserialize)]
struct Request {
    v: u32,
    kind: String,
    registry: Registry,
    token: Option<String>,
}

#[derive(Deserialize)]
struct Registry {
    #[serde(rename = "index-url")]
    index_url: String,
}

fn handle(request: Request) -> Result<Value> {
    if request.v != 1 || !matches!(request.kind.as_str(), "get" | "login" | "logout") {
        return Ok(json!({"Err":{"kind":"operation-not-supported"}}));
    }
    let Ok(index) = index_url(&request.registry.index_url) else {
        return Ok(json!({"Err":{"kind":"url-not-supported"}}));
    };
    let credential = Credential::new("cargo", &index, &request.kind)?;
    let missing = || json!({"Err":{"kind":"not-found"}});
    match request.kind.as_str() {
        "get" => match credential.get()? {
            Some(token) => Ok(json!({"Ok":{"kind":"get","token":token.expose_secret(),
                "cache":"session","operation_independent":true}})),
            None => Ok(missing()),
        },
        "login" => {
            // Cargo owns stdin. Never try to read a missing token from the protocol pipe.
            let token = match request.token {
                Some(token) => token,
                None => inquire::Password::new(&format!("Token for {index}:"))
                    .without_confirmation()
                    .prompt_checked()
                    .map_err(|_| miette!("Supply a token to cargo login on stdin"))?,
            };
            credential.store(&token)?;
            Ok(json!({"Ok":{"kind":"login"}}))
        }
        _ if credential.forget()? => Ok(json!({"Ok":{"kind":"logout"}})),
        _ => Ok(missing()),
    }
}

fn serve(mut input: impl BufRead, mut output: impl Write) -> io::Result<()> {
    writeln!(output, r#"{{"v":[1]}}"#)?;
    output.flush()?;
    loop {
        let mut line = Vec::new();
        if input
            .by_ref()
            .take(MAX_INPUT + 1)
            .read_until(b'\n', &mut line)?
            == 0
        {
            return Ok(());
        }
        if line.len() as u64 > MAX_INPUT {
            return Err(io::Error::other("Cargo credential request too large"));
        }
        let response = serde_json::from_slice(&line)
            .map_err(|_| miette!("Invalid Cargo credential request"))
            .and_then(handle)
            .unwrap_or_else(|error| json!({"Err":{"kind":"other","message":error.to_string()}}));
        serde_json::to_writer(&mut output, &response)?;
        writeln!(output)?;
        output.flush()?;
    }
}

pub fn main() -> ExitCode {
    if !std::env::args_os().skip(1).eq(["--cargo-plugin"]) {
        eprintln!("Usage: cargo-credential-secretspec --cargo-plugin");
        return ExitCode::FAILURE;
    }
    match serve(io::stdin().lock(), io::stdout().lock()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => {
            eprintln!("Cargo credential protocol failed");
            ExitCode::FAILURE
        }
    }
}
