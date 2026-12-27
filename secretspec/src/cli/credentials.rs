//! User-facing lifecycle for credential helpers that use embedded specs.
mod configure;

use super::TypedArgs;
use crate::CallerContext;
use crate::integration::{
    aws, cargo,
    credential::{Credential, MAX_INPUT},
    terraform,
};
use crate::prompt::CheckedPrompt;
use clap::{Args, Subcommand};
use miette::{IntoDiagnostic, Result, miette};
use std::io::{self, IsTerminal, Read};

#[derive(Args)]
pub(super) struct Confirm {
    /// Confirm the configuration change without prompting
    #[arg(short, long)]
    yes: bool,
}

#[derive(Subcommand)]
pub(super) enum TokenAction<T: Args> {
    /// Register the credential helper (0.23+)
    Configure(Confirm),
    /// Store a token from a hidden prompt or stdin (0.23+)
    Login(T),
    /// Remove the token from the provider (0.23+)
    Logout(T),
    /// Remove the registration and retain stored credentials (0.23+)
    Unconfigure(Confirm),
}

pub(super) trait Target {
    const TOOL: &'static str;
    fn target(self) -> Result<String>;
    fn configure(enable: bool, yes: bool) -> Result<()>;
}

#[derive(Args)]
pub(super) struct CargoIndex {
    /// Registry index URL, including sparse+ when applicable
    #[arg(long, default_value = cargo::CRATES_IO)]
    index_url: String,
}

impl Target for CargoIndex {
    const TOOL: &'static str = "cargo";
    fn target(self) -> Result<String> {
        cargo::index_url(&self.index_url)
    }
    fn configure(enable: bool, yes: bool) -> Result<()> {
        configure::cargo(enable, yes)
    }
}

#[derive(Args)]
pub(super) struct TerraformHost {
    /// Terraform service hostname, optionally including a port
    #[arg(default_value = "app.terraform.io")]
    host: String,
}

impl Target for TerraformHost {
    const TOOL: &'static str = "terraform";
    fn target(self) -> Result<String> {
        terraform::hostname(&self.host)
    }
    fn configure(enable: bool, yes: bool) -> Result<()> {
        configure::terraform(enable, yes)
    }
}

fn store(
    tool: &str,
    target: &str,
    operation: &str,
    reason: Option<String>,
    caller: Option<CallerContext>,
) -> Result<Credential> {
    let mut store = Credential::new(tool, target, operation)?;
    if let Some(reason) = reason {
        store.secrets = store.secrets.with_reason(reason);
    }
    if let Some(caller) = caller {
        store.secrets = store.secrets.with_caller(caller);
    }
    Ok(store)
}

pub(super) fn token_action<T: Args + Target>(
    action: TokenAction<T>,
    typed: TypedArgs,
    reason: Option<String>,
    caller: Option<CallerContext>,
) -> Result<()> {
    if typed.file {
        return Err(miette!(
            "This integration uses an embedded spec. Omit --file."
        ));
    }
    let (target, operation) = match action {
        TokenAction::Configure(options) => return T::configure(true, options.yes),
        TokenAction::Unconfigure(options) => return T::configure(false, options.yes),
        TokenAction::Login(target) => (target.target()?, "login"),
        TokenAction::Logout(target) => (target.target()?, "logout"),
    };
    let credential = store(T::TOOL, &target, operation, reason, caller)?;
    if operation == "login" {
        let token = if io::stdin().is_terminal() {
            inquire::Password::new(&format!("Token for {target}:"))
                .without_confirmation()
                .prompt_checked()
                .into_diagnostic()?
        } else {
            let mut input = String::new();
            io::stdin()
                .take(MAX_INPUT + 1)
                .read_to_string(&mut input)
                .into_diagnostic()?;
            if input.len() as u64 > MAX_INPUT {
                return Err(miette!("Token is too large"));
            }
            input.trim_end_matches(['\r', '\n']).to_owned()
        };
        credential.store(&token)?;
        println!("Stored token for {target}.");
    } else {
        credential.forget()?;
        println!("Cleared token for {target}.");
    }
    Ok(())
}

#[derive(Args)]
pub(super) struct AwsProfile {
    /// AWS profile name, independent of the SecretSpec profile
    #[arg(long, default_value = "default")]
    profile: String,
}

#[derive(Subcommand)]
pub(super) enum AwsAction {
    /// Register credential_process for an AWS profile (0.23+)
    Configure {
        #[command(flatten)]
        profile: AwsProfile,
        #[command(flatten)]
        confirm: Confirm,
    },
    /// Store a key pair interactively or read credential_process JSON from stdin (0.23+)
    Login(AwsProfile),
    /// Return version 1 JSON to an AWS CLI or SDK (0.23+)
    Credentials(AwsProfile),
    /// Remove this profile's credentials from the provider (0.23+)
    Logout(AwsProfile),
    /// Remove credential_process and retain stored credentials (0.23+)
    Unconfigure {
        #[command(flatten)]
        profile: AwsProfile,
        #[command(flatten)]
        confirm: Confirm,
    },
}

pub(super) fn aws_action(
    action: AwsAction,
    typed: TypedArgs,
    reason: Option<String>,
    caller: Option<CallerContext>,
) -> Result<()> {
    if typed.file {
        return Err(miette!(
            "This integration uses an embedded spec. Omit --file."
        ));
    }
    let (options, operation) = match action {
        AwsAction::Configure { profile, confirm } => {
            return configure::aws(&profile.profile, true, confirm.yes);
        }
        AwsAction::Unconfigure { profile, confirm } => {
            return configure::aws(&profile.profile, false, confirm.yes);
        }
        AwsAction::Login(profile) => (profile, "login"),
        AwsAction::Logout(profile) => (profile, "logout"),
        AwsAction::Credentials(profile) => (profile, "get"),
    };
    aws::validate_profile(&options.profile)?;
    let credential = store("aws", &options.profile, operation, reason, caller)?;
    match operation {
        "login" => aws::login(&credential),
        "logout" => credential.forget().map(|_| ()),
        _ => aws::credentials(&credential),
    }
}
