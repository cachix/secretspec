use crate::cli::managed_file::{ensure_unchanged, read_optional, resolve_path, write_atomically};
use crate::prompt::CheckedPrompt;
use miette::{IntoDiagnostic, Result, WrapErr, miette};
use std::io::{ErrorKind, IsTerminal};
use std::path::{Path, PathBuf};
use std::{env, fs};
use toml_edit::{Array, DocumentMut, Item, Table};

fn home() -> Result<PathBuf> {
    etcetera::home_dir().into_diagnostic()
}

fn location(variable: &str, fallback: PathBuf) -> PathBuf {
    env::var_os(variable)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or(fallback)
}

struct Edit {
    path: PathBuf,
    previous: Option<Vec<u8>>,
    contents: String,
}

impl Edit {
    fn open(path: &Path) -> Result<Self> {
        let path = resolve_path(path)?;
        let previous = read_optional(&path)?;
        let contents = String::from_utf8(previous.clone().unwrap_or_default())
            .map_err(|_| miette!("Configuration must be UTF-8"))?;
        Ok(Self {
            path,
            previous,
            contents,
        })
    }

    fn confirm(&self, yes: bool, action: &str) -> Result<bool> {
        if yes {
            return Ok(true);
        }
        if !std::io::stdin().is_terminal() {
            return Err(miette!(
                "Pass --yes to change configuration non-interactively"
            ));
        }
        inquire::Confirm::new(&format!("{action} in {}?", self.path.display()))
            .with_default(false)
            .prompt_checked()
            .into_diagnostic()
    }

    fn save(self) -> Result<()> {
        ensure_unchanged(&self.path, self.previous.as_deref())?;
        if self.previous.as_deref().unwrap_or_default() != self.contents.as_bytes() {
            write_atomically(&self.path, self.contents.as_bytes(), false)?;
            println!("Updated {}.", self.path.display());
        }
        Ok(())
    }
}

pub(super) fn cargo(enable: bool, yes: bool) -> Result<()> {
    const HELPER: &str = "cargo-credential-secretspec";
    const KEY: &str = "global-credential-providers";
    let dir = location("CARGO_HOME", home()?.join(".cargo"));
    // Cargo prefers the extensionless file if both exist.
    let path = if dir.join("config").try_exists().into_diagnostic()? {
        dir.join("config")
    } else {
        dir.join("config.toml")
    };
    let mut edit = Edit::open(&path)?;
    let mut doc = edit
        .contents
        .parse::<DocumentMut>()
        .map_err(|_| miette!("Invalid Cargo configuration TOML"))?;
    if !enable && doc.get("registry").and_then(|r| r.get(KEY)).is_none() {
        return Ok(());
    }
    let table = doc
        .entry("registry")
        .or_insert(Item::Table(Table::new()))
        .as_table_like_mut()
        .ok_or_else(|| miette!("Expected a Cargo registry table"))?;
    let providers = table
        .entry(KEY)
        .or_insert(toml_edit::value(Array::new()))
        .as_array_mut()
        .ok_or_else(|| miette!("Expected a Cargo provider array"))?;
    let existing = providers.iter().position(|v| v.as_str() == Some(HELPER));
    match (enable, existing) {
        (true, None) => providers.push(HELPER),
        (false, Some(index)) => {
            providers.remove(index);
            if providers.is_empty() {
                table.remove(KEY);
            }
        }
        _ => return Ok(()),
    }
    edit.contents = doc.to_string();
    if edit.confirm(
        yes,
        if enable {
            "Register Cargo provider"
        } else {
            "Remove Cargo provider"
        },
    )? {
        edit.save()?;
    }
    Ok(())
}

pub(super) fn aws(profile: &str, enable: bool, yes: bool) -> Result<()> {
    crate::integration::aws::validate_profile(profile)?;
    let mut edit = Edit::open(&location("AWS_CONFIG_FILE", home()?.join(".aws/config")))?;
    let binary = dunce::simplified(&env::current_exe().into_diagnostic()?).to_path_buf();
    let exe = binary
        .to_str()
        .filter(|s| !s.contains(['"', '\n', '\r', '%', '$', '`']))
        .ok_or_else(|| miette!("Unsupported executable path for AWS credential_process"))?;
    let command = format!("credential_process = \"{exe}\" aws credentials --profile {profile}");
    edit.contents = aws_config(&edit.contents, profile, &command, enable)?;
    if edit.previous.as_deref().unwrap_or_default() != edit.contents.as_bytes()
        && edit.confirm(
            yes,
            if enable {
                "Register AWS credential_process"
            } else {
                "Remove AWS credential_process"
            },
        )?
    {
        edit.save()?;
    }
    Ok(())
}

// Edit just the selected section. Re-serializing the AWS config as generic INI
// would destroy comments and nested settings (e.g. s3).
fn aws_config(source: &str, profile: &str, command: &str, enable: bool) -> Result<String> {
    let newline = if source.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let section = if profile == "default" {
        "[default]".to_string()
    } else {
        format!("[profile {profile}]")
    };
    let mut in_section = false;
    let mut insertion = None;
    let mut offset = 0;
    let mut existing = None;
    for line in source.split_inclusive('\n') {
        let text = line.trim();
        if text.starts_with('[') {
            let header = text
                .split_once(']')
                .ok_or_else(|| miette!("Malformed AWS config section"))?
                .0[1..]
                .trim();
            in_section = (header == "default" && profile == "default")
                || header
                    .strip_prefix("profile")
                    .filter(|s| s.starts_with(char::is_whitespace))
                    .is_some_and(|s| s.trim().trim_matches(['"', '\'']) == profile);
            if in_section && insertion.replace(offset + line.len()).is_some() {
                return Err(miette!("Duplicate AWS profile sections"));
            }
        } else if in_section
            && let Some((key, _)) = text.split_once(['=', ':'])
            && key.trim().eq_ignore_ascii_case("credential_process")
        {
            if existing.is_some() || text != command {
                return Err(miette!(
                    "AWS profile has a different credential_process. Leaving it unchanged."
                ));
            }
            existing = Some(offset..offset + line.len());
        }
        offset += line.len();
    }
    let mut result = source.to_owned();
    if enable && existing.is_none() {
        let at = insertion.unwrap_or(source.len());
        let mut lines = String::new();
        if at > 0 && !source[..at].ends_with('\n') {
            lines.push_str(newline);
        }
        if insertion.is_none() {
            lines.push_str(&section);
            lines.push_str(newline);
        }
        lines.push_str(command);
        lines.push_str(newline);
        result.insert_str(at, &lines);
    } else if !enable && let Some(range) = existing {
        result.replace_range(range, "");
    }
    Ok(result)
}

const TERRAFORM_BLOCK: &str =
    "# Managed by SecretSpec\ncredentials_helper \"secretspec\" {\n  args = []\n}\n";

pub(super) fn terraform(enable: bool, yes: bool) -> Result<()> {
    #[cfg(windows)]
    let (rc, plugins) = {
        let base = env::var_os("APPDATA")
            .map(PathBuf::from)
            .ok_or_else(|| miette!("Missing APPDATA"))?;
        (base.join("terraform.rc"), base.join("terraform.d/plugins"))
    };
    #[cfg(not(windows))]
    let (rc, plugins) = (
        home()?.join(".terraformrc"),
        home()?.join(".terraform.d/plugins"),
    );
    let path = location("TF_CLI_CONFIG_FILE", rc);
    let mut edit = Edit::open(&path)?;
    if edit.contents.trim_start().starts_with('{') || path.extension().is_some_and(|v| v == "json")
    {
        return Err(miette!(
            "Automatic configuration requires a Terraform HCL file"
        ));
    }
    let block = if edit.contents.contains("\r\n") {
        TERRAFORM_BLOCK.replace('\n', "\r\n")
    } else {
        TERRAFORM_BLOCK.to_owned()
    };
    let managed =
        edit.contents.starts_with(&block) || edit.contents.contains(&format!("\n{block}"));
    if !managed && !enable {
        return Ok(());
    }
    if !managed && edit.contents.contains("credentials_helper") {
        return Err(miette!(
            "Terraform already mentions credentials_helper. Leaving it unchanged."
        ));
    }
    let name = format!(
        "terraform-credentials-secretspec{}",
        env::consts::EXE_SUFFIX
    );
    let helper = env::current_exe().into_diagnostic()?.with_file_name(&name);
    let link = plugins.join(name);
    let linked = match fs::symlink_metadata(&link) {
        Ok(meta)
            if managed
                && meta.is_symlink()
                && fs::read_link(&link).into_diagnostic()? == helper =>
        {
            true
        }
        Ok(_) => {
            return Err(miette!(
                "Another plugin already exists at {}",
                link.display()
            ));
        }
        Err(e) if e.kind() == ErrorKind::NotFound => false,
        Err(e) => return Err(e).into_diagnostic(),
    };
    if enable && managed && linked {
        return Ok(());
    }
    if !edit.confirm(
        yes,
        if enable {
            "Register Terraform helper and plugin link"
        } else {
            "Remove Terraform helper and plugin link"
        },
    )? {
        return Ok(());
    }
    let create_link = || -> Result<()> {
        #[cfg(unix)]
        std::os::unix::fs::symlink(&helper, &link).into_diagnostic()?;
        #[cfg(windows)]
        std::os::windows::fs::symlink_file(&helper, &link).into_diagnostic()?;
        Ok(())
    };
    let remove_link = || -> Result<()> {
        if fs::read_link(&link).into_diagnostic()? != helper {
            return Err(miette!(
                "Terraform plugin link changed during configuration"
            ));
        }
        fs::remove_file(&link).into_diagnostic()
    };
    if enable {
        if !linked {
            if !helper.is_file() {
                return Err(miette!("Install {} alongside secretspec", helper.display()));
            }
            fs::create_dir_all(&plugins).into_diagnostic()?;
            create_link()?;
        }
        if !managed {
            if !edit.contents.is_empty() && !edit.contents.ends_with('\n') {
                edit.contents.push('\n');
            }
            edit.contents.push_str(&block);
        }
    } else {
        if linked {
            remove_link()?;
        }
        edit.contents = edit.contents.replacen(&block, "", 1);
    }
    // Keep the managed block and plugin registration in sync even if the
    // file changed while the user was answering the prompt.
    if let Err(error) = edit.save() {
        if enable != linked {
            let rollback = if linked { create_link() } else { remove_link() };
            rollback.wrap_err("Failed to roll back Terraform plugin link")?;
        }
        return Err(error);
    }
    Ok(())
}
