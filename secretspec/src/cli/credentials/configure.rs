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

// Only refresh a registration after an upgrade when its original command
// is still intact. A user edit invalidates this marker.
fn registration_marker(value: &str) -> String {
    use sha2::{Digest, Sha256};
    format!(
        "# Managed by SecretSpec {:x}",
        Sha256::digest(value.as_bytes())
    )
}

// Preserve comments and nested settings (e.g. s3). Append at the end of the
// section so indented options cannot become continuations of our command.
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
    let mut previous = (0, "");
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
            if in_section && insertion.is_some() {
                return Err(miette!("Duplicate AWS profile sections"));
            }
        } else if in_section
            && let Some((key, _)) = text.split_once(['=', ':'])
            && key.trim().eq_ignore_ascii_case("credential_process")
        {
            let managed = previous.1 == registration_marker(text);
            if existing.is_some() || (!managed && text != command) {
                return Err(miette!(
                    "AWS profile has a different credential_process. Leaving it unchanged."
                ));
            }
            let start = if managed { previous.0 } else { offset };
            existing = Some(start..offset + line.len());
        }
        previous = (offset, text);
        offset += line.len();
        if in_section {
            insertion = Some(offset);
        }
    }
    let mut result = source.to_owned();
    if let Some(range) = existing {
        result.replace_range(range.clone(), "");
        if let Some(at) = &mut insertion {
            *at -= range.len();
        }
    }
    if enable {
        let at = insertion.unwrap_or(result.len());
        let mut lines = String::new();
        if at > 0 && !result[..at].ends_with('\n') {
            lines.push_str(newline);
        }
        if insertion.is_none() {
            lines.push_str(&section);
            lines.push_str(newline);
        }
        lines.push_str(&registration_marker(command));
        lines.push_str(newline);
        lines.push_str(command);
        lines.push_str(newline);
        result.insert_str(at, &lines);
    }
    Ok(result)
}

const TERRAFORM_BLOCK: &str = "credentials_helper \"secretspec\" {\n  args = []\n}\n";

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
    let newline = if edit.contents.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let block = TERRAFORM_BLOCK.replace('\n', newline);
    // Keep an ownership marker for the exact target. The CLI and plugin
    // may move together during an upgrade (e.g. to another Nix store path).
    let managed = edit.contents.match_indices(&block).find_map(|(at, _)| {
        let prefix = edit.contents[..at].strip_suffix(newline)?;
        let marker = prefix.rsplit('\n').next()?;
        marker.strip_prefix("# Managed by SecretSpec ")?;
        Some((
            prefix.len() - marker.len()..at + block.len(),
            marker.to_owned(),
        ))
    });
    if managed.is_none() && !enable {
        return Ok(());
    }
    if edit.contents.matches("credentials_helper").count() > usize::from(managed.is_some()) {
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
    let marker = |target: &Path| -> Result<String> {
        Ok(registration_marker(target.to_str().ok_or_else(|| {
            miette!("Non-UTF-8 Terraform plugin path")
        })?))
    };
    let previous = match fs::read_link(&link) {
        Ok(target)
            if managed
                .as_ref()
                .is_some_and(|(_, saved)| marker(&target).as_ref().ok() == Some(saved)) =>
        {
            Some(target)
        }
        Err(e) if e.kind() == ErrorKind::NotFound => None,
        _ => {
            return Err(miette!(
                "Another plugin already exists at {}",
                link.display()
            ));
        }
    };
    if enable && previous.as_ref() == Some(&helper) {
        return Ok(());
    }
    let desired = enable.then_some(helper);
    if let Some(target) = &desired
        && !target.is_file()
    {
        return Err(miette!("Install {} alongside secretspec", target.display()));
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
    if let Some((range, _)) = managed {
        edit.contents.replace_range(range, "");
    }
    if let Some(target) = &desired {
        if !edit.contents.is_empty() && !edit.contents.ends_with('\n') {
            edit.contents.push_str(newline);
        }
        edit.contents.push_str(&marker(target)?);
        edit.contents.push_str(newline);
        edit.contents.push_str(&block);
        fs::create_dir_all(&plugins).into_diagnostic()?;
    }
    let create_link = |target: &Path| -> Result<()> {
        #[cfg(unix)]
        std::os::unix::fs::symlink(target, &link).into_diagnostic()?;
        #[cfg(windows)]
        std::os::windows::fs::symlink_file(target, &link).into_diagnostic()?;
        Ok(())
    };
    let remove_link = |target: &Path| -> Result<()> {
        if fs::read_link(&link).into_diagnostic()? != target {
            return Err(miette!(
                "Terraform plugin link changed during configuration"
            ));
        }
        fs::remove_file(&link).into_diagnostic()
    };
    if let Some(target) = &previous {
        remove_link(target)?;
    }
    if let Some(target) = &desired
        && let Err(error) = create_link(target)
    {
        if let Some(old) = &previous {
            create_link(old).wrap_err("Failed to restore Terraform plugin link")?;
        }
        return Err(error);
    }
    if let Err(error) = edit.save() {
        if let Some(target) = &desired {
            remove_link(target).wrap_err("Failed to roll back Terraform plugin link")?;
        }
        if let Some(old) = &previous {
            create_link(old).wrap_err("Failed to restore Terraform plugin link")?;
        }
        return Err(error);
    }
    Ok(())
}
