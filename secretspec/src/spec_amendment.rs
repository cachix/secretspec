//! Validation of a narrowly scoped, already reviewed declaration amendment.

use std::collections::BTreeSet;

use toml::{Table, Value};

use crate::Spec;
use crate::error::{Result, SecretSpecError};

impl Spec {
    /// Check that a reviewed TOML document changes only the descriptions of
    /// existing explicitly optional secrets in `profile` and adds one new
    /// scope containing exactly those secrets.
    ///
    /// Each scope member must be declared in that profile itself, have
    /// `required = false`, and receive a different, nonempty description. The
    /// new scope contains only an explicit, nonempty `secrets` list. Its name
    /// starts with an ASCII letter and contains at most 64 ASCII letters,
    /// digits, underscores, or hyphens.
    /// Scopes are global. The selected profile determines where the check
    /// requires the scope members to be declared.
    ///
    /// Returns the changed secret names in sorted order. Formatting and comments
    /// can differ, so callers can retain the exact reviewed text. Both documents
    /// must be valid standalone specs. The check reads only the supplied text
    /// and does not contact a provider or read or write any files.
    pub fn validate_declaration_amendment(
        current: &str,
        reviewed: &str,
        profile: &str,
    ) -> Result<Vec<String>> {
        let current = parse(current)?;
        let mut reviewed = parse(reviewed)?;
        let members = take_new_scope(&current, &mut reviewed)?;

        let original = current
            .get("profiles")
            .and_then(Value::as_table)
            .and_then(|profiles| profiles.get(profile))
            .and_then(Value::as_table)
            .ok_or_else(|| invalid("the profile must exist in the current document"))?;
        let edited = reviewed
            .get_mut("profiles")
            .and_then(Value::as_table_mut)
            .and_then(|profiles| profiles.get_mut(profile))
            .and_then(Value::as_table_mut)
            .ok_or_else(|| invalid("the profile must exist in the reviewed document"))?;

        for name in &members {
            restore_description(original, edited, name)?;
        }
        if reviewed != current {
            return Err(invalid("the amendment contains other changes"));
        }

        Ok(members.into_iter().collect())
    }
}

fn invalid(message: &str) -> SecretSpecError {
    SecretSpecError::InvalidSpec(message.to_owned())
}

fn parse(source: &str) -> Result<Table> {
    Spec::from_toml(source).map_err(|_| invalid("expected a valid standalone declaration spec"))?;
    toml::from_str(source).map_err(|_| invalid("expected a TOML declaration document"))
}

fn take_new_scope(current: &Table, reviewed: &mut Table) -> Result<BTreeSet<String>> {
    let existing = current.get("scopes").and_then(Value::as_table);
    let scopes = reviewed
        .get_mut("scopes")
        .and_then(Value::as_table_mut)
        .ok_or_else(|| invalid("the amendment must add exactly one scope"))?;
    let added: Vec<_> = scopes
        .keys()
        .filter(|name| existing.is_none_or(|old| !old.contains_key(*name)))
        .cloned()
        .collect();
    let [name] = added.as_slice() else {
        return Err(invalid("the amendment must add exactly one scope"));
    };
    if name.len() > 64
        || !name.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        return Err(invalid("the new scope name is not a valid identifier"));
    }
    let Some(Value::Table(scope)) = scopes.remove(name) else {
        return Err(invalid("the new scope must be a table"));
    };
    if existing.is_none() && scopes.is_empty() {
        reviewed.remove("scopes");
    }

    let Some(Value::Array(names)) = scope.get("secrets") else {
        return Err(invalid("the new scope must list its secrets explicitly"));
    };
    if scope.len() != 1 || names.is_empty() {
        return Err(invalid(
            "the new scope must contain only a nonempty secret list",
        ));
    }
    let mut members = BTreeSet::new();
    for name in names {
        let name = name
            .as_str()
            .ok_or_else(|| invalid("scope members must be secret names"))?;
        if !members.insert(name.to_owned()) {
            return Err(invalid("scope members must be distinct"));
        }
    }
    Ok(members)
}

fn restore_description(original: &Table, edited: &mut Table, name: &str) -> Result<()> {
    let previous = original
        .get(name)
        .and_then(Value::as_table)
        .ok_or_else(|| invalid("scope members must already be declared in the selected profile"))?;
    if previous.get("required").and_then(Value::as_bool) != Some(false) {
        return Err(invalid("scope members must be explicitly optional"));
    }
    let before = previous
        .get("description")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("scope members must already have a description"))?;
    let after = edited
        .get_mut(name)
        .and_then(Value::as_table_mut)
        .and_then(|secret| secret.get_mut("description"))
        .ok_or_else(|| invalid("scope members must have a reviewed description"))?;
    match after.as_str() {
        Some(description) if !description.trim().is_empty() && description != before => {
            *after = Value::String(before.to_owned());
            Ok(())
        }
        _ => Err(invalid(
            "each scope member needs a changed, nonempty description",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CURRENT: &str = r#"
[project]
name = "example"
revision = "1.0"

[profiles.default]
ALPHA = { description = "Old alpha", required = false }
BETA = { description = "Old beta", required = false }
OTHER = { description = "Other" }

[profiles.production]
LOCAL = { description = "Production", required = false }

[scopes.existing]
secrets = ["OTHER"]
"#;

    const REVIEWED: &str = r#"
# This comment is part of the exact text the caller can retain.
[project]
revision = "1.0"
name = "example"

[profiles.default]
BETA = { description = "Review beta", required = false }
ALPHA = { description = "Review alpha", required = false }
OTHER = { description = "Other" }

[profiles.production]
LOCAL = { description = "Production", required = false }

[scopes.existing]
secrets = ["OTHER"]

[scopes.job]
secrets = ["BETA", "ALPHA"]
"#;

    #[test]
    fn allows_only_description_changes_and_one_scope() {
        let names = Spec::validate_declaration_amendment(CURRENT, REVIEWED, "default").unwrap();
        assert_eq!(names, ["ALPHA", "BETA"]);
        assert_eq!(
            Spec::from_toml(REVIEWED).unwrap().preserved_text(),
            Some(REVIEWED)
        );

        let existing = "[scopes.existing]\nsecrets = [\"OTHER\"]\n";
        assert_eq!(
            Spec::validate_declaration_amendment(
                &CURRENT.replace(existing, ""),
                &REVIEWED.replace(existing, ""),
                "default",
            )
            .unwrap(),
            ["ALPHA", "BETA"]
        );
    }

    #[test]
    fn rejects_additional_semantic_changes() {
        for (from, to) in [
            ("Review alpha", "Old alpha"),
            ("Review beta", " "),
            ("required = false", "required = true"),
            ("description = \"Other\"", "description = \"Other changed\""),
            (
                "description = \"Production\"",
                "description = \"Production changed\"",
            ),
            ("name = \"example\"", "name = \"elsewhere\""),
            ("secrets = [\"OTHER\"]", "secrets = [\"ALPHA\"]"),
            ("secrets = [\"BETA\", \"ALPHA\"]", "secrets = [\"ALPHA\"]"),
            (
                "secrets = [\"BETA\", \"ALPHA\"]",
                "secrets = [\"ALPHA\", \"ALPHA\"]",
            ),
            ("[scopes.job]", "[scopes.\"invalid name\"]"),
        ] {
            let reviewed = REVIEWED.replace(from, to);
            assert_ne!(reviewed, REVIEWED);
            assert!(Spec::validate_declaration_amendment(CURRENT, &reviewed, "default").is_err());
        }
        let extra_scope = format!("{REVIEWED}\n[scopes.extra]\nsecrets = [\"OTHER\"]\n");
        assert!(Spec::validate_declaration_amendment(CURRENT, &extra_scope, "default").is_err());
    }

    #[test]
    fn requires_explicit_optionalness_and_local_declarations() {
        let current = CURRENT.replace("\"Old alpha\", required = false", "\"Old alpha\"");
        let reviewed = REVIEWED.replace("\"Review alpha\", required = false", "\"Review alpha\"");
        assert!(Spec::validate_declaration_amendment(&current, &reviewed, "default").is_err());
        assert!(Spec::validate_declaration_amendment(CURRENT, REVIEWED, "production").is_err());
    }

    #[test]
    fn refuses_invalid_or_inheriting_documents() {
        let inherits = REVIEWED.replace(
            "revision = \"1.0\"",
            "revision = \"1.0\"\nextends = [\"parent.toml\"]",
        );
        assert!(Spec::validate_declaration_amendment(CURRENT, &inherits, "default").is_err());
        assert!(Spec::validate_declaration_amendment(CURRENT, "[", "default").is_err());
    }
}
