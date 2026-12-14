//! Compare standalone SecretSpec documents without resolving secrets (0.23+).

use crate::{Result, SecretSpecError, Spec};
use std::collections::BTreeSet;
use toml_edit::{Document, InlineTable, Value};

/// Changes to the declarations in two standalone TOML documents.
///
/// The comparison includes fields unknown to this SDK. It ignores comments,
/// formatting and table key order, but preserves array order. It compares
/// declarations before profile inheritance, without contacting providers.
///
/// The result contains names and key paths. It retains neither input document
/// nor field values such as descriptions, defaults and provider URIs.
///
/// Available starting with SecretSpec 0.23.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpecDiff {
    changes: Vec<Change>,
}

/// A declaration edit, or a change identified by its TOML key path.
///
/// Paths consist of individual keys so quoted keys containing dots remain
/// unambiguous. Added and removed tables are reported as a unit. Scopes are
/// expanded so that extra fields alongside `secrets` are reported separately.
///
/// Callers enforcing a policy should reject variants they do not recognize.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Change {
    /// A new global scope, with members in declaration order.
    ScopeAdded { name: String, members: Vec<String> },
    /// A removed global scope, with its previous members.
    ScopeRemoved { name: String, members: Vec<String> },
    /// The member list of an existing scope changed, including reordering.
    ScopeMembersChanged {
        name: String,
        before: Vec<String>,
        after: Vec<String>,
    },
    /// A local declaration was added to an existing profile.
    SecretAdded { profile: String, name: String },
    /// A local declaration was removed from an existing profile.
    SecretRemoved { profile: String, name: String },
    /// An existing local description was replaced. Adding or removing an
    /// override of an inherited description is an `Added` or `Removed` edit.
    DescriptionChanged { profile: String, name: String },
    /// A key or subtree was added.
    Added { path: Vec<String> },
    /// A key or subtree was removed.
    Removed { path: Vec<String> },
    /// An existing value changed. Arrays are compared as a unit.
    Modified { path: Vec<String> },
}

impl SpecDiff {
    /// Validate both inputs as [`Spec::from_toml`] does, then compare their
    /// declarations. Errors identify the invalid input and error category
    /// without quoting the source text.
    /// Documents with nonempty `project.extends` require a filesystem context
    /// and are rejected.
    pub fn from_toml(before: &str, after: &str) -> Result<Self> {
        let before = parse(before, "before")?;
        let after = parse(after, "after")?;
        let mut changes = Vec::new();
        compare_tables(&before, &after, &[], &mut changes);
        Ok(Self { changes })
    }

    /// Changes in lexicographic key path order.
    pub fn iter(&self) -> std::slice::Iter<'_, Change> {
        self.changes.iter()
    }

    /// Number of reported edits.
    pub fn len(&self) -> usize {
        self.changes.len()
    }

    /// Whether both documents have the same declarations.
    pub fn is_empty(&self) -> bool {
        self.changes.is_empty()
    }
}

impl IntoIterator for SpecDiff {
    type Item = Change;
    type IntoIter = std::vec::IntoIter<Change>;

    fn into_iter(self) -> Self::IntoIter {
        self.changes.into_iter()
    }
}

impl<'a> IntoIterator for &'a SpecDiff {
    type Item = &'a Change;
    type IntoIter = std::slice::Iter<'a, Change>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

fn parse(source: &str, side: &str) -> Result<InlineTable> {
    let invalid = |kind: &str| {
        SecretSpecError::InvalidSpec(format!("invalid standalone document ({side}, {kind})"))
    };
    Spec::from_toml(source).map_err(|error| invalid(error.kind()))?;
    // The typed model drops unknown fields. Keep the original TOML structure
    // and normalize table headers and arrays of tables to their inline forms.
    let doc = Document::parse(source).map_err(|_| invalid("toml"))?;
    Ok(doc.into_table().into_inline_table())
}

fn compare_tables(
    before: &InlineTable,
    after: &InlineTable,
    parent: &[&str],
    changes: &mut Vec<Change>,
) {
    let mut path = parent.to_vec();
    let keys: BTreeSet<_> = before
        .iter()
        .chain(after.iter())
        .map(|(key, _)| key)
        .collect();
    for key in keys {
        path.push(key);
        let old = before.get(key);
        let new = after.get(key);
        match (old, new) {
            (Some(Value::InlineTable(a)), Some(Value::InlineTable(b))) => {
                compare_tables(a, b, &path, changes);
            }
            // The first scope creates the enclosing table. Walk through both
            // levels so only the membership list becomes a scope event.
            (None, Some(Value::InlineTable(table))) if expand_scope(&path, table) => {
                compare_tables(&InlineTable::new(), table, &path, changes);
            }
            (Some(Value::InlineTable(table)), None) if expand_scope(&path, table) => {
                compare_tables(table, &InlineTable::new(), &path, changes);
            }
            (Some(a), Some(b)) if same_value(a, b) => {}
            _ => changes.push(classify(&path, old, new)),
        }
        path.pop();
    }
}

fn expand_scope(path: &[&str], table: &InlineTable) -> bool {
    matches!(path, ["scopes"] | ["scopes", _]) && !table.is_empty()
}

fn classify(path: &[&str], old: Option<&Value>, new: Option<&Value>) -> Change {
    if let ["scopes", name, "secrets"] = path {
        let name = (*name).to_owned();
        match (old.and_then(members), new.and_then(members)) {
            (None, Some(members)) if old.is_none() => return Change::ScopeAdded { name, members },
            (Some(members), None) if new.is_none() => {
                return Change::ScopeRemoved { name, members };
            }
            (Some(before), Some(after)) => {
                return Change::ScopeMembersChanged {
                    name,
                    before,
                    after,
                };
            }
            _ => {}
        }
    }
    match path {
        ["profiles", profile, name] if *name != "defaults" && old.is_none() => {
            return Change::SecretAdded {
                profile: (*profile).into(),
                name: (*name).into(),
            };
        }
        ["profiles", profile, name] if *name != "defaults" && new.is_none() => {
            return Change::SecretRemoved {
                profile: (*profile).into(),
                name: (*name).into(),
            };
        }
        ["profiles", profile, name, "description"]
            if *name != "defaults" && old.is_some() && new.is_some() =>
        {
            return Change::DescriptionChanged {
                profile: (*profile).into(),
                name: (*name).into(),
            };
        }
        _ => {}
    }
    let path = path.iter().map(|key| (*key).to_owned()).collect();
    match (old, new) {
        (None, _) => Change::Added { path },
        (_, None) => Change::Removed { path },
        _ => Change::Modified { path },
    }
}

fn members(value: &Value) -> Option<Vec<String>> {
    value
        .as_array()?
        .iter()
        .map(|v| v.as_str().map(str::to_owned))
        .collect()
}

// Compare decoded scalars, including floats inside arbitrary extension data.
// Bit equality makes NaN reflexive and distinguishes positive and negative zero.
fn same_value(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::String(a), Value::String(b)) => a.value() == b.value(),
        (Value::Integer(a), Value::Integer(b)) => a.value() == b.value(),
        (Value::Float(a), Value::Float(b)) => a.value().to_bits() == b.value().to_bits(),
        (Value::Boolean(a), Value::Boolean(b)) => a.value() == b.value(),
        (Value::Datetime(a), Value::Datetime(b)) => a.value() == b.value(),
        (Value::Array(a), Value::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b).all(|(a, b)| same_value(a, b))
        }
        (Value::InlineTable(a), Value::InlineTable(b)) => {
            a.len() == b.len()
                && a.iter()
                    .all(|(key, value)| b.get(key).is_some_and(|other| same_value(value, other)))
        }
        _ => false,
    }
}
