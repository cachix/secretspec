use secretspec::{Spec, SpecDiff, diff::Change};
use std::collections::BTreeSet;

const BASE: &str = r#"
[project]
name = "demo"
revision = "1.0"
[profiles.default]
ALPHA = { description = "First", required = false }
BETA = { description = "Second", required = false }
OTHER = { description = "Other" }
"#;

fn changes(before: &str, after: &str) -> Vec<Change> {
    SpecDiff::from_toml(before, after)
        .unwrap()
        .into_iter()
        .collect()
}

#[test]
fn syntax_and_table_order_do_not_affect_declarations() {
    let after = r#"
# Reorder and expand tables, and change quoting.
[profiles.default.ALPHA]
required = false
description = 'First'
[profiles.default.OTHER]
description = 'Other'
[profiles.default.BETA]
required = false
description = 'Second'
[project]
revision = '1.0'
name = 'demo'
"#;
    assert!(SpecDiff::from_toml(BASE, after).unwrap().is_empty());
}

#[test]
fn first_scope_and_description_changes_are_ordered_by_path() {
    let after = BASE.replace("First", "New first") + "[scopes.job]\nsecrets = ['BETA', 'ALPHA']";
    assert_eq!(
        changes(BASE, &after),
        [
            Change::DescriptionChanged {
                profile: "default".into(),
                name: "ALPHA".into()
            },
            Change::ScopeAdded {
                name: "job".into(),
                members: vec!["BETA".into(), "ALPHA".into()]
            },
        ]
    );
    let reordered = after.replace("'BETA', 'ALPHA'", "'ALPHA', 'BETA'");
    assert_eq!(
        changes(&after, &reordered),
        [Change::ScopeMembersChanged {
            name: "job".into(),
            before: vec!["BETA".into(), "ALPHA".into()],
            after: vec!["ALPHA".into(), "BETA".into()],
        }]
    );
    assert!(
        matches!(&changes(&after, BASE)[1], Change::ScopeRemoved { name, .. } if name == "job")
    );
}

#[test]
fn profile_defaults_and_inherited_descriptions_stay_distinct() {
    let before = format!("{BASE}[profiles.dev]\nALPHA = {{ required = false }}\n");
    let after = format!(
        "{BASE}[profiles.dev]\nALPHA = {{ description = 'First', required = false }}\ndefaults = {{ required = false }}\n"
    );
    assert_eq!(
        changes(&before, &after),
        [
            Change::Added {
                path: vec![
                    "profiles".into(),
                    "dev".into(),
                    "ALPHA".into(),
                    "description".into()
                ]
            },
            Change::Added {
                path: vec!["profiles".into(), "dev".into(), "defaults".into()]
            },
        ]
    );
    let renamed = BASE.replace("OTHER", "NEW");
    assert_eq!(
        changes(BASE, &renamed),
        [
            Change::SecretAdded {
                profile: "default".into(),
                name: "NEW".into()
            },
            Change::SecretRemoved {
                profile: "default".into(),
                name: "OTHER".into()
            },
        ]
    );
}

#[test]
fn values_are_absent_from_changes_and_diagnostics() {
    let before = BASE
        .replace("First", "private description")
        .replace("required = false", "default = 'private default'");
    let after = BASE.replace(
        "required = false",
        "providers = ['dotenv://private-provider']",
    );
    let diff = SpecDiff::from_toml(&before, &after).unwrap();
    assert_eq!(diff.len(), 5);
    assert!(!format!("{diff:?}").contains("private"));
    for (old, new, side) in [
        ("private = [", BASE, "before"),
        (BASE, "private = [", "after"),
    ] {
        let error = SpecDiff::from_toml(old, new).unwrap_err();
        assert!(error.to_string().contains(side));
        assert!(!format!("{error:?}").contains("private"));
    }
}

#[test]
fn standalone_validation_applies_even_to_identical_documents() {
    for invalid in [
        BASE.replace("[project]", "[project]\nextends = ['missing.toml']"),
        BASE.replace("1.0", "9.0"),
        format!("{BASE}[scopes.job]\nsecrets = ['UNDECLARED']"),
    ] {
        assert!(SpecDiff::from_toml(&invalid, &invalid).is_err());
    }
}

#[test]
fn unknown_fields_and_nested_arrays_are_compared_as_toml() {
    let old = format!("{BASE}[[metadata.entries]]\n'x.y' = [nan, -0.0, 1, 2025-01-01]\n");
    let new = format!("{BASE}[metadata]\nentries = [{{ 'x.y' = [nan, -0.0, 1, 2025-01-01] }}]\n");
    assert!(SpecDiff::from_toml(&old, &new).unwrap().is_empty());
    assert_eq!(
        changes(&old, &new.replace("-0.0", "0.0")),
        [Change::Modified {
            path: vec!["metadata".into(), "entries".into()]
        }]
    );
    let extra = format!("{BASE}[metadata]\n'a.b' = 1\n");
    assert_eq!(
        changes(&extra, &extra.replace("= 1\n", "= 2\n")),
        [Change::Modified {
            path: vec!["metadata".into(), "a.b".into()]
        }]
    );
    assert_eq!(
        changes(&format!("{BASE}[scopes]\n"), BASE),
        [Change::Removed {
            path: vec!["scopes".into()]
        }]
    );
}

// A consumer can enforce a narrow review policy using the public API alone.
fn allows_review(before: &str, after: &str) -> bool {
    let diff = SpecDiff::from_toml(before, after).unwrap();
    let spec = Spec::from_toml(after).unwrap();
    let mut scope = None;
    let mut edited = BTreeSet::new();
    for change in &diff {
        match change {
            Change::ScopeAdded { members, .. } if scope.is_none() => {
                scope = Some(members.iter().collect::<BTreeSet<_>>());
            }
            Change::DescriptionChanged { profile, name } if profile == "default" => {
                let secret = spec.declared_secret(profile, name).unwrap();
                if secret.required_setting() != Some(false)
                    || secret.description().unwrap_or_default().trim().is_empty()
                {
                    return false;
                }
                edited.insert(name);
            }
            _ => return false,
        }
    }
    scope == Some(edited)
}

#[test]
fn review_policy_can_detect_extra_changes_even_inside_an_added_scope() {
    let after = BASE.replace("First", "New first") + "[scopes.job]\nsecrets = ['ALPHA']\n";
    assert!(allows_review(BASE, &after));
    for rejected in [
        after.replace("New first", " "),
        after.replace("['ALPHA']", "['BETA']"),
        after.replacen(
            "required = false",
            "required = false, default = 'changed'",
            1,
        ),
        after.replace("required = false", "required = true"),
        after.replacen("required = false", "required = false, future_field = 1", 1),
        format!("{after}future_field = 1"),
        format!("{after}[scopes.extra]\nsecrets = ['ALPHA']"),
        format!("{after}[new_table]"),
    ] {
        assert!(!allows_review(BASE, &rejected));
    }
}
