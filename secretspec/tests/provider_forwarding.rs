use std::collections::BTreeSet;
use syn::{ImplItem, Item, TraitItem, Type};

#[test]
fn provider_wrappers_explicitly_handle_trait_methods() {
    let traits = syn::parse_file(include_str!("../src/provider/traits.rs")).unwrap();
    let retry = syn::parse_file(include_str!("../src/provider/retry.rs")).unwrap();
    let preflight = syn::parse_file(include_str!("../src/provider/preflight.rs")).unwrap();
    let provider = traits
        .items
        .iter()
        .find_map(|item| match item {
            Item::Trait(item) if item.ident == "Provider" => Some(item),
            _ => None,
        })
        .expect("Provider trait");
    let trait_methods: BTreeSet<_> = provider
        .items
        .iter()
        .filter_map(|item| match item {
            TraitItem::Fn(method) => Some(method.sig.ident.to_string()),
            _ => None,
        })
        .collect();

    // These two hooks require mutable access to the inner provider, which
    // Arc cannot provide once the provider is shared.
    let wrappers: [(&str, &syn::File, &[&str]); 3] = [
        ("Arc", &traits, &["with_base_dir", "with_credentials"]),
        ("RetryingProvider", &retry, &[]),
        ("PreflightGuard", &preflight, &[]),
    ];
    for (wrapper, file, intentional_defaults) in wrappers {
        let implemented = provider_impl_methods(file, wrapper);
        let inherited: BTreeSet<_> = trait_methods
            .difference(&implemented)
            .map(String::as_str)
            .collect();
        let expected: BTreeSet<_> = intentional_defaults.iter().copied().collect();
        assert_eq!(
            inherited, expected,
            "{wrapper} must explicitly handle every Provider method unless it intentionally inherits the default"
        );
    }
}

fn provider_impl_methods(file: &syn::File, wrapper: &str) -> BTreeSet<String> {
    let implementation = file
        .items
        .iter()
        .find_map(|item| {
            if let Item::Impl(item) = item
                && let Some((None, trait_path, _)) = &item.trait_
                && trait_path.segments.last()?.ident == "Provider"
                && let Type::Path(ty) = item.self_ty.as_ref()
                && ty.path.segments.last()?.ident == wrapper
            {
                Some(item)
            } else {
                None
            }
        })
        .unwrap_or_else(|| panic!("expected a Provider implementation for {wrapper}"));
    implementation
        .items
        .iter()
        .filter_map(|item| match item {
            ImplItem::Fn(method) => Some(method.sig.ident.to_string()),
            _ => None,
        })
        .collect()
}
