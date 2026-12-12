use super::{
    Address, DiscoveryContext, ProducedValuePersistence, Provider, ProviderCredentials,
    ProviderValue,
};
use crate::SecretBytes;
use crate::config::NativeAddress;
use crate::{Result, SecretSpecError};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, LazyLock, Mutex, OnceLock};

/// Return type from provider factories that pairs a provider with an
/// optional preflight check (e.g. authentication verification).
pub(crate) struct ProviderWithPreflight {
    pub provider: Box<dyn Provider>,
    pub preflight: Option<Box<dyn Fn() -> Result<()> + Send + Sync>>,
}

/// Process-wide deduplication of provider auth probes.
///
/// Caching the preflight check per provider *instance* was enough when one
/// instance served every secret, but a secret's `providers` fallback chain
/// builds a fresh instance per (secret, URI) pair, so N secrets would run N
/// identical auth probes (each a CLI round-trip). Providers whose auth state is
/// shared across instances advertise that via [`Provider::auth_scope_key`], and
/// [`PreflightGuard`] keys their probe here instead: the first caller per key
/// runs it, concurrent callers block on the same cell, and later callers
/// reuse the result.
///
/// Failures are returned to every caller waiting on the in-flight probe but
/// are not cached beyond that: the user may fix auth mid-process (e.g. unlock
/// the desktop app in a long-lived SDK process), so the next check re-probes.
type AuthCheckResult<E> = std::result::Result<(), E>;
type AuthCheckCell<E> = Arc<OnceLock<AuthCheckResult<E>>>;

pub(crate) struct AuthCheckCache<K, E = String> {
    cells: Mutex<HashMap<K, AuthCheckCell<E>>>,
}

impl<K, E> Default for AuthCheckCache<K, E> {
    fn default() -> Self {
        Self {
            cells: Mutex::new(HashMap::new()),
        }
    }
}

impl<K: std::hash::Hash + Eq + Clone, E: Clone> AuthCheckCache<K, E> {
    pub(crate) fn check(
        &self,
        key: K,
        probe: impl FnOnce() -> std::result::Result<(), E>,
    ) -> std::result::Result<(), E> {
        let cell = self
            .cells
            .lock()
            .unwrap()
            .entry(key.clone())
            .or_default()
            .clone();
        let result = cell.get_or_init(probe).clone();
        if result.is_err() {
            // Drop the failed cell so a later retry re-probes, but only if it
            // is still ours: another thread may have already replaced it.
            let mut cells = self.cells.lock().unwrap();
            if let Some(existing) = cells.get(&key)
                && Arc::ptr_eq(existing, &cell)
            {
                cells.remove(&key);
            }
        }
        result
    }
}

/// Auth probes shared across provider instances (see
/// [`Provider::auth_scope_key`]), keyed by provider name plus scope.
static PREFLIGHT_AUTH_CACHE: LazyLock<AuthCheckCache<(String, String), Arc<SecretSpecError>>> =
    LazyLock::new(AuthCheckCache::default);

/// Wrapper that caches successful preflight checks before provider operations.
/// Failed checks keep their typed error and may be tried again on a later call.
pub(super) struct PreflightGuard {
    inner: Box<dyn Provider>,
    preflight: Option<Box<dyn Fn() -> Result<()> + Send + Sync>>,
    result: AuthCheckCache<(), Arc<SecretSpecError>>,
    policy: super::RetryPolicy,
    request: Option<crate::request::RequestContext>,
    managed_ready: Mutex<bool>,
}

impl PreflightGuard {
    pub(super) fn new(pwp: ProviderWithPreflight) -> Self {
        Self {
            inner: pwp.provider,
            preflight: pwp.preflight,
            result: AuthCheckCache::default(),
            policy: super::RetryPolicy::default(),
            request: None,
            managed_ready: Mutex::new(false),
        }
    }

    pub(super) fn for_request(
        pwp: ProviderWithPreflight,
        request: crate::request::RequestContext,
    ) -> Self {
        let mut guard = Self::new(pwp);
        guard.request = Some(request);
        guard
    }

    fn check(&self) -> Result<()> {
        let Some(f) = &self.preflight else {
            return Ok(());
        };
        if let Some(request) = &self.request {
            // A cancelled request must never wait on, or poison, another request's probe.
            let mut ready = crate::managed_io::lock(&self.managed_ready, Some(request))?;
            if !*ready {
                self.policy
                    .run_cancellable(self.inner.name(), Some(request), f)?;
                *ready = true;
            }
            return Ok(());
        }
        let probe = || self.policy.run(self.inner.name(), f).map_err(Arc::new);
        let result = if let Some(scope) = self.inner.auth_scope_key() {
            PREFLIGHT_AUTH_CACHE.check((self.inner.name().to_string(), scope), probe)
        } else {
            self.result.check((), probe)
        };
        result.map_err(SecretSpecError::SharedProvider)
    }
}

impl Provider for PreflightGuard {
    fn set_retry_policy(&mut self, policy: super::RetryPolicy) {
        self.policy = policy;
        self.inner.set_retry_policy(policy);
    }
    fn retry_ownership(&self) -> super::RetryOwnership {
        self.inner.retry_ownership()
    }
    fn retry_safe(&self, operation: super::RetryOperation, addr: Address<'_>) -> bool {
        self.inner.retry_safe(operation, addr)
    }

    fn convention_address(&self, project: &str, profile: &str, key: &str) -> Result<NativeAddress> {
        // Pure naming, no I/O: needs no auth preflight.
        self.inner.convention_address(project, profile, key)
    }

    fn supported_coords(&self) -> &'static [&'static str] {
        self.inner.supported_coords()
    }

    fn supports_coord(&self, name: &str) -> bool {
        self.inner.supports_coord(name)
    }

    fn resolve_coords<'a>(&self, addr: Address<'a>) -> Result<Cow<'a, NativeAddress>> {
        // Pure naming, no I/O: needs no auth preflight.
        self.inner.resolve_coords(addr)
    }

    fn configured_entry_coordinates<'a>(
        &self,
        addr: Address<'a>,
    ) -> Result<Cow<'a, NativeAddress>> {
        self.inner.configured_entry_coordinates(addr)
    }

    fn entry_coordinates<'a>(&self, addr: Address<'a>) -> Result<Cow<'a, NativeAddress>> {
        self.inner.entry_coordinates(addr)
    }

    fn entry_coordinates_many(&self, addrs: &[Address<'_>]) -> Result<Vec<NativeAddress>> {
        self.inner.entry_coordinates_many(addrs)
    }

    fn get(&self, addr: Address<'_>) -> Result<Option<SecretBytes>> {
        self.check()?;
        self.inner.get(addr)
    }

    fn get_with_metadata(&self, addr: Address<'_>) -> Result<Option<ProviderValue>> {
        self.check()?;
        self.inner.get_with_metadata(addr)
    }

    fn supports_read(&self) -> bool {
        self.inner.supports_read()
    }

    fn exists(&self, addr: Address<'_>) -> Result<bool> {
        self.check()?;
        self.inner.exists(addr)
    }

    fn set(&self, addr: Address<'_>, value: &SecretBytes) -> Result<()> {
        self.check()?;
        self.inner.set(addr, value)
    }

    /// Forwarded rather than left to the trait default, which would call
    /// `self.set` and drop the expiry the inner provider can honor.
    fn set_expiring(
        &self,
        addr: Address<'_>,
        value: &SecretBytes,
        max_age: std::time::Duration,
    ) -> Result<()> {
        self.check()?;
        self.inner.set_expiring(addr, value, max_age)
    }

    fn delete(&self, addr: Address<'_>) -> Result<bool> {
        self.check()?;
        self.inner.delete(addr)
    }

    fn supports_delete(&self) -> bool {
        self.inner.supports_delete()
    }

    fn deletion_unsupported(&self) -> SecretSpecError {
        self.inner.deletion_unsupported()
    }

    fn check_deletable(&self, addr: Address<'_>) -> Result<()> {
        self.inner.check_deletable(addr)
    }

    fn check_writable(&self, addr: Address<'_>) -> Result<()> {
        self.inner.check_writable(addr)
    }

    fn generated_value_persistence(&self) -> ProducedValuePersistence {
        // Capability inspection is pure and must not trigger authentication.
        self.inner.generated_value_persistence()
    }

    fn prompted_value_persistence(&self) -> ProducedValuePersistence {
        // Capability inspection is pure and must not trigger authentication.
        self.inner.prompted_value_persistence()
    }

    fn describe_write_target(&self, addr: Address<'_>) -> Result<String> {
        self.inner.describe_write_target(addr)
    }

    fn auth_scope_key(&self) -> Option<String> {
        self.inner.auth_scope_key()
    }

    fn name(&self) -> &str {
        self.inner.name()
    }

    fn uri(&self) -> String {
        self.inner.uri()
    }

    fn same_entry(&self, other: &dyn Provider, addr: Address<'_>) -> Result<bool> {
        self.inner.same_entry(other, addr)
    }

    fn same_entries(
        &self,
        self_addr: Address<'_>,
        other: &dyn Provider,
        other_addr: Address<'_>,
    ) -> Result<bool> {
        self.inner.same_entries(self_addr, other, other_addr)
    }

    fn storage_identity(&self) -> String {
        self.inner.storage_identity()
    }

    fn entry_container_identity(&self) -> String {
        self.inner.entry_container_identity()
    }

    fn physical_store_path(&self) -> Option<&std::path::Path> {
        self.inner.physical_store_path()
    }

    fn configured_physical_store_path(&self) -> Option<&std::path::Path> {
        self.inner.configured_physical_store_path()
    }

    fn set_reason(&self, reason: Option<String>) {
        self.inner.set_reason(reason);
    }

    fn set_requested_authorization_duration(&self, duration: Option<std::time::Duration>) {
        self.inner.set_requested_authorization_duration(duration);
    }

    fn set_caller(&self, caller: Option<crate::CallerContext>) {
        self.inner.set_caller(caller);
    }

    fn set_project(&self, project: &str) {
        self.inner.set_project(project);
    }

    fn set_profile(&self, profile: &str) {
        self.inner.set_profile(profile);
    }

    fn with_base_dir(&mut self, base_dir: &std::path::Path) {
        self.inner.with_base_dir(base_dir);
    }

    fn with_credentials(&mut self, credentials: ProviderCredentials) {
        self.inner.with_credentials(credentials);
    }

    fn reflect(&self, context: DiscoveryContext<'_>) -> Result<HashMap<String, crate::Secret>> {
        self.check()?;
        self.inner.reflect(context)
    }

    fn get_many(&self, requests: &[(&str, Address<'_>)]) -> Result<HashMap<String, SecretBytes>> {
        self.check()?;
        self.inner.get_many(requests)
    }

    fn get_many_with_metadata(
        &self,
        requests: &[(&str, Address<'_>)],
    ) -> Result<HashMap<String, ProviderValue>> {
        self.check()?;
        self.inner.get_many_with_metadata(requests)
    }

    fn exists_many(&self, requests: &[(&str, Address<'_>)]) -> Result<HashSet<String>> {
        self.check()?;
        self.inner.exists_many(requests)
    }
}

#[cfg(test)]
mod tests {
    use super::{AuthCheckCache, PreflightGuard, ProviderWithPreflight};
    use crate::config::NativeAddress;
    use crate::provider::{Address, Provider, RetryPolicy, RetryingProvider};
    use crate::{Result, SecretBytes, SecretSpecError};
    use std::cell::Cell;
    use std::sync::{Arc, Mutex};

    struct ProfileRecordingProvider {
        profile: Arc<Mutex<Option<String>>>,
    }

    impl Provider for ProfileRecordingProvider {
        fn convention_address(
            &self,
            _project: &str,
            _profile: &str,
            key: &str,
        ) -> Result<NativeAddress> {
            Ok(NativeAddress {
                item: key.to_string(),
                ..Default::default()
            })
        }

        fn get(&self, _addr: Address<'_>) -> Result<Option<SecretBytes>> {
            Ok(None)
        }

        fn set(&self, _addr: Address<'_>, _value: &SecretBytes) -> Result<()> {
            Ok(())
        }

        fn name(&self) -> &str {
            "profile-recording"
        }

        fn uri(&self) -> String {
            "profile-recording://".to_string()
        }

        fn auth_scope_key(&self) -> Option<String> {
            Some("preflight-cancellation-test".into())
        }

        fn deletion_unsupported(&self) -> SecretSpecError {
            SecretSpecError::ProviderOperationFailed("this store retains every entry".into())
        }

        fn set_profile(&self, profile: &str) {
            *self.profile.lock().unwrap() = Some(profile.to_string());
        }
    }

    #[test]
    fn success_probes_once_per_key() {
        let cache: AuthCheckCache<_, String> = AuthCheckCache::default();
        let probes = Cell::new(0);
        for _ in 0..3 {
            let result = cache.check("key", || {
                probes.set(probes.get() + 1);
                Ok(())
            });
            assert_eq!(result, Ok(()));
        }
        assert_eq!(probes.get(), 1);
    }

    #[tokio::test]
    async fn managed_probes_do_not_wait_for_other_requests() {
        use std::time::Duration;
        let (started, start) = tokio::sync::oneshot::channel();
        let handle = crate::CancellationHandle::new();
        let cancel = handle.clone();
        let task = tokio::spawn(async move {
            crate::request::run(&handle, move |request| {
                let started = Mutex::new(Some(started));
                let probe_request = request.clone();
                let guard = PreflightGuard::for_request(
                    ProviderWithPreflight {
                        provider: Box::new(ProfileRecordingProvider {
                            profile: Arc::new(Mutex::new(None)),
                        }),
                        preflight: Some(Box::new(move || {
                            if let Some(started) = started.lock().unwrap().take() {
                                started.send(()).unwrap();
                            }
                            probe_request.wait(Duration::from_secs(30))
                        })),
                    },
                    request,
                );
                guard.check()
            })
            .await
        });
        start.await.unwrap();
        let second_handle = crate::CancellationHandle::new();
        let second = crate::request::run(&second_handle, |request| {
            let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let counted = Arc::clone(&calls);
            let guard = PreflightGuard::for_request(
                ProviderWithPreflight {
                    provider: Box::new(ProfileRecordingProvider {
                        profile: Arc::new(Mutex::new(None)),
                    }),
                    preflight: Some(Box::new(move || {
                        counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        Ok(())
                    })),
                },
                request,
            );
            guard.check()?;
            guard.check()?;
            assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
            Ok(())
        });
        let result = tokio::time::timeout(Duration::from_secs(2), second).await;
        cancel.cancel();
        result.unwrap().unwrap();
        assert_eq!(task.await.unwrap().unwrap_err().kind(), "cancelled");
    }

    #[test]
    fn failure_is_not_cached() {
        let cache: AuthCheckCache<_, String> = AuthCheckCache::default();
        assert_eq!(
            cache.check("key", || Err("not signed in".to_string())),
            Err("not signed in".to_string())
        );
        assert_eq!(cache.check("key", || Ok(())), Ok(()));

        let probes = Cell::new(0);
        assert_eq!(
            cache.check("key", || {
                probes.set(probes.get() + 1);
                Ok(())
            }),
            Ok(())
        );
        assert_eq!(probes.get(), 0);
    }

    #[test]
    fn keys_are_independent() {
        let cache: AuthCheckCache<_, String> = AuthCheckCache::default();
        assert_eq!(cache.check("a", || Ok(())), Ok(()));
        assert_eq!(
            cache.check("b", || Err("nope".to_string())),
            Err("nope".to_string())
        );
        assert_eq!(cache.check("a", || Err("unused".to_string())), Ok(()));
    }

    #[test]
    fn set_profile_reaches_the_provider_through_preflight_guard() {
        let profile = Arc::new(Mutex::new(None));
        let guard = PreflightGuard::new(ProviderWithPreflight {
            provider: Box::new(ProfileRecordingProvider {
                profile: Arc::clone(&profile),
            }),
            preflight: Some(Box::new(|| panic!("set_profile must not run preflight"))),
        });

        guard.set_profile("production");

        assert_eq!(profile.lock().unwrap().as_deref(), Some("production"));
    }

    #[test]
    fn deletion_diagnostic_survives_the_provider_wrappers() {
        let backend = Arc::new(ProfileRecordingProvider {
            profile: Arc::default(),
        });
        let guard = PreflightGuard::new(ProviderWithPreflight {
            provider: Box::new(Arc::clone(&backend)),
            preflight: Some(Box::new(|| panic!("the diagnostic must not run preflight"))),
        });
        let provider: Box<dyn Provider> = Box::new(RetryingProvider::new(
            Box::new(guard),
            RetryPolicy::default(),
        ));

        assert!(matches!(
            provider.deletion_unsupported(),
            SecretSpecError::ProviderOperationFailed(message) if message == "this store retains every entry"
        ));
    }
}

#[cfg(test)]
mod retry_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    #[test]
    fn concurrent_probes_share_one_success() {
        let cache = Arc::new(AuthCheckCache::<&str, String>::default());
        let calls = Arc::new(AtomicUsize::new(0));
        let start = Arc::new(std::sync::Barrier::new(9));
        std::thread::scope(|scope| {
            for _ in 0..8 {
                let cache = cache.clone();
                let calls = calls.clone();
                let start = start.clone();
                scope.spawn(move || {
                    start.wait();
                    cache
                        .check("same", || {
                            calls.fetch_add(1, Ordering::SeqCst);
                            Ok(())
                        })
                        .unwrap();
                });
            }
            start.wait();
        });
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }
    #[test]
    fn failed_per_instance_preflight_retains_retry_advice_and_can_recover() {
        let cache = AuthCheckCache::<(), Arc<SecretSpecError>>::default();
        let failure = cache
            .check((), || {
                Err(Arc::new(super::super::retry::transient(
                    SecretSpecError::ProviderOperationFailed("temporary".into()),
                    Some(std::time::Duration::ZERO),
                )))
            })
            .unwrap_err();
        let shared = SecretSpecError::SharedProvider(failure);
        assert_eq!(
            super::super::retry::retry_hint(&shared),
            Some(Some(std::time::Duration::ZERO))
        );
        cache.check((), || Ok(())).unwrap();
    }
}
