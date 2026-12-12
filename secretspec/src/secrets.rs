//! Core secrets management functionality

use crate::audit::{AuditAction, AuditContext, AuditLogger, AuditOutcome, AuditPurpose};
use crate::cache::{self, CacheEntryStatus, CacheOwnership};
use crate::compiled_spec::{CompiledSpec, MissingPolicy};
use crate::config::{
    Config, CredentialSource, ExtractFormat, GlobalConfig, NativeAddress, Profile, ProviderAlias,
    RequireReason, Resolved, SecretEncoding, SecretExtract,
};
use crate::error::{Result, SecretSpecError};
use crate::plan::{PlannedIssuance, PlannedSecret, ResolutionPlan, ResolvedCache, Route};
use crate::prompt::CheckedPrompt;
use crate::provider::bootstrap::{BootstrapEnvironment, BootstrapSource};
use crate::provider::{
    Address, OwnedAddress, ProducedValuePersistence, Provider as ProviderTrait,
    ProviderCredentials, ProviderValue, same_storage_container,
};
use crate::report::{Derivation, ResolutionReport, ResolutionStatus, SecretResolution};
use crate::resolve::{
    NamedResolution, RESOLVE_SCHEMA_VERSION, ResolveResponse, ResolvedSecret, ResolvedSource,
};
use crate::spec::Spec;
use crate::validation::{ConstraintKind, ConstraintViolation, ValidatedSecrets, ValidationErrors};
use crate::{CallerContext, SecretBytes};
use colored::Colorize;
use data_encoding::{
    BASE64, BASE64_NOPAD, BASE64URL, BASE64URL_NOPAD, Encoding, HEXLOWER, HEXLOWER_PERMISSIVE,
};
use secrecy::zeroize::Zeroizing;
use secrecy::{ExposeSecret, SecretSlice, SecretString};
#[cfg(unix)]
use signal_hook::consts::signal::{SIGHUP, SIGINT, SIGTERM};
#[cfg(unix)]
use signal_hook::iterator::{Handle as SignalHandle, Signals};
#[cfg(feature = "cli")]
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::env;
use std::hash::Hash;
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};
use std::sync::{Arc, Mutex};
#[cfg(unix)]
use std::thread::JoinHandle;
use std::time::Duration;

#[cfg(unix)]
struct ChildSignalForwarder {
    signals: Option<Signals>,
    handle: SignalHandle,
    thread: Option<JoinHandle<Signals>>,
    poll_signals: bool,
}

#[cfg(unix)]
impl ChildSignalForwarder {
    /// Install handlers before spawning the child so a signal cannot slip
    /// through while SecretSpec is becoming the child's supervisor.
    fn prepare() -> io::Result<Self> {
        use std::os::fd::AsRawFd;
        use std::os::unix::net::UnixStream;

        // Some sandboxes permit socketpair/read/write but deny send/recv,
        // which Signal Hook uses for wake-ups. Its pending signal flags still
        // work there, so fall back to bounded polling rather than blocking on
        // a wake-up that can never arrive (including during shutdown).
        let (reader, writer) = UnixStream::pair()?;
        let mut byte = 0u8;
        // SAFETY: both descriptors are live sockets and the one-byte buffers
        // remain valid for these nonblocking calls.
        let wakeup_available = unsafe {
            libc::send(
                writer.as_raw_fd(),
                b"X".as_ptr().cast(),
                1,
                libc::MSG_DONTWAIT,
            ) == 1
                && libc::recv(
                    reader.as_raw_fd(),
                    (&mut byte as *mut u8).cast(),
                    1,
                    libc::MSG_DONTWAIT,
                ) == 1
        };
        let signals = Signals::new([SIGTERM, SIGINT, SIGHUP])?;
        let handle = signals.handle();
        Ok(Self {
            signals: Some(signals),
            handle,
            thread: None,
            poll_signals: !wakeup_available,
        })
    }

    fn start(&mut self, child_pid: u32) {
        let mut signals = self
            .signals
            .take()
            .expect("signal forwarder can only be started once");
        let poll_signals = self.poll_signals;
        self.thread = Some(std::thread::spawn(move || {
            let forward = |signal| {
                // `kill` is async-signal-safe, and this call runs on an ordinary
                // thread rather than inside the installed signal handler. The
                // child may already have exited, in which case ESRCH is benign.
                unsafe {
                    libc::kill(child_pid as libc::pid_t, signal);
                }
            };
            if poll_signals {
                while !signals.is_closed() {
                    for signal in signals.pending() {
                        forward(signal);
                    }
                    std::thread::park_timeout(Duration::from_millis(50));
                }
            } else {
                for signal in signals.forever() {
                    forward(signal);
                }
            }
            // Handle::close can still be sending its wakeup when this loop exits.
            // Keep the receiving socket alive in the thread result until join.
            signals
        }));
    }
}

#[cfg(unix)]
impl Drop for ChildSignalForwarder {
    fn drop(&mut self) {
        self.handle.close();
        if let Some(thread) = self.thread.take() {
            thread.thread().unpark();
            let _ = thread.join();
        }
    }
}

fn command_exit_code(status: ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }

    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(signal) = status.signal() {
            return 128 + signal;
        }
    }

    1
}

/// Format the human-facing name and optional description used by status output.
///
/// The name carries the visual emphasis while the description is secondary.
/// When no description is available, omit it entirely instead of printing a
/// repetitive placeholder (and avoid leaving a dangling separator).
fn format_secret_label(name: &str, description: Option<&str>) -> String {
    match description {
        Some(description) => format!(
            "{} {} {}",
            name.cyan().bold(),
            "-".dimmed(),
            description.dimmed()
        ),
        None => name.cyan().bold().to_string(),
    }
}

/// Preserve the established missing-secret error for ordinary required fields,
/// while retaining structured group diagnostics for cross-secret constraints.
fn validation_failure(errors: ValidationErrors) -> SecretSpecError {
    if errors.constraint_violations.is_empty() {
        SecretSpecError::RequiredSecretMissing(errors.missing_required.join(", "))
    } else {
        SecretSpecError::ValidationFailed(Box::new(errors))
    }
}

/// Which declared secrets a single-secret resolution can see.
///
/// A scope narrows what a session resolves, but it is a `check`/`run`/`export`
/// concept: `secretspec get NAME` names one secret and has no `--scope`, so it
/// reads the whole profile. The SDK's [`Secrets::resolve_named`] resolves the
/// session's surface instead, scope included.
#[derive(Clone, Copy)]
enum Surface {
    /// The scope intersection, or the whole profile when no scope is active.
    Scoped,
    /// Every secret the profile declares, whatever the active scope.
    WholeProfile,
}

impl Surface {
    fn names(self, secrets: &Secrets, profile: &str) -> Result<Vec<String>> {
        match self {
            Self::Scoped => secrets.resolve_profile_secret_names(Some(profile)),
            Self::WholeProfile => secrets.profile_secret_names_unscoped(Some(profile)),
        }
    }
}

/// Translates a resolution entry's provenance flags into the value-carrying
/// response's [`ResolvedSource`]. Shared so a batch resolve and a named one
/// cannot disagree about where a value came from.
fn resolved_source(entry: &SecretResolution) -> ResolvedSource {
    if entry.generated {
        ResolvedSource::Generated
    } else if entry.default_applied {
        ResolvedSource::Default
    } else if entry.composed {
        ResolvedSource::Composed
    } else {
        ResolvedSource::Provider
    }
}

/// Stands in for a secret's name in diagnostics when the active scope hides it.
///
/// Every accessed-but-not-visible secret is by construction a dependency of a
/// visible derived secret, so this describes what it is without disclosing
/// which secret it is.
pub(crate) const HIDDEN_SECRET_LABEL: &str = "a hidden derived-secret input";

/// Emits a warning when a provider in a fallback chain fails so the user
/// can see why a particular link was skipped, without aborting the chain.
///
/// `display_uri` must already be credential-free: pass the provider's
/// reconstructed [`uri()`](ProviderTrait::uri) when a provider was built, or
/// [`redact_uri_strict`] of the raw alias when construction itself failed. This
/// function does not redact, so it never strips legitimate attribution (e.g. an
/// `awssm://…?prefix=…`) from a provider's own `uri()`.
///
/// [`redact_uri_strict`]: crate::audit::redact_uri_strict
fn warn_provider_failure(display_uri: &str, secret_name: &str, err: &SecretSpecError) {
    eprintln!(
        "{} provider {} failed for {}: {}; trying next provider in chain",
        "warning:".yellow(),
        display_uri.bold(),
        secret_name.bold(),
        err
    );
}

/// The error for a declared provider credential that could not be found in its
/// source provider. Names the credential, the provider needing it, the exact
/// location searched, and how to fix it.
fn credential_missing_error(name: &str, alias_spec: &str, location: &str) -> SecretSpecError {
    SecretSpecError::ProviderOperationFailed(format!(
        "credential '{name}' for provider '{alias_spec}' was not found in {location}; \
         store it there with `secretspec config provider login {alias_spec}`"
    ))
}

fn credential_empty_error(name: &str, alias_spec: &str, location: &str) -> SecretSpecError {
    SecretSpecError::ProviderOperationFailed(format!(
        "credential '{name}' for provider '{alias_spec}' resolved to an empty value from \
         {location}; store a non-empty value with `secretspec config provider login \
         {alias_spec}` or remove the credential to use the provider's environment fallback"
    ))
}

/// An alias's credential entries sorted by semantic name. The one
/// ordering rule, so fetch order, validation-error order, and the login prompt
/// order all agree.
fn sorted_credential_entries(
    credentials: &HashMap<String, CredentialSource>,
) -> Vec<(&String, &CredentialSource)> {
    let mut entries: Vec<(&String, &CredentialSource)> = credentials.iter().collect();
    entries.sort_by_key(|(name, _)| name.as_str());
    entries
}

/// Warn that a cache operation failed. A cache only accelerates a route, so its
/// failures are reported and never turn a successful operation into an error.
fn cache_warning(secret_name: &str, message: impl std::fmt::Display) {
    eprintln!(
        "{} cache failed for {}: {}",
        "warning:".yellow(),
        secret_name.bold(),
        message
    );
}

/// As [`cache_warning`], for a failure on the read path, where the authoritative
/// route still gets its turn.
fn cache_read_warning(secret_name: &str, message: impl std::fmt::Display) {
    cache_warning(
        secret_name,
        format!("{message}; consulting authoritative providers"),
    );
}

/// The secrets of one cache group, for a warning that covers all of them: a
/// cache store that cannot be built or read fails every secret it holds, and
/// naming them once is more useful than one warning per secret.
fn group_names(group: &[&PlannedSecret]) -> String {
    group
        .iter()
        .map(|planned| planned.name.as_str())
        .collect::<Vec<_>>()
        .join(", ")
}

/// What a stored cache entry can do for the read that found it.
enum CachedEntry {
    /// Fresh, and written for this route: serve it.
    Fresh {
        value: ProviderValue,
        refresh_at_unix_ms: Option<u64>,
    },
    /// A SecretSpec entry no read will serve: expired regardless of owner, or
    /// ours but unreadable or written for another route or freshness policy.
    /// Safe to drop.
    Stale,
    /// Not ours to serve *or* to drop: another project's entry, or a value
    /// SecretSpec never wrote.
    Foreign,
}

/// Decide what a stored entry is worth to this read.
///
/// Most cache stores cannot expire a value on their own, so this check *is* the
/// expiry: the envelope records its absolute expiration time. An entry that
/// merely no longer applies (route change, expiry) is a silent miss; one that
/// belongs to someone else is warned about, since it means this route is
/// addressing a store something else writes to.
fn cached_entry(
    planned: &PlannedSecret,
    cache: &ResolvedCache,
    stored: &SecretBytes,
    project: &str,
    profile: &str,
) -> CachedEntry {
    let route_fingerprint = planned.cache_fingerprint(cache, project, profile);
    match cache::inspect_entry(
        stored,
        project,
        profile,
        &route_fingerprint,
        cache.max_age_secs,
    ) {
        Ok(CacheEntryStatus::Fresh {
            value,
            refresh_at_unix_ms,
            expires_at_unix_ms,
            revision,
        }) => CachedEntry::Fresh {
            value: ProviderValue::new(value, expires_at_unix_ms).with_revision(revision),
            refresh_at_unix_ms,
        },
        Ok(CacheEntryStatus::Stale) => CachedEntry::Stale,
        Ok(CacheEntryStatus::OursUnreadable) => {
            cache_read_warning(&planned.name, "the cache entry could not be read");
            CachedEntry::Stale
        }
        Ok(CacheEntryStatus::Foreign { project, profile }) => {
            cache_read_warning(
                &planned.name,
                format!("the cache holds {project}/{profile}'s entry at this address"),
            );
            CachedEntry::Foreign
        }
        Ok(CacheEntryStatus::Unrecognized) => {
            cache_read_warning(
                &planned.name,
                "the cache holds a value SecretSpec did not write",
            );
            CachedEntry::Foreign
        }
        Err(error) => {
            cache_read_warning(&planned.name, error);
            CachedEntry::Stale
        }
    }
}

/// Convention-path profile segment for provider credentials. A provider's
/// authentication (an access token, an AppRole id) is a property of the alias,
/// not of any one profile, so a convention-path credential is stored under one
/// fixed segment rather than the active profile. Scoping it by profile would
/// make a credential stored via `config provider login` (which runs under the
/// session profile) invisible when the provider is later used under a different
/// profile, hard-erroring with "credential not found".
const PROVIDER_CREDENTIAL_SCOPE: &str = "_provider";

impl CredentialSource {
    /// Credential-free provider text for prompts and diagnostics.
    pub(crate) fn display_provider(&self) -> String {
        crate::audit::redact_uri_strict(&self.provider)
    }

    /// The store location this source reads and writes: the pinned `ref`, or
    /// the profile-independent convention path for the active project. The
    /// single derivation both [`Secrets::resolve_provider_credentials`] (read)
    /// and [`Secrets::store_provider_credential`] (write) use, so
    /// login-then-resolve round-trips regardless of the profile either runs
    /// under.
    fn address<'a>(&'a self, project: &'a str, name: &'a str) -> Address<'a> {
        match &self.reference {
            Some(reference) => Address::Native(reference),
            None => Address::convention(project, PROVIDER_CREDENTIAL_SCOPE, name),
        }
    }

    /// Human-readable `<provider> at <location>` for prompts and errors,
    /// describing exactly what [`Self::address`] resolves to. The source spec
    /// is redacted: a URI-form source may embed an inline credential
    /// (`onepassword+token://tok@Vault`), and this string reaches stderr and
    /// the `config provider login` output.
    fn location(&self, project: &str, name: &str) -> String {
        let provider = self.display_provider();
        match &self.reference {
            Some(reference) => format!("{provider} at {}", reference.render()),
            None => format!("{provider} at {project}/{PROVIDER_CREDENTIAL_SCOPE}/{name}"),
        }
    }
}

type ProviderCredentialsKey = (String, String);
type ProviderKey = (String, String);
struct BrokerCredentialSource {
    source: CredentialSource,
    provider: Arc<dyn ProviderTrait>,
}

/// Host-side resolver for credentials requested by one external provider.
///
/// A manifest mapping is an explicit override, not a declaration of the
/// endpoint's complete credential vocabulary. Requests without a mapping use
/// SecretSpec's provider-private keyring namespace. Values are memoized only
/// for the lifetime of the provider operation that owns this broker.
struct SecretsProviderCredentialBroker {
    alias: String,
    principal: crate::provider::external::ProviderCredentialPrincipal,
    project: String,
    profile: String,
    configured: HashMap<String, BrokerCredentialSource>,
    fallback: crate::provider::external::KeyringCredentialBroker,
    prompt: Option<ProviderCredentialPrompt>,
    cache: Mutex<HashMap<(String, String), Option<SecretBytes>>>,
    audit: Option<Arc<AuditLogger>>,
    reason: Option<String>,
    caller: Option<CallerContext>,
    #[cfg(feature = "cli")]
    purpose: Option<IpcAuditPurpose>,
}

impl SecretsProviderCredentialBroker {
    fn record(
        &self,
        action: AuditAction,
        name: &str,
        provider_uri: String,
        reference: Option<&NativeAddress>,
        outcome: AuditOutcome,
        error_kind: Option<&str>,
    ) {
        let Some(logger) = &self.audit else { return };
        #[cfg(feature = "cli")]
        let purpose = self.purpose.as_ref().map(|purpose| AuditPurpose {
            consumer: &purpose.consumer,
            operation: &purpose.operation,
            host: purpose.host.as_deref(),
            path: purpose.path.as_deref(),
        });
        #[cfg(not(feature = "cli"))]
        let purpose: Option<AuditPurpose<'_>> = None;
        logger.record(
            action,
            AuditContext {
                project: &self.project,
                profile: &self.profile,
                scope: None,
                key: Some(name),
                keys: &[],
                command: Some("credential"),
                provider_uri: Some(provider_uri),
                reference: reference.map(NativeAddress::render),
                outcome,
                error_kind,
                interaction: None,
                reason: self.reason.as_deref(),
                caller: self.caller.as_ref(),
                purpose,
            },
        );
    }
}

impl crate::provider::external::ProviderCredentialBroker for SecretsProviderCredentialBroker {
    fn get(
        &self,
        principal: &crate::provider::external::ProviderCredentialPrincipal,
        request: &secretspec_ipc::protocol::callback::CredentialParams,
    ) -> Result<Option<SecretBytes>> {
        // The responder supplies the discovered endpoint's principal, but retain
        // this check at the authority boundary so a future caller cannot reuse
        // a broker across provider principals.
        if *principal != self.principal {
            return Err(SecretSpecError::ProviderOperationFailed(
                "external provider credential principal changed".to_string(),
            ));
        }
        let identity = (
            if self.configured.contains_key(&request.name) {
                String::new()
            } else {
                request.scope.clone()
            },
            request.name.clone(),
        );
        // Hold the per-operation cache lock through population. Credential
        // callbacks may be concurrent; single-flight prevents duplicate source
        // reads or duplicate interactive prompts for one identity.
        let mut cache = self
            .cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(cached) = cache.get(&identity).cloned() {
            return Ok(cached);
        }

        let value = if let Some(configured) = self.configured.get(&request.name) {
            let fetched = configured
                .provider
                .get(configured.source.address(&self.project, &request.name));
            let (outcome, error_kind) = match &fetched {
                Ok(Some(_)) => (AuditOutcome::Found, None),
                Ok(None) => (AuditOutcome::Missing, None),
                Err(error) => (AuditOutcome::Error, Some(error.kind())),
            };
            self.record(
                AuditAction::Get,
                &request.name,
                configured.provider.uri(),
                configured.source.reference.as_ref(),
                outcome,
                error_kind,
            );
            match fetched? {
                Some(value) => Some(value),
                None if self.prompt.is_none() || !request.required => {
                    return Err(credential_missing_error(
                        &request.name,
                        &self.alias,
                        &configured.source.location(&self.project, &request.name),
                    ));
                }
                None => None,
            }
        } else {
            let address = crate::provider::external::brokered_credential_address(
                principal,
                &request.scope,
                &request.name,
            );
            let fetched = crate::provider::external::ProviderCredentialBroker::get(
                &self.fallback,
                principal,
                request,
            );
            let (outcome, error_kind) = match &fetched {
                Ok(Some(_)) => (AuditOutcome::Found, None),
                Ok(None) => (AuditOutcome::Missing, None),
                Err(error) => (AuditOutcome::Error, Some(error.kind())),
            };
            self.record(
                AuditAction::Get,
                &request.name,
                "keyring://".to_string(),
                Some(&address),
                outcome,
                error_kind,
            );
            fetched?
        };

        let value = match (value, &self.prompt) {
            (None, Some(prompt)) if request.required => {
                let configured = self.configured.get(&request.name);
                if let Some(entry) = configured {
                    let result = entry
                        .provider
                        .check_writable(entry.source.address(&self.project, &request.name));
                    if let Err(error) = &result {
                        self.record(
                            AuditAction::Set,
                            &request.name,
                            entry.provider.uri(),
                            entry.source.reference.as_ref(),
                            AuditOutcome::Error,
                            Some(error.kind()),
                        );
                    }
                    result?;
                }
                let value = prompt(
                    &self.alias,
                    principal.scheme(),
                    request,
                    configured.map(|entry| &entry.source),
                )?
                .filter(|value| !value.expose_secret().is_empty());
                if let Some(value) = &value {
                    let (result, uri, reference) = match configured {
                        Some(entry) => {
                            let address = entry.source.address(&self.project, &request.name);
                            (
                                entry.provider.set(address, value),
                                entry.provider.uri(),
                                entry.source.reference.clone(),
                            )
                        }
                        None => (
                            crate::provider::external::store_brokered_credential(
                                principal,
                                &request.scope,
                                &request.name,
                                value,
                            )
                            .map(|_| ()),
                            "keyring://".to_string(),
                            Some(crate::provider::external::brokered_credential_address(
                                principal,
                                &request.scope,
                                &request.name,
                            )),
                        ),
                    };
                    self.record(
                        AuditAction::Set,
                        &request.name,
                        uri,
                        reference.as_ref(),
                        if result.is_ok() {
                            AuditOutcome::Written
                        } else {
                            AuditOutcome::Error
                        },
                        result.as_ref().err().map(|error| error.kind()),
                    );
                    result?;
                }
                value
            }
            (value, _) => value,
        };
        // An optional miss must not suppress a later required request's prompt.
        if value.is_some() || self.prompt.is_none() {
            cache.insert(identity, value.clone());
        }
        Ok(value)
    }

    fn interactive(&self) -> bool {
        self.prompt.is_some()
    }
}
type GroupFetch<'a> = (
    Option<&'a str>,
    Vec<&'a PlannedSecret>,
    Box<dyn ProviderTrait>,
);

struct FallbackReadRequest<'a> {
    planned: &'a PlannedSecret,
    diagnostic_name: &'a str,
    provider_specs: &'a [String],
    project: &'a str,
    profile: &'a str,
}

struct FallbackRead {
    value: Option<ProviderValue>,
    provider_uri: Option<String>,
    native_address: Option<NativeAddress>,
}

impl FallbackRead {
    fn missing(provider_uri: Option<String>, native_address: Option<NativeAddress>) -> Self {
        Self {
            value: None,
            provider_uri,
            native_address,
        }
    }
}

type FallbackReadResult = Result<FallbackRead>;

struct PreparedImport {
    planned: PlannedSecret,
    target_provider: Arc<dyn ProviderTrait>,
    /// The route's primary provider spec, shared by every entry whose
    /// `target_provider` is the same instance.
    target_group: Option<String>,
    source_address: OwnedAddress,
    target_address: OwnedAddress,
    source_value: Option<SecretBytes>,
    target_value: Option<SecretBytes>,
    copied: bool,
    source_deleted: bool,
}

/// One selectable alias whose address mapping diverges from a literal import
/// source even though both providers address the same storage container.
struct ImportAliasDivergence {
    alias: String,
    affected_secrets: Vec<String>,
}

#[derive(Default)]
struct ImportSummary {
    imported: usize,
    already_exists: usize,
    not_found: usize,
    deleted_from_source: usize,
    kept_in_source: usize,
}

impl ImportSummary {
    fn audit_outcome(&self) -> AuditOutcome {
        if self.imported > 0 {
            AuditOutcome::Written
        } else if self.already_exists > 0 {
            AuditOutcome::Found
        } else {
            AuditOutcome::Missing
        }
    }
}

/// Stateful import operation whose methods mirror the mutation boundary:
/// prepare first, copy second, verify third, and only then delete sources.
struct ImportPlan<'a> {
    secrets: &'a Secrets,
    from_provider: &'a str,
    profile: String,
    delete_source: bool,
    source_provider: Option<Arc<dyn ProviderTrait>>,
    source_uri: Option<String>,
    source_display: Option<String>,
    entries: Vec<PreparedImport>,
    read_names: Vec<String>,
    summary: ImportSummary,
}

impl<'a> ImportPlan<'a> {
    fn new(
        secrets: &'a Secrets,
        from_provider: &'a str,
        profile: String,
        delete_source: bool,
    ) -> Self {
        Self {
            secrets,
            from_provider,
            profile,
            delete_source,
            source_provider: None,
            source_uri: None,
            source_display: None,
            entries: Vec::new(),
            read_names: Vec::new(),
            summary: ImportSummary::default(),
        }
    }

    fn run(&mut self) -> Result<()> {
        self.prepare_source()?;
        self.prepare_entries()?;
        self.validate_target_collisions()?;
        if self.delete_source {
            self.validate_cleanup_collisions()?;
        }
        self.copy_missing_targets()?;
        if self.delete_source {
            self.verify_copied_targets()?;
            self.delete_matching_sources()?;
        }
        self.report_entries();
        Ok(())
    }

    fn prepare_source(&mut self) -> Result<()> {
        let source = self
            .secrets
            .build_provider(self.from_provider.to_string(), Some(&self.profile))?;
        let provider_uri = source.uri();
        self.source_uri = Some(provider_uri.clone());
        self.source_display = Some(
            if self
                .secrets
                .lookup_provider_alias_entry(self.from_provider)
                .is_some()
            {
                format!("provider alias '{}' ({provider_uri})", self.from_provider)
            } else {
                provider_uri.clone()
            },
        );

        if self.delete_source && !self.secrets.provider_supports_delete(self.from_provider)? {
            return Err(SecretSpecError::ProviderOperationFailed(format!(
                "provider '{}' does not support deleting secrets and cannot be used with import --delete-source",
                source.name()
            )));
        }

        eprintln!(
            "Importing secrets from {} (profile: {})...\n",
            self.source_display
                .as_deref()
                .expect("source display is set with the provider URI")
                .blue(),
            self.profile.cyan()
        );
        self.source_provider = Some(Arc::from(source));
        Ok(())
    }

    fn prepare_entries(&mut self) -> Result<()> {
        let source_provider = Arc::clone(
            self.source_provider
                .as_ref()
                .expect("the source provider is prepared first"),
        );
        let import_names = self
            .secrets
            .profile_secret_names_unscoped(Some(&self.profile))?;
        let mut planned_imports = Vec::new();

        for name in import_names {
            let planned = self
                .secrets
                .plan_secret(&name, &self.profile, None)?
                .expect("Secret should exist since we're iterating over it");
            if planned.route.is_none() {
                continue;
            }
            if planned.extract().is_some() {
                return Err(SecretSpecError::ExtractedSecretReadOnly(
                    planned.name.clone(),
                ));
            }
            planned_imports.push(planned);
        }

        let divergences = self.secrets.literal_import_alias_divergences(
            self.from_provider,
            source_provider.as_ref(),
            &planned_imports,
            &self.profile,
        );
        Secrets::warn_literal_import_alias_divergences(
            self.source_uri
                .as_deref()
                .expect("the source URI is prepared first"),
            &divergences,
        );

        // Entries routed through the same provider share one instance, so a
        // provider that reads storage to canonicalize coordinates can answer
        // every collision check below from one batch.
        let mut target_providers: HashMap<Option<String>, Arc<dyn ProviderTrait>> = HashMap::new();
        let mut staged = Vec::new();
        for planned in planned_imports {
            let route = planned
                .route
                .as_ref()
                .expect("planned imports are provider-backed");

            self.read_names.push(planned.name.clone());
            let source_address = self.secrets.address_for_spec(
                &planned,
                Some(self.from_provider),
                &self.secrets.config.project.name,
                &self.profile,
            )?;
            let target_address = self.secrets.address_for_spec(
                &planned,
                route.group_key(),
                &self.secrets.config.project.name,
                &self.profile,
            )?;
            let target_group = route.group_key().map(str::to_string);
            let target_provider = match target_providers.get(&target_group) {
                Some(provider) => Arc::clone(provider),
                None => {
                    let provider: Arc<dyn ProviderTrait> = Arc::from(
                        self.secrets
                            .write_provider_for_route(route, Some(&self.profile))?,
                    );
                    target_providers.insert(target_group.clone(), Arc::clone(&provider));
                    provider
                }
            };
            staged.push(PreparedImport {
                planned,
                target_provider,
                target_group,
                source_address,
                target_address,
                source_value: None,
                target_value: None,
                copied: false,
                source_deleted: false,
            });
        }
        self.entries = staged;

        if self.delete_source {
            let pairs: Vec<(usize, usize)> = (0..self.entries.len()).map(|i| (i, i)).collect();
            if let Some((index, _)) = self.first_source_target_overlap(&pairs)? {
                return Err(SecretSpecError::ProviderOperationFailed(format!(
                    "refusing to delete '{}' from the import source because source and destination resolve to the same provider entry ({})",
                    self.entries[index].planned.name,
                    source_provider.uri()
                )));
            }
        }

        for entry in &mut self.entries {
            let source_value = source_provider.get(entry.source_address.as_address())?;
            let target_value = entry
                .target_provider
                .get(entry.target_address.as_address())?;
            if let Some(value) = &source_value {
                Secrets::validate_import_value(&entry.planned, &entry.planned.name, value)?;
                if target_value.is_none() {
                    entry
                        .target_provider
                        .check_writable(entry.target_address.as_address())?;
                }
                let target_will_match = target_value
                    .as_ref()
                    .is_none_or(|existing| existing.expose_secret() == value.expose_secret());
                if self.delete_source && target_will_match {
                    source_provider.check_deletable(entry.source_address.as_address())?;
                }
            }
            entry.source_value = source_value;
            entry.target_value = target_value;
        }
        Ok(())
    }

    /// Canonical destination coordinates of the entries at `indexes`,
    /// resolved in one batch per destination provider.
    fn target_entry_coordinates(
        &self,
        indexes: &HashSet<usize>,
    ) -> Result<HashMap<usize, NativeAddress>> {
        let mut sorted: Vec<usize> = indexes.iter().copied().collect();
        sorted.sort_unstable();
        let mut groups: BTreeMap<Option<&str>, Vec<usize>> = BTreeMap::new();
        for index in sorted {
            groups
                .entry(self.entries[index].target_group.as_deref())
                .or_default()
                .push(index);
        }

        let mut coordinates = HashMap::new();
        for indexes in groups.into_values() {
            let provider = &self.entries[indexes[0]].target_provider;
            let addresses: Vec<Address<'_>> = indexes
                .iter()
                .map(|index| self.entries[*index].target_address.as_address())
                .collect();
            let resolved = provider.entry_coordinates_many(&addresses)?;
            coordinates.extend(indexes.into_iter().zip(resolved));
        }
        Ok(coordinates)
    }

    /// Canonical source coordinates of the entries at `indexes`, resolved in
    /// one batch.
    fn source_entry_coordinates(
        &self,
        indexes: &HashSet<usize>,
    ) -> Result<HashMap<usize, NativeAddress>> {
        let source_provider = self
            .source_provider
            .as_ref()
            .expect("the source provider is prepared first");
        let mut sorted: Vec<usize> = indexes.iter().copied().collect();
        sorted.sort_unstable();
        let addresses: Vec<Address<'_>> = sorted
            .iter()
            .map(|index| self.entries[*index].source_address.as_address())
            .collect();
        let resolved = source_provider.entry_coordinates_many(&addresses)?;
        Ok(sorted.into_iter().zip(resolved).collect())
    }

    /// The first `(source, target)` pair whose source entry is the target's
    /// destination entry, reading provider storage at most once per provider.
    fn first_source_target_overlap(
        &self,
        pairs: &[(usize, usize)],
    ) -> Result<Option<(usize, usize)>> {
        let source_provider = self
            .source_provider
            .as_ref()
            .expect("the source provider is prepared first");
        // Only pairs in one storage container can name one entry. Deciding
        // that needs no storage reads, so coordinates are resolved only for
        // entries that could actually collide.
        let candidates: Vec<(usize, usize)> = pairs
            .iter()
            .copied()
            .filter(|(_, target)| {
                same_storage_container(
                    source_provider.as_ref(),
                    self.entries[*target].target_provider.as_ref(),
                )
            })
            .collect();
        if candidates.is_empty() {
            return Ok(None);
        }
        let sources = self.source_entry_coordinates(&candidates.iter().map(|p| p.0).collect())?;
        let targets = self.target_entry_coordinates(&candidates.iter().map(|p| p.1).collect())?;
        Ok(candidates
            .into_iter()
            .find(|(source, target)| sources[source] == targets[target]))
    }

    fn validate_target_collisions(&self) -> Result<()> {
        let mut candidates = Vec::new();
        for left in 0..self.entries.len() {
            for right in left + 1..self.entries.len() {
                if same_storage_container(
                    self.entries[left].target_provider.as_ref(),
                    self.entries[right].target_provider.as_ref(),
                ) {
                    candidates.push((left, right));
                }
            }
        }
        if candidates.is_empty() {
            return Ok(());
        }
        let coordinates = self.target_entry_coordinates(
            &candidates
                .iter()
                .flat_map(|(left, right)| [*left, *right])
                .collect(),
        )?;
        if let Some((left, right)) = candidates
            .into_iter()
            .find(|(left, right)| coordinates[left] == coordinates[right])
        {
            let (left, right) = (&self.entries[left], &self.entries[right]);
            return Err(SecretSpecError::ProviderOperationFailed(format!(
                "refusing to import '{}' and '{}' because they resolve to the same destination provider entry ({})",
                left.planned.name,
                right.planned.name,
                left.target_provider.uri()
            )));
        }
        Ok(())
    }

    fn validate_cleanup_collisions(&self) -> Result<()> {
        let mut pairs = Vec::new();
        for (source_index, source) in self.entries.iter().enumerate() {
            let Some(source_value) = &source.source_value else {
                continue;
            };
            let source_will_be_deleted = source.target_value.as_ref().is_none_or(|target_value| {
                source_value.expose_secret() == target_value.expose_secret()
            });
            if !source_will_be_deleted {
                continue;
            }
            pairs.extend(
                (0..self.entries.len())
                    .filter(|target_index| *target_index != source_index)
                    .map(|target_index| (source_index, target_index)),
            );
        }

        if let Some((source, target)) = self.first_source_target_overlap(&pairs)? {
            let (source, target) = (&self.entries[source], &self.entries[target]);
            return Err(SecretSpecError::ProviderOperationFailed(format!(
                "refusing to delete '{}' from the import source because it resolves to the destination provider entry for '{}' ({})",
                source.planned.name,
                target.planned.name,
                target.target_provider.uri()
            )));
        }
        Ok(())
    }

    fn copy_missing_targets(&mut self) -> Result<()> {
        for entry in &mut self.entries {
            let (Some(value), None) = (&entry.source_value, &entry.target_value) else {
                continue;
            };
            let route = entry
                .planned
                .route
                .as_ref()
                .expect("prepared imports are provider-backed");
            let set_result = entry
                .target_provider
                .set(entry.target_address.as_address(), value);
            self.secrets.audit_write_result(
                &set_result,
                &entry.planned.name,
                &self.profile,
                Some(entry.target_provider.uri()),
                entry.target_address.native(),
                None,
            );
            set_result?;
            self.secrets
                .sync_cache_after_write(&entry.planned, route, &self.profile, value);
            entry.copied = true;
            self.summary.imported += 1;
        }
        Ok(())
    }

    fn verify_copied_targets(&mut self) -> Result<()> {
        for entry in self.entries.iter_mut().filter(|entry| entry.copied) {
            let expected = entry
                .source_value
                .as_ref()
                .expect("copied entries have source values");
            let stored = entry
                .target_provider
                .get(entry.target_address.as_address())?
                .ok_or_else(|| {
                    SecretSpecError::ProviderOperationFailed(format!(
                        "destination verification failed for '{}'; the source value was retained",
                        entry.planned.name
                    ))
                })?;
            if stored.expose_secret() != expected.expose_secret() {
                return Err(SecretSpecError::ProviderOperationFailed(format!(
                    "destination verification failed for '{}'; the source value was retained",
                    entry.planned.name
                )));
            }
            Secrets::validate_import_value(&entry.planned, &entry.planned.name, &stored)?;
            entry.target_value = Some(stored);
        }
        Ok(())
    }

    fn delete_matching_sources(&mut self) -> Result<()> {
        let source_provider = Arc::clone(
            self.source_provider
                .as_ref()
                .expect("the source provider is prepared first"),
        );
        for entry in &mut self.entries {
            let (Some(source), Some(target)) = (&entry.source_value, &entry.target_value) else {
                continue;
            };
            if source.expose_secret() != target.expose_secret() {
                continue;
            }
            let delete_result = source_provider.delete(entry.source_address.as_address());
            self.secrets.audit_delete_result(
                &delete_result,
                &entry.planned.name,
                &self.profile,
                Some(source_provider.uri()),
                entry.source_address.native(),
            );
            entry.source_deleted = delete_result?;
            self.summary.deleted_from_source += usize::from(entry.source_deleted);
        }
        Ok(())
    }

    fn report_entries(&mut self) {
        for entry in &self.entries {
            let name = &entry.planned.name;
            let label = format_secret_label(name, entry.planned.config().description.as_deref());
            let target_name = entry.target_provider.name().blue();

            if entry.copied {
                if self.delete_source && entry.source_deleted {
                    eprintln!(
                        "{} {} (→ {}; deleted from source)",
                        "✓".green(),
                        label,
                        target_name
                    );
                } else {
                    eprintln!("{} {} (→ {})", "✓".green(), label, target_name);
                }
                continue;
            }

            match (&entry.source_value, &entry.target_value) {
                (Some(source), Some(target)) => {
                    self.summary.already_exists += 1;
                    if self.delete_source && source.expose_secret() != target.expose_secret() {
                        self.summary.kept_in_source += 1;
                        eprintln!(
                            "{} {} {} (→ {}; source retained)",
                            "○".yellow(),
                            label,
                            "(target value differs)".yellow(),
                            target_name
                        );
                    } else if self.delete_source && entry.source_deleted {
                        eprintln!(
                            "{} {} {} (→ {}; deleted from source)",
                            "✓".green(),
                            label,
                            "(already exists in target)".yellow(),
                            target_name
                        );
                    } else {
                        eprintln!(
                            "{} {} {} (→ {})",
                            "○".yellow(),
                            label,
                            "(already exists in target)".yellow(),
                            target_name
                        );
                    }
                }
                (None, Some(_)) => {
                    self.summary.already_exists += 1;
                    eprintln!(
                        "{} {} {} (→ {})",
                        "○".blue(),
                        label,
                        "(already in target, not in source)".blue(),
                        target_name
                    );
                }
                (None, None) => {
                    self.summary.not_found += 1;
                    eprintln!("{} {} {}", "✗".red(), label, "(not found in source)".red());
                }
                (Some(_), None) => {
                    unreachable!("a prepared missing target was copied or returned an error")
                }
            }
        }
    }
}

type SingleFlightSlot<V> = Arc<Mutex<Option<V>>>;

/// A retry-on-error, single-flight value cache.
///
/// Population for one key runs while holding that key's slot, so concurrent
/// callers share the first successful value. Different keys initialize
/// independently because the outer map lock is released before initialization.
/// Failed attempts remove their slot instead of being memoized, allowing a
/// later call to retry after an external dependency becomes available.
struct RetryingOnceMap<K, V> {
    entries: Mutex<HashMap<K, SingleFlightSlot<V>>>,
}

impl<K, V> Default for RetryingOnceMap<K, V> {
    fn default() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
        }
    }
}

impl<K, V> RetryingOnceMap<K, V>
where
    K: Clone + Eq + Hash,
    V: Clone,
{
    fn get_or_try_init<E, F>(&self, key: K, initialize: F) -> std::result::Result<V, E>
    where
        F: FnOnce() -> std::result::Result<V, E>,
    {
        let slot = {
            let mut entries = self.entries.lock().unwrap();
            Arc::clone(
                entries
                    .entry(key.clone())
                    .or_insert_with(|| Arc::new(Mutex::new(None))),
            )
        };

        let mut cached = slot.lock().unwrap();
        if let Some(value) = cached.as_ref() {
            return Ok(value.clone());
        }

        match initialize() {
            Ok(value) => {
                *cached = Some(value.clone());
                Ok(value)
            }
            Err(error) => {
                drop(cached);
                let mut entries = self.entries.lock().unwrap();
                if entries
                    .get(&key)
                    .is_some_and(|current| Arc::ptr_eq(current, &slot))
                {
                    entries.remove(&key);
                }
                Err(error)
            }
        }
    }

    #[cfg(any(feature = "cli", test))]
    fn clear(&self) {
        self.entries.lock().unwrap().clear();
    }
}

/// Memoized provider credentials with single-flight population per key.
///
/// The outer mutex protects only the key-to-slot map. Resolution runs while
/// holding the selected slot, so callers for the same alias/profile wait for
/// its first fetch while unrelated keys can populate concurrently.
#[derive(Default)]
struct ProviderCredentialsCache {
    entries: RetryingOnceMap<ProviderCredentialsKey, ProviderCredentials>,
}

impl ProviderCredentialsCache {
    fn get_or_try_init<F>(
        &self,
        key: ProviderCredentialsKey,
        resolve: F,
    ) -> Result<ProviderCredentials>
    where
        F: FnOnce() -> Result<ProviderCredentials>,
    {
        self.entries.get_or_try_init(key, resolve)
    }

    #[cfg(any(feature = "cli", test))]
    fn clear(&self) {
        self.entries.clear();
    }
}

/// Operation-scoped built providers with single-flight construction per key.
///
/// A provider memoizes connection state to serve a batch, but a fallback chain
/// is walked per secret, so rebuilding there discards it every time: with
/// `akv?auth=cli` each rebuild re-spawns the Azure CLI. Locking mirrors
/// [`ProviderCredentialsCache`]: the outer mutex guards only the key-to-slot
/// map, so callers for one spec wait on its first construction while unrelated
/// specs build concurrently. A fresh cache is created for every resolution so
/// provider-local snapshots cannot leak into a later operation.
#[derive(Default)]
struct ProviderCache {
    entries: RetryingOnceMap<ProviderKey, Arc<dyn ProviderTrait>>,
}

impl ProviderCache {
    fn get_or_try_init<F>(&self, key: ProviderKey, build: F) -> Result<Arc<dyn ProviderTrait>>
    where
        F: FnOnce() -> Result<Box<dyn ProviderTrait>>,
    {
        self.entries.get_or_try_init(key, || build().map(Arc::from))
    }
}

/// Emits a warning when the primary provider for a batch fetch fails (either
/// during construction or during `get_many`); affected secrets will still be
/// retried via their per-secret fallback chain below.
///
/// Like [`warn_provider_failure`], `display_uri` must already be credential-free
/// (a provider's reconstructed `uri()`, or [`redact_uri_strict`] of a raw alias).
/// `None` renders as `<default>` (no per-secret provider was configured).
///
/// [`redact_uri_strict`]: crate::audit::redact_uri_strict
fn warn_primary_provider_failure(display_uri: Option<&str>, err: &SecretSpecError) {
    eprintln!(
        "{} primary provider {} failed: {}; will try fallback chain for affected secrets",
        "warning:".yellow(),
        display_uri.unwrap_or("<default>").bold(),
        err
    );
}

/// Whether a resolution pass may produce side effects and persist secrets.
///
/// Value-free operations can inspect a stored value or validate an issuer's
/// projection. Only a child-owning run may dispatch an acquisition.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Materialize {
    /// Preserve ordinary check behavior on stored-only plans. A plan containing
    /// an issuer gets a structural, value-free check of the complete graph.
    Check,
    /// Full pass: mint-and-store a missing generatable secret and write each
    /// `as_path` secret to the selected file storage. Backs `validate()` and `resolve()`.
    Values,
    /// A byte-returning read that cannot materialize files, generate secrets
    /// or mutate caches. Only the requested name and its dependencies are planned.
    ReadOnlyInline,
    /// Full pass for `run`: the same materialization as `Values`, plus secure
    /// controlling-terminal input for declarations with `prompt = true`.
    Run,
    /// An interactive resolver read may prompt for stored values. It cannot
    /// take ownership of an issuance on behalf of its caller.
    #[cfg(feature = "cli")]
    IpcPrompt,
    /// Value-free pass: never write a generated secret back to a provider and
    /// never persist a secret to disk. A generatable-but-absent secret is
    /// reported as it *would* resolve, without minting it — unless it is
    /// required and its store would keep the minted value, in which case the
    /// value is simply not provisioned yet and is reported missing. Backs
    /// `report()` and `resolve_without_values()`.
    None,
}

impl Materialize {
    fn values(self) -> bool {
        self != Self::None
    }

    fn refreshes_cache(self) -> bool {
        self == Self::Values || self.prompts()
    }

    fn prompts(self) -> bool {
        match self {
            Self::Run => true,
            #[cfg(feature = "cli")]
            Self::IpcPrompt => true,
            _ => false,
        }
    }
}

type ExecutionResult = Result<std::result::Result<ValidatedSecrets, ValidationErrors>>;

struct AuthorizedIssuance<'a, 'config> {
    alias: &'a str,
    group: PlannedIssuance<'a>,
    policy: &'config crate::config::IssuancePolicy,
    sources: HashMap<String, BootstrapSource>,
}

/// Mutable state for one resolution pass.
///
/// The phase methods keep provider I/O, value decisions, composition, and
/// validation ordered without forcing [`Secrets::execute_plan`] to carry every
/// intermediate map and output collection in one method.
struct ResolutionExecution<'secrets, 'plan, 'filter, 'addresses> {
    manager: &'secrets Secrets,
    plan: &'plan ResolutionPlan,
    materialize: Materialize,
    output_filter: Option<&'filter HashSet<String>>,
    read_addresses: Option<&'addresses mut HashMap<String, NativeAddress>>,
    values: HashMap<String, SecretBytes>,
    redactions: Option<Vec<SecretBytes>>,
    missing_required: Vec<String>,
    missing_optional: Vec<String>,
    with_defaults: Vec<(String, String)>,
    temp_files: Vec<crate::file_lease::SecretFile>,
    file_storage: Arc<crate::file_lease::FileStorage>,
    resolution: Vec<SecretResolution>,
    group_uris: HashMap<Option<&'plan str>, String>,
    fetched_values: HashMap<String, ProviderValue>,
    issued: Vec<crate::provider::acquisition::IssuedGenerations>,
    secret_expiries: HashMap<String, u64>,
    refreshes: HashMap<String, u64>,
    revisions: HashMap<String, secretspec_ipc::Revision>,
    failed_primary_uris: HashMap<Option<&'plan str>, SecretSpecError>,
    cached_uris: HashMap<String, String>,
    fallback_results: HashMap<String, FallbackReadResult>,
    /// Registry-typed provider values parked by the provider pass until the
    /// derived pass, where their credentials have resolved and the type
    /// contract decodes them exactly once.
    pending_typed: HashMap<String, PendingTyped>,
    /// Decoded identities, keyed by secret name, for the projections that
    /// derive from them in the same pass.
    identities: HashMap<String, crate::x509_identity::Identity>,
}

impl<'secrets, 'plan, 'filter, 'addresses>
    ResolutionExecution<'secrets, 'plan, 'filter, 'addresses>
{
    fn new(
        manager: &'secrets Secrets,
        plan: &'plan ResolutionPlan,
        materialize: Materialize,
        output_filter: Option<&'filter HashSet<String>>,
        read_addresses: Option<&'addresses mut HashMap<String, NativeAddress>>,
    ) -> Self {
        Self {
            manager,
            plan,
            materialize,
            output_filter,
            read_addresses,
            values: HashMap::new(),
            redactions: materialize.values().then(Vec::new),
            missing_required: Vec::new(),
            missing_optional: Vec::new(),
            with_defaults: Vec::new(),
            temp_files: Vec::new(),
            // A command can transfer its owner PID without changing the lifetime
            // of results from earlier or concurrent SDK resolutions.
            file_storage: if materialize.prompts() {
                Arc::new(manager.file_storage.fresh())
            } else {
                manager.file_storage.clone()
            },
            resolution: Vec::new(),
            group_uris: HashMap::new(),
            fetched_values: HashMap::new(),
            issued: Vec::new(),
            secret_expiries: HashMap::new(),
            refreshes: HashMap::new(),
            revisions: HashMap::new(),
            failed_primary_uris: HashMap::new(),
            cached_uris: HashMap::new(),
            fallback_results: HashMap::new(),
            pending_typed: HashMap::new(),
            identities: HashMap::new(),
        }
    }

    /// Insert a value that crossed a storage boundary. A registry-typed stored
    /// value is parked instead: its contract decodes it in the derived pass,
    /// once the credentials it may need have resolved.
    fn insert_stored(
        &mut self,
        planned: &PlannedSecret,
        diagnostic_name: &str,
        value: SecretBytes,
    ) -> Result<()> {
        if planned.is_typed_stored() {
            self.pending_typed
                .insert(planned.name.clone(), PendingTyped::Stored(value));
            return Ok(());
        }
        self.manager.insert_resolved(
            &mut self.values,
            &mut self.temp_files,
            &self.file_storage,
            &mut self.redactions,
            planned,
            diagnostic_name,
            value,
            ResolvedRepresentation::Stored,
        )
    }

    /// Insert a freshly generated value. Text is already logical; generated
    /// binary identities are parked like stored ones so one code path decodes,
    /// validates, and delivers every typed value.
    fn insert_generated(
        &mut self,
        planned: &PlannedSecret,
        diagnostic_name: &str,
        value: GeneratedValue,
    ) -> Result<()> {
        match value {
            GeneratedValue::Text(value) => self.manager.insert_resolved(
                &mut self.values,
                &mut self.temp_files,
                &self.file_storage,
                &mut self.redactions,
                planned,
                diagnostic_name,
                value,
                ResolvedRepresentation::Logical,
            ),
            GeneratedValue::Binary(bytes) => {
                self.pending_typed
                    .insert(planned.name.clone(), PendingTyped::Logical(bytes));
                Ok(())
            }
        }
    }

    fn run(mut self) -> ExecutionResult {
        if self.plan.secrets.is_empty() {
            return Ok(Ok(ValidatedSecrets {
                resolved: Resolved::new(HashMap::new(), String::new(), self.plan.profile.clone()),
                missing_optional: Vec::new(),
                with_defaults: Vec::new(),
                resolution: Vec::new(),
                temp_files: Vec::new(),
                redactions: Vec::new(),
                issued: Vec::new(),
                secret_expiries: HashMap::new(),
                refreshes: HashMap::new(),
                revisions: HashMap::new(),
            }));
        }

        if self.materialize == Materialize::ReadOnlyInline
            && self.plan.secrets.iter().any(PlannedSecret::as_path)
        {
            return Err(SecretSpecError::ProviderOperationFailed(
                "cannot return a file-backed secret from an inline read".into(),
            ));
        }
        let has_issuer = self
            .plan
            .secrets
            .iter()
            .any(|secret| secret.projection.is_some());
        if self.materialize == Materialize::Check {
            self.materialize = if has_issuer {
                Materialize::None
            } else {
                Materialize::Values
            };
        }
        if has_issuer && !matches!(self.materialize, Materialize::None | Materialize::Run) {
            return Err(SecretSpecError::ProviderOperationFailed(
                "dynamic credentials require a lifecycle owner; use secretspec run".into(),
            ));
        }
        let issuances = if has_issuer && self.materialize == Materialize::Run {
            self.manager.authorize_issuances(self.plan)?
        } else {
            Vec::new()
        };
        self.read_cached_values();
        self.fetch_primary_values()?;
        self.fetch_fallback_values();
        self.acquire_dynamic_values(issuances)?;
        self.resolve_provider_backed_values()?;
        self.resolve_derived_values()?;
        self.finish()
    }

    fn read_cached_values(&mut self) {
        for (name, (value, uri, refresh)) in self.manager.read_cached_group(
            self.plan,
            &self.plan.profile,
            self.materialize != Materialize::ReadOnlyInline,
        ) {
            if let Some(refresh) = refresh {
                self.refreshes.insert(name.clone(), refresh);
            }
            self.cached_uris.insert(name.clone(), uri);
            self.fetched_values.insert(name, value);
        }
    }

    fn acquire_dynamic_values(
        &mut self,
        issuances: Vec<AuthorizedIssuance<'plan, '_>>,
    ) -> Result<()> {
        for AuthorizedIssuance {
            alias,
            group,
            policy,
            sources,
        } in issuances
        {
            let issuer =
                crate::provider::acquisition::registration(group.uri).expect("planned issuer");
            let url = crate::provider::provider_url_from_spec(group.uri)?;
            let mut env = BootstrapEnvironment::new(&policy.ambient_env);
            let credentials = self.manager.read_configured_credentials(
                alias,
                &self.plan.profile,
                |name, source, address| {
                    let uri = self.manager.resolve_provider_spec(source.provider.clone());
                    let fetched = sources[name].read(address, &mut env).map_err(|_| {
                        SecretSpecError::ProviderOperationFailed(format!(
                            "could not read issuer credential '{name}'"
                        ))
                    });
                    Ok((crate::audit::redact_uri_strict(&uri), fetched))
                },
            )?;
            let client = (issuer.authenticate)(&url, credentials, &mut env).map_err(|_| {
                SecretSpecError::ProviderOperationFailed(format!(
                    "issuer authentication failed for alias '{alias}'"
                ))
            })?;
            let (owner, values) =
                issuer.acquire(client, env.into_names(), policy, group.targets)?;
            self.issued.push(owner);
            self.fetched_values.extend(values);
            self.group_uris
                .insert(Some(alias), crate::audit::redact_uri_strict(group.uri));
        }
        Ok(())
    }

    fn fetch_primary_values(&mut self) -> Result<()> {
        let plan = self.plan;
        let project = self.manager.config.project.name.as_str();
        let profile = plan.profile.as_str();
        let mut group_fetches: Vec<GroupFetch<'plan>> = Vec::new();

        // Construction stays on this thread so every single-store ref can be
        // checked before any provider is contacted.
        for (provider_uri, group) in plan.groups() {
            let group: Vec<&PlannedSecret> = group
                .into_iter()
                .filter(|planned| !self.cached_uris.contains_key(&planned.name))
                .collect();
            if group.is_empty() {
                continue;
            }
            match self
                .manager
                .get_route_provider(provider_uri, Some(&plan.profile))
            {
                Ok(provider) => {
                    self.group_uris.insert(provider_uri, provider.uri());
                    group_fetches.push((provider_uri, group, provider));
                }
                Err(error) => {
                    let shown = provider_uri.map(crate::audit::redact_uri_strict);
                    warn_primary_provider_failure(shown.as_deref(), &error);
                    self.failed_primary_uris.insert(provider_uri, error);
                }
            }
        }

        for (provider_spec, group, provider) in &group_fetches {
            self.manager.check_single_store_ref_coords(
                *provider_spec,
                group,
                provider.as_ref(),
                project,
                profile,
            )?;
        }

        fn fetch_group<'a>(
            manager: &Secrets,
            (provider_uri, group, provider): GroupFetch<'a>,
            project: &str,
            profile: &str,
        ) -> (Option<&'a str>, Result<HashMap<String, ProviderValue>>) {
            let result = manager.fetch_group(&*provider, provider_uri, &group, project, profile);
            (provider_uri, result)
        }

        let fetch_results: Vec<(Option<&'plan str>, Result<_>)> = if group_fetches.len() <= 1 {
            group_fetches
                .into_iter()
                .map(|group| fetch_group(self.manager, group, project, profile))
                .collect()
        } else {
            std::thread::scope(|scope| {
                let handles: Vec<_> = group_fetches
                    .into_iter()
                    .map(|group| scope.spawn(|| fetch_group(self.manager, group, project, profile)))
                    .collect();
                handles
                    .into_iter()
                    .map(|handle| handle.join().expect("group fetch thread panicked"))
                    .collect()
            })
        };

        for (provider_uri, result) in fetch_results {
            match result {
                Ok(batch_results) => self.fetched_values.extend(batch_results),
                Err(error) => {
                    let display_uri = self.group_uris.get(&provider_uri).map(String::as_str);
                    warn_primary_provider_failure(display_uri, &error);
                    self.failed_primary_uris.insert(provider_uri, error);
                }
            }
        }
        Ok(())
    }

    fn fetch_fallback_values(&mut self) {
        let project = self.manager.config.project.name.as_str();
        let profile = self.plan.profile.as_str();
        let provider_cache = ProviderCache::default();
        let pending_fallbacks: Vec<&PlannedSecret> = self
            .plan
            .secrets
            .iter()
            .filter(|planned| {
                !self.fetched_values.contains_key(&planned.name)
                    && planned
                        .route
                        .as_ref()
                        .and_then(Route::fallback_specs)
                        .is_some()
            })
            .collect();

        self.fallback_results = crate::provider::map_concurrently(
            &pending_fallbacks,
            crate::provider::get_each_concurrency(),
            |planned| {
                let route = planned
                    .route
                    .as_ref()
                    .expect("pending fallback has a provider route");
                let fallback = route
                    .fallback_specs()
                    .expect("pending fallback has fallback specs");
                let result = self.manager.read_fallback_chain(
                    &provider_cache,
                    FallbackReadRequest {
                        planned,
                        diagnostic_name: Secrets::diagnostic_secret_name(
                            &planned.name,
                            self.output_filter,
                        ),
                        provider_specs: fallback,
                        project,
                        profile,
                    },
                );
                (planned.name.clone(), result)
            },
        )
        .into_iter()
        .collect();
    }

    fn resolve_provider_backed_values(&mut self) -> Result<()> {
        let manager = self.manager;
        let plan = self.plan;
        let materialize = self.materialize;
        let output_filter = self.output_filter;
        let project = manager.config.project.name.as_str();
        let profile = plan.profile.as_str();

        for planned in &plan.secrets {
            let Some(route) = &planned.route else {
                continue;
            };
            let name = &planned.name;
            let required = planned.required();
            let diagnostic_name = Secrets::diagnostic_secret_name(name, output_filter);
            let primary_uri = route.group_key();

            let status;
            let mut source_provider = None;
            let mut default_applied = false;
            let mut generated = false;

            match self.fetched_values.remove(name.as_str()) {
                Some(value) => {
                    if let Some(expiry) = value.expires_at_unix_ms {
                        self.secret_expiries.insert(name.clone(), expiry);
                    }
                    if let Some(revision) =
                        crate::revision::effective(value.revision.as_ref(), planned)
                    {
                        self.revisions.insert(name.clone(), revision);
                    }
                    let was_cached = self.cached_uris.contains_key(name);
                    source_provider = self
                        .cached_uris
                        .remove(name)
                        .or_else(|| self.group_uris.get(&primary_uri).cloned());
                    if !was_cached
                        && let Some(addresses) = self.read_addresses.as_deref_mut()
                        && let Ok(address) =
                            manager.address_for_spec(planned, primary_uri, project, profile)
                        && let Some(native) = address.native()
                    {
                        addresses.insert(name.clone(), native.clone());
                    }
                    if !was_cached && materialize.refreshes_cache() {
                        manager.write_cached_secret(planned, route, profile, &value);
                    }
                    if materialize.values() {
                        self.insert_stored(planned, diagnostic_name, value.value)?;
                    }
                    status = ResolutionStatus::Resolved;
                }
                None if planned.projection.is_some() && self.materialize == Materialize::None => {
                    status = ResolutionStatus::Resolved;
                }
                None => {
                    let primary_failed = self.failed_primary_uris.contains_key(&primary_uri);

                    if let Some(addresses) = self.read_addresses.as_deref_mut()
                        && let Ok(address) =
                            manager.address_for_spec(planned, primary_uri, project, profile)
                        && let Some(native) = address.native()
                    {
                        addresses.insert(name.clone(), native.clone());
                    }

                    let fallback_result = match route.fallback_specs() {
                        Some(_) => {
                            let resolved = self
                                .fallback_results
                                .remove(name)
                                .expect("primary miss with fallback was prefetched")?;
                            if resolved.value.is_none() && primary_failed {
                                let error = self
                                    .failed_primary_uris
                                    .remove(&primary_uri)
                                    .expect("primary_failed implies entry present");
                                return Err(error);
                            }
                            resolved
                        }
                        None if primary_failed => {
                            let error = self
                                .failed_primary_uris
                                .remove(&primary_uri)
                                .expect("primary_failed implies entry present");
                            return Err(error);
                        }
                        None => FallbackRead::missing(None, None),
                    };
                    let FallbackRead {
                        value: fallback_value,
                        provider_uri: fallback_uri,
                        native_address: fallback_reference,
                    } = fallback_result;

                    if let Some(addresses) = self.read_addresses.as_deref_mut()
                        && let Some(reference) = fallback_reference
                    {
                        addresses.insert(name.clone(), reference);
                    }
                    if let Some(value) = fallback_value {
                        if let Some(expiry) = value.expires_at_unix_ms {
                            self.secret_expiries.insert(name.clone(), expiry);
                        }
                        if let Some(revision) =
                            crate::revision::effective(value.revision.as_ref(), planned)
                        {
                            self.revisions.insert(name.clone(), revision);
                        }
                        source_provider = fallback_uri;
                        if materialize.refreshes_cache() {
                            manager.write_cached_secret(planned, route, profile, &value);
                        }
                        if materialize.values() {
                            self.insert_stored(planned, diagnostic_name, value.value)?;
                        }
                        status = ResolutionStatus::Resolved;
                    } else {
                        match planned.secret.missing {
                            MissingPolicy::Prompt => {
                                if materialize.prompts()
                                    && output_filter.is_none_or(|filter| filter.contains(name))
                                {
                                    let prompted = manager.try_prompt_secret(planned, profile)?;
                                    manager.insert_resolved(
                                        &mut self.values,
                                        &mut self.temp_files,
                                        &self.file_storage,
                                        &mut self.redactions,
                                        planned,
                                        diagnostic_name,
                                        prompted,
                                        ResolvedRepresentation::Logical,
                                    )?;
                                    status = ResolutionStatus::Resolved;
                                } else if required {
                                    self.missing_required.push(name.clone());
                                    status = ResolutionStatus::MissingRequired;
                                } else {
                                    self.missing_optional.push(name.clone());
                                    status = ResolutionStatus::MissingOptional;
                                }
                            }
                            MissingPolicy::Generate => {
                                if materialize == Materialize::ReadOnlyInline {
                                    return Err(SecretSpecError::ProducedValueWriteRefused(
                                        name.clone(),
                                    ));
                                }
                                if materialize.values() {
                                    generated = true;
                                    let generated_value = manager
                                        .try_generate_secret(planned, profile)?
                                        .expect("compiled Generate policy has a generator");
                                    self.insert_generated(
                                        planned,
                                        diagnostic_name,
                                        generated_value,
                                    )?;
                                    status = ResolutionStatus::Resolved;
                                } else if required
                                    && manager.generated_value_is_stored(planned, profile)
                                {
                                    self.missing_required.push(name.clone());
                                    status = ResolutionStatus::MissingRequired;
                                } else {
                                    generated = true;
                                    status = ResolutionStatus::Resolved;
                                }
                            }
                            MissingPolicy::UseDefault => {
                                let default_value = planned
                                    .config()
                                    .default
                                    .as_ref()
                                    .expect("compiled UseDefault policy has a default");
                                default_applied = true;
                                if materialize.values() {
                                    manager.insert_resolved(
                                        &mut self.values,
                                        &mut self.temp_files,
                                        &self.file_storage,
                                        &mut self.redactions,
                                        planned,
                                        diagnostic_name,
                                        SecretBytes::from_utf8(default_value),
                                        ResolvedRepresentation::Logical,
                                    )?;
                                    self.with_defaults
                                        .push((name.clone(), default_value.clone()));
                                }
                                status = ResolutionStatus::Resolved;
                            }
                            MissingPolicy::Error => {
                                self.missing_required.push(name.clone());
                                status = ResolutionStatus::MissingRequired;
                            }
                            MissingPolicy::Omit => {
                                self.missing_optional.push(name.clone());
                                status = ResolutionStatus::MissingOptional;
                            }
                        }
                    }
                }
            }

            self.resolution.push(SecretResolution {
                name: name.clone(),
                status,
                required,
                source_provider,
                default_applied,
                generated,
                issuable: planned.projection.is_some() && !materialize.values(),
                composed: false,
                derivation: None,
                as_path: planned.as_path(),
            });
        }
        Ok(())
    }

    /// Resolve every value the executor produces itself, in one topological
    /// pass: composed templates, `from` conversions and selections, and the
    /// typed decoding of provider-backed registry values whose credentials had
    /// to resolve first. A node runs after its dependencies, so declaration
    /// order never matters and a typed value is decoded exactly once.
    fn resolve_derived_values(&mut self) -> Result<()> {
        fn order<'a>(
            planned: &'a PlannedSecret,
            nodes: &HashMap<&str, &'a PlannedSecret>,
            visited: &mut HashSet<&'a str>,
            ordered: &mut Vec<&'a PlannedSecret>,
        ) {
            if !visited.insert(planned.name.as_str()) {
                return;
            }
            for dependency in planned.dependencies() {
                if let Some(dependency) = nodes.get(dependency) {
                    order(dependency, nodes, visited, ordered);
                }
            }
            ordered.push(planned);
        }

        let is_node = |secret: &PlannedSecret| secret.is_derived() || secret.is_typed_stored();
        let nodes: HashMap<&str, &PlannedSecret> = self
            .plan
            .secrets
            .iter()
            .filter(|secret| is_node(secret))
            .map(|secret| (secret.name.as_str(), secret))
            .collect();
        let mut ordered = Vec::with_capacity(nodes.len());
        let mut visited = HashSet::new();
        for planned in self.plan.secrets.iter().filter(|secret| is_node(secret)) {
            order(planned, &nodes, &mut visited, &mut ordered);
        }

        if ordered.is_empty() {
            return Ok(());
        }

        let mut statuses: HashMap<String, ResolutionStatus> = self
            .resolution
            .iter()
            .map(|entry| (entry.name.clone(), entry.status.clone()))
            .collect();
        let mut unchecked: HashSet<String> = self
            .resolution
            .iter()
            .filter(|entry| entry.issuable)
            .map(|entry| entry.name.clone())
            .collect();
        for planned in ordered {
            let dependencies_resolved = planned
                .dependencies()
                .iter()
                .all(|dependency| statuses.get(*dependency) == Some(&ResolutionStatus::Resolved));

            let issuable = dependencies_resolved
                && planned
                    .dependencies()
                    .iter()
                    .any(|name| unchecked.contains(*name));
            if issuable {
                unchecked.insert(planned.name.clone());
            }
            if dependencies_resolved {
                // Stored typed values depend on credentials just as derived
                // values depend on their inputs. Preserve the earlier of the
                // value's own deadline and every dependency's deadline.
                for deadlines in [&mut self.secret_expiries, &mut self.refreshes] {
                    if let Some(deadline) = planned
                        .dependencies()
                        .iter()
                        .filter_map(|name| deadlines.get(*name))
                        .copied()
                        .min()
                    {
                        deadlines
                            .entry(planned.name.clone())
                            .and_modify(|existing| *existing = (*existing).min(deadline))
                            .or_insert(deadline);
                    }
                }
            }

            if planned.is_typed_stored() {
                // The provider pass already recorded this secret. It stays
                // resolved only while its credentials did: an archive whose
                // password is missing cannot be opened, so the secret is
                // missing under its own policy rather than exposed unusable.
                let fetched =
                    statuses.get(planned.name.as_str()) == Some(&ResolutionStatus::Resolved);
                if fetched && dependencies_resolved {
                    if issuable
                        && let Some(entry) = self
                            .resolution
                            .iter_mut()
                            .find(|entry| entry.name == planned.name)
                    {
                        entry.issuable = true;
                    }
                    if self.materialize.values() {
                        self.finalize_typed_stored(planned)?;
                    }
                } else if fetched {
                    self.pending_typed.remove(planned.name.as_str());
                    let status = match planned.secret.missing {
                        MissingPolicy::Omit => {
                            self.missing_optional.push(planned.name.clone());
                            ResolutionStatus::MissingOptional
                        }
                        _ => {
                            self.missing_required.push(planned.name.clone());
                            ResolutionStatus::MissingRequired
                        }
                    };
                    if let Some(entry) = self
                        .resolution
                        .iter_mut()
                        .find(|entry| entry.name == planned.name)
                    {
                        entry.status = status.clone();
                        entry.issuable = false;
                    }
                    statuses.insert(planned.name.clone(), status);
                }
                continue;
            }

            let status = if dependencies_resolved {
                if self.materialize.values() {
                    if let Some(template) = planned.composition() {
                        let inputs = template
                            .dependencies()
                            .iter()
                            .filter_map(|name| self.values.get(name).map(|value| (name, value)))
                            .map(|(name, value)| {
                                let diagnostic_name =
                                    Secrets::diagnostic_secret_name(name, self.output_filter);
                                Self::text_input(diagnostic_name, value)
                                    .map(|text| (name.as_str(), text))
                            })
                            .collect::<Result<HashMap<_, _>>>()?;
                        let rendered = template
                            .render(|dependency| inputs.get(dependency).copied())
                            .map_err(SecretSpecError::CompositionFailed)?;
                        self.manager.insert_resolved(
                            &mut self.values,
                            &mut self.temp_files,
                            &self.file_storage,
                            &mut self.redactions,
                            planned,
                            Secrets::diagnostic_secret_name(&planned.name, self.output_filter),
                            SecretBytes::from_utf8(rendered),
                            ResolvedRepresentation::Logical,
                        )?;
                    } else {
                        self.resolve_from(planned)?;
                    }
                }
                ResolutionStatus::Resolved
            } else {
                match planned.secret.missing {
                    MissingPolicy::Error => {
                        self.missing_required.push(planned.name.clone());
                        ResolutionStatus::MissingRequired
                    }
                    MissingPolicy::Omit => {
                        self.missing_optional.push(planned.name.clone());
                        ResolutionStatus::MissingOptional
                    }
                    MissingPolicy::Generate | MissingPolicy::UseDefault | MissingPolicy::Prompt => {
                        unreachable!("derived source conflicts are rejected at load time")
                    }
                }
            };

            let derivation = if planned.is_composed() {
                Derivation::Composed
            } else if let Some(source) = planned.from() {
                let source = Secrets::diagnostic_secret_name(source, self.output_filter);
                if planned.extract().is_some() {
                    Derivation::SelectedFrom(source.to_string())
                } else {
                    Derivation::ConvertedFrom(source.to_string())
                }
            } else {
                unreachable!("derived nodes are composed or converted")
            };
            statuses.insert(planned.name.clone(), status.clone());
            self.resolution.push(SecretResolution {
                name: planned.name.clone(),
                status,
                required: planned.required(),
                source_provider: None,
                default_applied: false,
                generated: false,
                issuable,
                composed: true,
                derivation: Some(derivation),
                as_path: planned.as_path(),
            });
        }
        Ok(())
    }

    fn text_input<'a>(name: &str, value: &'a SecretBytes) -> Result<&'a str> {
        value.try_as_utf8().map_err(|_| {
            SecretSpecError::CompositionFailed(format!(
                "dependency '{name}' is not valid UTF-8; declare `as_path = true` to compose its file path"
            ))
        })
    }

    /// The value bound to one credential role of a typed secret, validated
    /// against the bounds every credential shares. `None` when the role is
    /// unbound, which the type contract treats as an empty credential.
    fn credential_value(
        &self,
        planned: &PlannedSecret,
        role: &str,
    ) -> Result<Option<SecretString>> {
        let Some(credential) = planned.credential(role) else {
            return Ok(None);
        };
        let diagnostic_name = Secrets::diagnostic_secret_name(&planned.name, self.output_filter);
        let value =
            self.values
                .get(credential)
                .ok_or_else(|| SecretSpecError::CredentialInvalid {
                    name: diagnostic_name.to_string(),
                    role: role.to_string(),
                    reason: format!(
                        "depends on '{}', which did not resolve",
                        Secrets::diagnostic_secret_name(credential, self.output_filter)
                    ),
                })?;
        crate::typed::validate_credential_value(
            role,
            value
                .try_as_utf8()
                .map_err(|_| SecretSpecError::CredentialInvalid {
                    name: diagnostic_name.to_string(),
                    role: role.to_string(),
                    reason: "credential is not valid UTF-8".to_string(),
                })?,
        )
        .map_err(|reason| SecretSpecError::CredentialInvalid {
            name: diagnostic_name.to_string(),
            role: role.to_string(),
            reason,
        })?;
        Ok(Some(SecretString::new(
            value.try_as_utf8().expect("validated credential").into(),
        )))
    }

    /// Deliver a binary logical value: a file holding the raw bytes with the
    /// type's suffix when `as_path`, otherwise inline text in the value's
    /// encoding. This is the delivery contract for registry-typed binary
    /// values, stored or derived.
    fn deliver_bytes(&mut self, planned: &PlannedSecret, bytes: &[u8]) -> Result<()> {
        if planned.as_path()
            && let Some(redactions) = &mut self.redactions
            && !bytes.is_empty()
        {
            redactions.push(SecretBytes::from_slice(bytes));
        }
        if planned.as_path() {
            let (owner, path) = self.manager.materialize_secret_file(
                bytes,
                planned.config().file_suffix(),
                &self.file_storage,
            )?;
            if let Some(owner) = owner {
                self.temp_files.push(owner);
            }
            self.values
                .insert(planned.name.clone(), SecretBytes::from_utf8(path));
        } else {
            let encoding = planned
                .encoding()
                .expect("binary values always carry an encoding");
            self.values.insert(
                planned.name.clone(),
                Secrets::encode_logical_bytes(encoding, bytes),
            );
            if let Some(redactions) = &mut self.redactions {
                let value = &self.values[&planned.name];
                if !value.expose_secret().is_empty() {
                    redactions.push(value.clone());
                }
            }
        }
        Ok(())
    }

    /// Decode and validate a parked registry-typed value with the credentials
    /// bound to it, deliver its canonical bytes, and keep the decoded identity
    /// for the projections that derive from it.
    fn finalize_typed_stored(&mut self, planned: &PlannedSecret) -> Result<()> {
        let diagnostic_name = Secrets::diagnostic_secret_name(&planned.name, self.output_filter);
        let pending = self
            .pending_typed
            .remove(planned.name.as_str())
            .expect("a resolved typed stored secret parked its value");
        let bytes: SecretSlice<u8> = match pending {
            PendingTyped::Stored(value) => {
                let encoding = planned
                    .encoding()
                    .expect("binary stored types always carry an encoding");
                SecretSlice::from(
                    Secrets::decode_stored_value(encoding, diagnostic_name, &value)?.to_vec(),
                )
            }
            PendingTyped::Logical(bytes) => bytes,
        };
        let password = self.credential_value(planned, "password")?;
        let identity = crate::x509_identity::Identity::decode(
            bytes.expose_secret(),
            password.as_ref().map(|password| password.expose_secret()),
            diagnostic_name,
        )?;
        self.deliver_bytes(planned, bytes.expose_secret())?;
        self.identities.insert(planned.name.clone(), identity);
        Ok(())
    }

    /// Produce a `from` secret: select a field from the source's text with
    /// `extract`, or convert the source identity into the target type.
    fn resolve_from(&mut self, planned: &PlannedSecret) -> Result<()> {
        let source_name = planned.from().expect("a `from` secret names its source");
        let diagnostic_name = Secrets::diagnostic_secret_name(&planned.name, self.output_filter);

        if let Some(extract) = planned.extract() {
            let source_planned = self
                .plan
                .secrets
                .iter()
                .find(|candidate| candidate.name == source_name)
                .expect("validated `from` source is in the resolution plan");
            let source = self
                .values
                .get(source_name)
                .expect("a resolved `from` source has a value");
            let not_utf8 = |error: std::str::Utf8Error| SecretSpecError::DecodeFailed {
                name: diagnostic_name.to_string(),
                encoding: extract.format.as_str(),
                reason: format!("source value is not valid UTF-8: {error}"),
            };
            let text = if source_planned.as_path() {
                let bytes = Zeroizing::new(std::fs::read(
                    source.try_as_utf8().expect("materialized path is UTF-8"),
                )?);
                SecretBytes::from_utf8(std::str::from_utf8(&bytes).map_err(not_utf8)?)
            } else {
                source.clone()
            };
            let value = Secrets::extract_stored_value(
                extract,
                diagnostic_name,
                std::str::from_utf8(text.expose_secret()).map_err(not_utf8)?,
            )?;
            return self.manager.insert_resolved(
                &mut self.values,
                &mut self.temp_files,
                &self.file_storage,
                &mut self.redactions,
                planned,
                diagnostic_name,
                value,
                ResolvedRepresentation::Logical,
            );
        }

        let contract = planned
            .config()
            .typed_contract()
            .expect("a converting `from` secret has a registry type");
        let projection = contract
            .projection
            .expect("derivable registry types define a projection");
        let password = self.credential_value(planned, "password")?;
        let projected = {
            let identity = self
                .identities
                .get(source_name)
                .expect("an x509_identity source is decoded before its projections");
            identity.project(
                projection,
                planned.config().typed_format(),
                password.as_ref().map(|password| password.expose_secret()),
                diagnostic_name,
            )?
        };
        match projected {
            crate::x509_identity::ProjectedValue::Text(value) => self.manager.insert_resolved(
                &mut self.values,
                &mut self.temp_files,
                &self.file_storage,
                &mut self.redactions,
                planned,
                diagnostic_name,
                SecretBytes::from_utf8(value.expose_secret()),
                ResolvedRepresentation::Logical,
            ),
            crate::x509_identity::ProjectedValue::Binary(bytes) => {
                self.deliver_bytes(planned, bytes.expose_secret())
            }
        }
    }

    fn apply_output_filter(&mut self) {
        let Some(filter) = self.output_filter else {
            return;
        };
        self.values.retain(|name, _| filter.contains(name));
        self.secret_expiries.retain(|name, _| filter.contains(name));
        self.refreshes.retain(|name, _| filter.contains(name));
        self.resolution.retain(|entry| filter.contains(&entry.name));
        self.missing_required.retain(|name| filter.contains(name));
        self.missing_optional.retain(|name| filter.contains(name));
        self.with_defaults.retain(|(name, _)| filter.contains(name));
    }

    fn constraint_violations(&self) -> Vec<ConstraintViolation> {
        let resolved_names: HashSet<&str> = self
            .resolution
            .iter()
            .filter(|entry| entry.status == ResolutionStatus::Resolved)
            .map(|entry| entry.name.as_str())
            .collect();
        let compiled_profile = self
            .manager
            .manifest
            .profile(&self.plan.profile)
            .expect("profile is validated before execution");
        let constraints = (self.output_filter.is_some()
            || self.plan.secrets.len() == compiled_profile.secrets.len())
        .then_some(&compiled_profile.constraints);
        let Some(constraints) = constraints else {
            return Vec::new();
        };

        let visible_members = |members: &Vec<String>| -> Vec<String> {
            match self.output_filter {
                Some(filter) => members
                    .iter()
                    .filter(|name| filter.contains(name.as_str()))
                    .cloned()
                    .collect(),
                None => members.clone(),
            }
        };
        let mut violations = Vec::new();
        for group in &constraints.at_least_one {
            let members = visible_members(&group.members);
            if members.is_empty() {
                continue;
            }
            let present: Vec<String> = members
                .iter()
                .filter(|name| resolved_names.contains(name.as_str()))
                .cloned()
                .collect();
            if present.is_empty() {
                violations.push(ConstraintViolation {
                    kind: ConstraintKind::AtLeastOne,
                    group: group.name.clone(),
                    secrets: members,
                    present,
                });
            }
        }
        for group in &constraints.exactly_one {
            let members = visible_members(&group.members);
            if members.is_empty() {
                continue;
            }
            let present: Vec<String> = members
                .iter()
                .filter(|name| resolved_names.contains(name.as_str()))
                .cloned()
                .collect();
            if present.len() != 1 {
                violations.push(ConstraintViolation {
                    kind: ConstraintKind::ExactlyOne,
                    group: group.name.clone(),
                    secrets: members,
                    present,
                });
            }
        }
        violations
    }

    fn finish(mut self) -> ExecutionResult {
        let report_provider_uri = self.manager.validation_report_provider_uri(
            self.plan.override_uri.as_deref(),
            self.plan
                .secrets
                .iter()
                .filter_map(|secret| secret.route.as_ref())
                .map(|route| route.primary()),
            Some(&self.plan.profile),
        )?;

        self.apply_output_filter();
        let constraint_violations = self.constraint_violations();
        if !self.missing_required.is_empty() || !constraint_violations.is_empty() {
            let mut errors = ValidationErrors::new(
                self.missing_required,
                self.missing_optional,
                self.with_defaults,
                report_provider_uri,
                self.plan.profile.clone(),
            );
            errors.resolution = self.resolution;
            errors.constraint_violations = constraint_violations;
            Ok(Err(errors))
        } else {
            Ok(Ok(ValidatedSecrets {
                resolved: Resolved::new(
                    self.values,
                    report_provider_uri,
                    self.plan.profile.clone(),
                )
                .with_as_path_materializer(self.manager.as_path_materializer.clone())
                .with_temp_files(self.temp_files.clone()),
                missing_optional: self.missing_optional,
                with_defaults: self.with_defaults,
                resolution: self.resolution,
                temp_files: self.temp_files,
                redactions: self.redactions.unwrap_or_default(),
                issued: self.issued,
                secret_expiries: self.secret_expiries,
                refreshes: self.refreshes,
                revisions: self.revisions,
            }))
        }
    }
}

/// A logical value in the shape exposed to callers. Inline values remain
/// secret bytes; file-shaped values carry their owner so the caller decides
/// whether cleanup follows the resolved-value lifetime or the path is kept.
enum PreparedSecret {
    Inline(SecretBytes),
    File {
        owner: Option<crate::file_lease::SecretFile>,
        path: String,
    },
}

/// Named resolution with file ownership retained by the caller.
/// Resolver sessions retain these owners; one-shot APIs hand files to the
/// embedding process or the CLI's invoking process.
pub(crate) enum OwnedNamedResolution<T = String> {
    Undeclared,
    Missing {
        required: bool,
    },
    Value {
        value: T,
        source: ResolvedSource,
        source_provider: Option<String>,
        #[cfg_attr(not(feature = "cli"), allow(dead_code))]
        expires_at_unix_ms: Option<u64>,
        #[cfg_attr(not(feature = "cli"), allow(dead_code))]
        refresh_at_unix_ms: Option<u64>,
        #[cfg_attr(not(feature = "cli"), allow(dead_code))]
        revision: Option<secretspec_ipc::Revision>,
        supporting_files: Vec<crate::file_lease::SecretFile>,
    },
    File {
        file: crate::file_lease::SecretFile,
        source: ResolvedSource,
        source_provider: Option<String>,
        #[cfg_attr(not(feature = "cli"), allow(dead_code))]
        expires_at_unix_ms: Option<u64>,
        #[cfg_attr(not(feature = "cli"), allow(dead_code))]
        refresh_at_unix_ms: Option<u64>,
        #[cfg_attr(not(feature = "cli"), allow(dead_code))]
        revision: Option<secretspec_ipc::Revision>,
        supporting_files: Vec<crate::file_lease::SecretFile>,
    },
}

impl<T> OwnedNamedResolution<T> {
    fn into_embedded(self, owner: crate::file_lease::DetachedOwner) -> Result<NamedResolution<T>> {
        match self {
            Self::Undeclared => Ok(NamedResolution::Undeclared),
            Self::Missing { required } => Ok(NamedResolution::Missing { required }),
            Self::Value {
                value,
                source,
                source_provider,
                supporting_files,
                ..
            } => {
                keep_owned_files(supporting_files, owner)?;
                Ok(NamedResolution::Resolved(ResolvedSecret {
                    value: Some(value),
                    path: None,
                    as_path: false,
                    source,
                    source_provider,
                }))
            }
            Self::File {
                file,
                source,
                source_provider,
                supporting_files,
                ..
            } => {
                keep_owned_files(supporting_files, owner)?;
                let path = file.persist(owner)?;
                Ok(NamedResolution::Resolved(ResolvedSecret {
                    value: None,
                    path: Some(path.to_string_lossy().into_owned()),
                    as_path: true,
                    source,
                    source_provider,
                }))
            }
        }
    }
}

/// Where a write landed. Reported instead of printed, so the caller that knows
/// whether it owns a terminal decides how the destination is announced.
pub(crate) struct StoredSecret {
    pub(crate) profile: String,
    /// Display name of the provider that took the write, as the CLI prints it.
    pub(crate) provider_name: String,
    /// Credential-free URI of the same provider, as audit records it.
    #[cfg_attr(not(feature = "cli"), allow(dead_code))]
    pub(crate) provider_uri: String,
}

/// The outcome of removing one stored value, with the same attribution a write
/// reports.
pub(crate) struct DeletedSecret {
    /// `false` when the store held nothing: removal is idempotent.
    pub(crate) deleted: bool,
    #[cfg_attr(not(feature = "cli"), allow(dead_code))]
    pub(crate) provider_uri: String,
}

fn keep_owned_files(
    files: Vec<crate::file_lease::SecretFile>,
    owner: crate::file_lease::DetachedOwner,
) -> Result<()> {
    for file in files {
        file.persist(owner)?;
    }
    Ok(())
}

/// A freshly generated value before the provider's textual storage boundary.
enum GeneratedValue {
    Text(SecretBytes),
    Binary(SecretSlice<u8>),
}

/// A registry-typed value waiting for the derived pass to decode it: either
/// the text read from a store, still in its storage encoding, or the logical
/// bytes a generator just produced.
enum PendingTyped {
    Stored(SecretBytes),
    Logical(SecretSlice<u8>),
}

/// Whether a resolved string came from a storage boundary and is eligible for
/// decoding, or is already the logical value produced inside SecretSpec.
#[derive(Clone, Copy)]
enum ResolvedRepresentation {
    Stored,
    Logical,
}

/// Walks up from the current directory looking for `secretspec.toml`.
pub(crate) fn find_config_file() -> Result<PathBuf> {
    find_config_file_from(std::env::current_dir()?)
}

/// Walks up from `start` looking for `secretspec.toml`, returning the path to the
/// nearest one. Factored out of [`find_config_file`] so the walk can be tested
/// against an explicit starting directory without mutating the process-global
/// current directory (which is racy under `cargo test`).
fn find_config_file_from(start: PathBuf) -> Result<PathBuf> {
    let mut dir = start;
    loop {
        let candidate = dir.join("secretspec.toml");
        if candidate.exists() {
            return Ok(candidate);
        }
        if !dir.pop() {
            return Err(SecretSpecError::NoManifest);
        }
    }
}

pub(crate) type AsPathMaterializer =
    dyn Fn(&[u8], Option<&str>) -> io::Result<PathBuf> + Send + Sync;

/// The main entry point for the secretspec library
///
/// `Secrets` manages the loading, validation, and retrieval of secrets
/// based on the project and global configuration files.
///
/// # Example
///
/// ```no_run
/// use secretspec::Secrets;
///
/// // Load configuration and validate secrets
/// let mut spec = Secrets::load().unwrap();
/// spec.check(false).unwrap();
/// ```
pub struct Secrets {
    /// The project-specific configuration
    config: Config,
    /// Effective profile semantics compiled once from `config` and shared by
    /// planning, runtime resolution, and inventory surfaces.
    pub(crate) manifest: CompiledSpec,
    /// Directory containing the loaded `secretspec.toml`. Relative filesystem
    /// paths held by file-backed providers (e.g. `dotenv`) are resolved against
    /// this rather than the process's current working directory, so running
    /// from a subdirectory with `--file ../secretspec.toml` still finds the
    /// `.env` files next to the config.
    pub(crate) config_dir: PathBuf,
    /// Optional global user configuration
    global_config: Option<GlobalConfig>,
    retry_policy: Option<crate::provider::RetryPolicy>,
    as_path_materializer: Option<Arc<AsPathMaterializer>>,
    file_storage: Arc<crate::file_lease::FileStorage>,
    pub(crate) detached_file_owner: crate::file_lease::DetachedOwner,
    /// The provider to use (if set via builder)
    provider: Option<String>,
    /// Resolver sessions fix provider selection at initialization and must not
    /// inherit the resolver process's provider environment.
    ignore_ambient_provider: bool,
    /// The profile to use (if set via builder)
    profile: Option<String>,
    /// Resolver sessions fix profile selection at initialization and must not
    /// inherit the resolver process's profile environment.
    ignore_ambient_profile: bool,
    /// The active secret scope (if set via builder/`--scope`/`SECRETSPEC_SCOPE`).
    /// `None` resolves the complete profile; a scope narrows resolution to the
    /// intersection of the merged profile and the scope's secret list.
    scope: Option<String>,
    /// When `true`, [`Self::resolve_scope_name`] does not fall back to the
    /// ambient `SECRETSPEC_SCOPE` environment variable. Set by the typed loaders
    /// that `secretspec-derive` generates: they expect the full generated shape,
    /// so an environment scope narrowing the resolved set below that shape would
    /// surface as a spurious `RequiredSecretMissing`. An explicitly set scope
    /// (builder/`set_scope`) is still honored — only the ambient fallback is cut.
    ignore_ambient_scope: bool,
    /// Reason for this session's secret access, forwarded to providers that
    /// support audit logging (set via [`Secrets::with_reason`]).
    reason: Option<String>,
    /// App-requested authorization lifetime, forwarded to providers as an
    /// untrusted default for approval surfaces.
    requested_authorization_duration: Option<std::time::Duration>,
    /// Software integration that invoked SecretSpec. This is audit context, not
    /// a user-supplied reason, and never satisfies `require_reason`.
    caller: Option<CallerContext>,
    /// Project policy (`[project].require_reason` in secretspec.toml) controlling
    /// when secret access requires an explicit reason.
    require_reason: RequireReason,
    /// Audit logger, if auditing is enabled (user-global `[audit]` config). `None`
    /// disables auditing. Built once per `Secrets` so all events share a session id.
    audit: Option<Arc<AuditLogger>>,
    /// Built-in provider credentials memoized per (profile, raw provider spec),
    /// so N secrets routed at one alias fetch its credentials from the source
    /// provider once per session, not once per provider build. External
    /// providers use their operation-local lazy broker instead. The stored *values* are
    /// profile-independent (see `PROVIDER_CREDENTIAL_SCOPE`); the profile is kept
    /// in the key only so each profile's operations audit their own credential
    /// read. Cleared by [`Secrets::store_provider_credential`] so a freshly
    /// stored credential is re-read.
    provider_credentials_cache: ProviderCredentialsCache,
    /// Memoized `provider.delete` support for external providers, keyed by
    /// resolved spec. In-tree providers answer from the static registry and
    /// never reach this map.
    external_delete_capability: Mutex<HashMap<String, bool>>,
    /// Optional CLI-owned observer for writes that are about to prompt for or
    /// consume a value. Library and SDK instances leave this unset, so planning
    /// a write never produces unsolicited output outside the CLI.
    write_target_reporter: Option<WriteTargetReporter>,
    /// Test seam for deterministic run-prompt coverage. Production CLI
    /// instances leave this unset and use the controlling terminal.
    prompt_reader: Option<PromptReader>,
    /// Installed for CLI `set`, including with redirected streams; other callers
    /// only look up provider credentials without provisioning them.
    provider_credential_prompt: Option<ProviderCredentialPrompt>,
    /// Whether generation and prompting may write their progress lines to
    /// stderr. False in resolver mode; see [`Secrets::silence_progress`].
    progress: bool,
    /// Whether a resolution may store a value it produced. False when an
    /// operator withheld the mutation methods; see
    /// [`Secrets::refuse_produced_writes`].
    refuse_produced_writes: bool,
}

/// Credential-free description of one provider write, computed after routing
/// and writability checks but before the value is read or prompted for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WriteTarget {
    pub name: String,
    pub provider_uri: String,
    pub profile: String,
    pub target: String,
}

type WriteTargetReporter = Arc<dyn Fn(&WriteTarget) + Send + Sync>;
type PromptReader = Arc<dyn Fn(&str, &str, Option<&str>) -> Result<SecretBytes> + Send + Sync>;
type ProviderCredentialPrompt = Arc<
    dyn Fn(
            &str,
            &str,
            &crate::provider::external::ProviderCredentialRequest,
            Option<&CredentialSource>,
        ) -> Result<Option<SecretBytes>>
        + Send
        + Sync,
>;

/// secretspec's own opt-in for marking the current process as an agent. Lets any
/// harness that the `detect-coding-agent` crate does not recognize identify itself.
const AGENT_OPT_IN_ENV: &str = "SECRETSPEC_AGENT";

/// A UTF-8 snapshot of the process environment, dropping any non-UTF-8 entries.
///
/// `detect-coding-agent`'s `detect()`/`is_agent()` capture the environment with
/// `std::env::vars()`, which **panics** on any non-UTF-8 variable — and env vars
/// are arbitrary byte strings on Unix. Building the map ourselves with `vars_os`
/// and silently skipping non-UTF-8 entries lets detection run safely: the
/// agent-signal variables the crate looks for are always plain ASCII, so a stray
/// non-UTF-8 var cannot abort an otherwise-fine secretspec command. Feeds the
/// crate's `*_with_env` variants, which take the map instead of reading the
/// environment directly.
fn utf8_env() -> std::collections::HashMap<String, String> {
    utf8_env_from(std::env::vars_os())
}

/// [`utf8_env`] over an explicit iterator, so the non-UTF-8 filtering can be tested
/// without mutating the process environment (which is global and racy under `cargo
/// test`).
fn utf8_env_from<I>(vars: I) -> std::collections::HashMap<String, String>
where
    I: IntoIterator<Item = (std::ffi::OsString, std::ffi::OsString)>,
{
    vars.into_iter()
        .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
        .collect()
}

/// How `run` handles configuration overrides in its child's environment.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[cfg_attr(feature = "cli", derive(clap::ValueEnum))]
pub(crate) enum ConfigEnv {
    /// Preserve ambient configuration overrides (the default).
    #[default]
    Inherit,
    /// Remove configuration selection overrides.
    #[cfg(feature = "cli")]
    Clear,
}

impl ConfigEnv {
    fn removed_names(self) -> &'static [&'static str] {
        match self {
            Self::Inherit => &[],
            #[cfg(feature = "cli")]
            Self::Clear => &[
                "SECRETSPEC_FILE",
                "SECRETSPEC_PROFILE",
                "SECRETSPEC_PROVIDER",
                "SECRETSPEC_SCOPE",
                "SECRETSPEC_REASON",
            ],
        }
    }
}

/// The id of the detected coding agent (e.g. `"claude-code"`), or `None`.
///
/// Routes through [`detect_with_env`](detect_coding_agent::detect_with_env) with a
/// [`utf8_env`] snapshot so a non-UTF-8 environment cannot panic the process.
pub(crate) fn detect_agent_id() -> Option<&'static str> {
    detect_coding_agent::detect_with_env(utf8_env()).map(|a| a.id)
}

/// Whether secretspec is currently running as an AI coding agent.
///
/// Detection of the known agents (Claude Code, Cursor, Codex, Gemini CLI, Copilot,
/// ...) is delegated to the [`detect-coding-agent`] crate, which maintains the
/// per-tool signal list. This covers autonomous and hybrid environments (not
/// human-driven interactive editors), mirroring the crate's own `is_agent()`.
/// `SECRETSPEC_AGENT` is an additional explicit opt-in for harnesses the crate does
/// not yet recognize. Detection goes through [`utf8_env`] so a non-UTF-8
/// environment variable cannot panic the process.
///
/// [`detect-coding-agent`]: https://crates.io/crates/detect-coding-agent
pub(crate) fn running_as_agent() -> bool {
    std::env::var_os(AGENT_OPT_IN_ENV).is_some_and(|v| !v.is_empty())
        || detect_coding_agent::detect_with_env(utf8_env())
            .is_some_and(|a| a.is_agent() || a.is_hybrid())
}

/// Pure policy decision: does `mode` require a reason given whether the caller is
/// an agent? Kept separate from [`running_as_agent`] so it is deterministically testable.
fn policy_requires_reason(mode: RequireReason, is_agent: bool) -> bool {
    match mode {
        RequireReason::Never => false,
        RequireReason::Always => true,
        RequireReason::Agents => is_agent,
    }
}

/// Environment variable holding the session reason for SDK/library callers. This is
/// the counterpart to the CLI `--reason` flag: it lets any caller — including code
/// generated by `secretspec-derive`, which never calls [`Secrets::with_reason`] —
/// satisfy the `require_reason` policy and supply an audit reason without code
/// changes, mirroring how `SECRETSPEC_PROVIDER`/`SECRETSPEC_PROFILE` are honored.
const REASON_ENV: &str = "SECRETSPEC_REASON";

/// Trims `value` and returns it owned when non-empty, or `None` when the input
/// is blank (empty or whitespace-only). The single choke point for the "blank
/// means unset" rule: a stray empty `--provider`/`--profile`, a whitespace-only
/// override, or a padded env var (a trailing newline from `$(cat file)` is the
/// common CI case) neither shadows the configured fallback chain nor is stored
/// verbatim — the value that survives is always trimmed.
pub(crate) fn non_blank(value: &str) -> Option<String> {
    let trimmed = value.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

/// Normalizes a session reason: trims surrounding whitespace and treats a blank
/// result as "no reason given". Applied to every reason source so the policy gate
/// and the audit log agree on what counts as a real reason (a blank `--reason ""`
/// or `SECRETSPEC_REASON=` must not satisfy the policy). Kept pure for testability.
///
/// Shared with providers (e.g. Proton Pass) so the gate and the audit reason agree
/// on what counts as a real reason.
pub(crate) fn normalize_reason(reason: &str) -> Option<String> {
    non_blank(reason)
}

/// Resolves the session reason from the `SECRETSPEC_REASON` environment variable,
/// normalized via [`normalize_reason`]. An explicit [`Secrets::with_reason`] takes
/// precedence over this.
fn env_reason() -> Option<String> {
    std::env::var(REASON_ENV)
        .ok()
        .as_deref()
        .and_then(normalize_reason)
}

/// The variable, per-call fields of an audit event. Session-constant fields
/// (project, session reason, whether auditing is enabled) are filled by
/// [`Secrets::record`], so call sites specify only what differs and default the
/// rest with `..Default::default()`.
#[derive(Default)]
struct AuditFields<'a> {
    /// The single secret involved (`get`/`set`); `None` for bulk actions.
    key: Option<&'a str>,
    /// The secrets involved in a bulk action (`check`/`run`/`import`).
    keys: &'a [String],
    /// For `run`, the executed program (argv[0] only).
    command: Option<&'a str>,
    /// Redacted provider URI the access is attributed to.
    provider_uri: Option<String>,
    /// The secret's native `ref` coordinates, when the access resolved them;
    /// rendered for the log by [`Secrets::record`].
    reference: Option<&'a NativeAddress>,
    /// Stable error-variant token when the outcome is an error.
    error_kind: Option<&'a str>,
    /// Opaque provider interaction correlation for actionable failures.
    interaction: Option<&'a secretspec_ipc::InteractionReference>,
}

#[derive(Clone)]
#[cfg(feature = "cli")]
pub(crate) struct IpcAuditPurpose {
    pub consumer: String,
    pub operation: String,
    pub host: Option<String>,
    pub path: Option<String>,
}

#[cfg(feature = "cli")]
thread_local! {
    static IPC_AUDIT_PURPOSE: RefCell<Option<IpcAuditPurpose>> = const { RefCell::new(None) };
}

#[cfg(feature = "cli")]
struct IpcPurposeGuard(Option<IpcAuditPurpose>);

#[cfg(feature = "cli")]
impl Drop for IpcPurposeGuard {
    fn drop(&mut self) {
        IPC_AUDIT_PURPOSE.with(|slot| {
            slot.replace(self.0.take());
        });
    }
}

#[cfg(feature = "cli")]
fn with_ipc_audit_purpose<T>(purpose: IpcAuditPurpose, operation: impl FnOnce() -> T) -> T {
    let previous = IPC_AUDIT_PURPOSE.with(|slot| slot.replace(Some(purpose)));
    let _guard = IpcPurposeGuard(previous);
    operation()
}

impl Secrets {
    /// Creates a new `Secrets` instance with the given configurations
    ///
    /// # Arguments
    ///
    /// * `config` - The project configuration
    /// * `global_config` - Optional global user configuration
    /// * `provider` - Optional provider to use
    /// * `profile` - Optional profile to use
    ///
    /// # Returns
    ///
    /// A new `Secrets` instance
    #[cfg(test)]
    pub(crate) fn new(
        config: Config,
        global_config: Option<GlobalConfig>,
        provider: Option<String>,
        profile: Option<String>,
    ) -> Self {
        let manifest = CompiledSpec::compile(&config);
        Self {
            config,
            manifest,
            config_dir: PathBuf::from("."),
            global_config,
            retry_policy: None,
            as_path_materializer: None,
            file_storage: Arc::default(),
            detached_file_owner: crate::file_lease::DetachedOwner::Process(std::process::id()),
            provider,
            ignore_ambient_provider: false,
            profile,
            ignore_ambient_profile: false,
            scope: None,
            ignore_ambient_scope: false,
            reason: None,
            requested_authorization_duration: None,
            caller: None,
            require_reason: RequireReason::Never,
            audit: None,
            provider_credentials_cache: ProviderCredentialsCache::default(),
            external_delete_capability: Mutex::new(HashMap::new()),
            write_target_reporter: None,
            prompt_reader: None,
            provider_credential_prompt: None,
            progress: true,
            refuse_produced_writes: false,
        }
    }

    /// Loads a `Secrets` by walking up from the current directory to find `secretspec.toml`
    ///
    /// This method searches the current directory and all parent directories for
    /// a `secretspec.toml` file, similar to how `cargo` and `git` find their configs.
    ///
    /// # Returns
    ///
    /// A loaded `Secrets` instance
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - No `secretspec.toml` file is found in the current or any parent directory
    /// - Configuration files are invalid
    /// - The project revision is unsupported
    ///
    /// # Example
    ///
    /// ```no_run
    /// use secretspec::Secrets;
    ///
    /// let mut spec = Secrets::load().unwrap();
    /// spec.set_provider("keyring");
    /// spec.check(false).unwrap();
    /// ```
    pub fn load() -> Result<Self> {
        let config_path = find_config_file()?;
        Self::load_from(&config_path)
    }

    /// Loads a `Secrets` from an explicit config file path
    ///
    /// Use this when the path to `secretspec.toml` is known, e.g. via the `--file` flag.
    ///
    /// # Arguments
    ///
    /// * `path` - Path to the `secretspec.toml` file
    pub fn load_from(path: &Path) -> Result<Self> {
        let spec = Spec::try_from(path)?;
        Self::from_spec(spec)
    }

    /// Creates a resolver from a Rust-built or parsed [`Spec`].
    ///
    /// A spec loaded from a path with [`Spec::try_from`] retains the manifest's
    /// directory for relative provider paths. Rust-built specs and TOML strings
    /// use the process's current working directory. [`Self::from_spec_at`]
    /// explicitly overrides either behavior.
    ///
    /// Available starting with SecretSpec 0.20.
    pub fn from_spec(spec: Spec) -> Result<Self> {
        let base_dir = spec.base_dir.clone().unwrap_or_else(|| PathBuf::from("."));
        Self::from_spec_at(spec, base_dir)
    }

    /// Creates a resolver from a [`Spec`] with an explicit logical base directory.
    ///
    /// `base_dir` resolves relative paths held by providers, just as
    /// [`Self::load_from`] uses the directory containing `secretspec.toml`. The
    /// path is not canonicalized and does not need to exist at construction
    /// time.
    ///
    /// Available starting with SecretSpec 0.20.
    pub fn from_spec_at(spec: Spec, base_dir: impl Into<PathBuf>) -> Result<Self> {
        // A Spec already owns the exact compiled view produced by validation,
        // so file and Rust frontends both arrive here without recompiling.
        let (config, manifest) = spec.into_parts();
        Self::from_compiled_spec(config, manifest, base_dir.into(), true)
    }

    /// Load an explicit path for a resolver session without consulting ambient
    /// provider, profile, scope, or reason variables.
    #[cfg(feature = "cli")]
    pub(crate) fn load_from_ipc(path: &Path) -> Result<Self> {
        let spec = Spec::try_from(path)?;
        let config_dir = path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        let (config, manifest) = spec.into_parts();
        Self::from_compiled_spec(config, manifest, config_dir, false)
    }

    /// Parse an inline resolver manifest with inheritance rooted at `base_dir`.
    #[cfg(feature = "cli")]
    pub(crate) fn load_inline_ipc(source: &str, base_dir: &Path) -> Result<Self> {
        let config = Config::from_inline(source, base_dir)?;
        let manifest = config.validate_and_compile()?;
        Self::from_compiled_spec(config, manifest, base_dir.to_path_buf(), false)
    }

    fn from_compiled_spec(
        config: Config,
        manifest: CompiledSpec,
        config_dir: PathBuf,
        use_ambient_session: bool,
    ) -> Result<Self> {
        let global_config = GlobalConfig::load()?;
        // Auditing is a per-machine concern configured in the user-global config
        // (`[audit]` in ~/.config/secretspec/config.toml), not the project. It is
        // on by default when unconfigured.
        let audit = AuditLogger::from_config(
            &global_config
                .as_ref()
                .and_then(|g| g.audit.clone())
                .unwrap_or_default(),
        )
        .map(Arc::new);
        let mut secrets = Self::from_config_parts(
            config,
            manifest,
            config_dir,
            global_config,
            use_ambient_session,
        );
        secrets.audit = audit;
        Ok(secrets)
    }

    /// Build the normal selection context without initializing audit or providers.
    /// Configuration inspection must work even when access requires a reason.
    #[cfg(feature = "cli")]
    pub(crate) fn for_config_display(spec: Spec, global_config: Option<GlobalConfig>) -> Self {
        let config_dir = spec.base_dir.clone().unwrap_or_else(|| PathBuf::from("."));
        let (config, manifest) = spec.into_parts();
        Self::from_config_parts(config, manifest, config_dir, global_config, true)
    }

    fn from_config_parts(
        config: Config,
        manifest: CompiledSpec,
        config_dir: PathBuf,
        global_config: Option<GlobalConfig>,
        use_ambient_session: bool,
    ) -> Self {
        Self {
            require_reason: config.project.require_reason.unwrap_or_default(),
            config,
            manifest,
            config_dir,
            global_config,
            retry_policy: None,
            as_path_materializer: None,
            file_storage: Arc::default(),
            detached_file_owner: crate::file_lease::DetachedOwner::Process(std::process::id()),
            provider: None,
            ignore_ambient_provider: !use_ambient_session,
            profile: None,
            ignore_ambient_profile: !use_ambient_session,
            scope: None,
            ignore_ambient_scope: !use_ambient_session,
            reason: use_ambient_session.then(env_reason).flatten(),
            requested_authorization_duration: None,
            caller: None,
            audit: None,
            provider_credentials_cache: ProviderCredentialsCache::default(),
            external_delete_capability: Mutex::new(HashMap::new()),
            write_target_reporter: None,
            prompt_reader: None,
            provider_credential_prompt: None,
            progress: true,
            refuse_produced_writes: false,
        }
    }

    #[cfg(any(feature = "cli", test))]
    pub(crate) fn load_config(config: Config, config_dir: PathBuf) -> Result<Self> {
        let spec = Spec::from_config_document(config)?;
        Self::from_spec_at(spec, config_dir)
    }

    /// Installs the CLI's write-target observer. The provider and core library
    /// only compute credential-free target metadata; presentation stays with
    /// the caller that explicitly opts in.
    #[cfg(any(feature = "cli", test))]
    pub(crate) fn set_write_target_reporter(
        &mut self,
        reporter: impl Fn(&WriteTarget) + Send + Sync + 'static,
    ) {
        self.write_target_reporter = Some(Arc::new(reporter));
    }

    /// Replaces controlling-terminal input for `prompt = true` declarations.
    ///
    /// Tests use it for deterministic coverage. The resolver uses it because it
    /// has no terminal to read from at all: its stdin and stdout are the
    /// protocol, so the only process that can ask a person is the one that
    /// launched it, and the reader forwards the question there.
    #[cfg(any(test, feature = "cli"))]
    pub(crate) fn set_prompt_reader(
        &mut self,
        reader: impl Fn(&str, &str, Option<&str>) -> Result<SecretBytes> + Send + Sync + 'static,
    ) {
        self.prompt_reader = Some(Arc::new(reader));
    }

    #[cfg(any(test, feature = "cli"))]
    pub(crate) fn set_provider_credential_prompt(
        &mut self,
        prompt: impl Fn(
            &str,
            &str,
            &crate::provider::external::ProviderCredentialRequest,
            Option<&CredentialSource>,
        ) -> Result<Option<SecretBytes>>
        + Send
        + Sync
        + 'static,
    ) {
        self.provider_credential_prompt = Some(Arc::new(prompt));
    }

    /// Refuses every resolution that would produce a value and store it in a
    /// provider (0.21+).
    ///
    /// Resolving is not always read-only: a generatable secret with no stored
    /// value is minted *and written back*, and a prompted one is written back
    /// after a person answers. An operator who withheld the mutation methods
    /// means those writes too, so this closes the paths that would otherwise
    /// let a read reach the store. It does not touch SecretSpec's own cache:
    /// populating a derived copy is not a change to the secret.
    #[cfg(feature = "cli")]
    pub(crate) fn refuse_produced_writes(&mut self) {
        self.refuse_produced_writes = true;
    }

    /// Rejects a produced value that would have to be stored, before it is
    /// generated or asked of a person.
    fn ensure_produced_write_allowed(&self, name: &str) -> Result<()> {
        if self.refuse_produced_writes {
            return Err(SecretSpecError::ProducedValueWriteRefused(name.to_string()));
        }
        Ok(())
    }

    /// Suppresses the progress lines that generation and prompting write to
    /// stderr (0.21+).
    ///
    /// A CLI run wants them. A resolver does not: its stderr is captured by
    /// whatever launched it, which the wire protocol requires the host to treat
    /// as sensitive until it has applied a redaction policy. Naming which
    /// secrets a session generated or provisioned is not something to hand over
    /// by default.
    #[cfg(feature = "cli")]
    pub(crate) fn silence_progress(&mut self) {
        self.progress = false;
    }

    /// Select temporary or memory-backed `as_path` storage (0.22+).
    ///
    /// Temporary files are the default. This affects future resolutions;
    /// existing results retain their original storage.
    /// An explicitly installed custom materializer takes precedence.
    pub fn set_file_storage(&mut self, mode: crate::FileStorageMode) {
        self.file_storage = Arc::new(crate::file_lease::FileStorage::new(mode));
    }

    #[cfg(feature = "cli")]
    pub(crate) fn set_file_storage_directory(
        &mut self,
        directory: tempfile::TempDir,
    ) -> io::Result<()> {
        self.file_storage = Arc::new(crate::file_lease::FileStorage::in_directory(directory)?);
        Ok(())
    }

    /// Override `as_path` materialization (0.22+).
    ///
    /// The callback receives logical bytes after decoding and extraction, before
    /// any temporary file is created. Its absolute UTF-8 path is also used when
    /// composing dependent secrets. Captured owners remain alive with the
    /// validation result and any typed or cloned [`crate::Resolved`] values.
    ///
    /// Use this with [`Self::validate`] or an owned command session. APIs that
    /// detach paths from their owners, such as [`Self::resolve`] and
    /// [`Self::export`], cannot persist custom resources and return an error.
    /// A callback failure never falls back to writing a temporary file.
    pub fn set_as_path_materializer<F>(&mut self, materializer: F)
    where
        F: Fn(&[u8], Option<&str>) -> io::Result<PathBuf> + Send + Sync + 'static,
    {
        self.as_path_materializer = Some(Arc::new(materializer));
    }

    /// Sets the provider to use for secret operations
    ///
    /// This overrides the provider from global configuration.
    /// Blank input (empty or whitespace-only) is ignored, so a blank
    /// `--provider` or `SECRETSPEC_PROVIDER` cannot shadow the configured
    /// fallback chain. CI templates and workflow `env:` maps routinely
    /// materialize unset values as empty strings. A padded-but-nonblank value
    /// is trimmed before it is stored, so a trailing newline from `$(cat file)`
    /// does not select a nonexistent provider (see [`non_blank`]).
    ///
    /// # Arguments
    ///
    /// * `provider` - The provider name or URI (e.g., "keyring", "dotenv:/path/to/.env")
    ///
    /// # Example
    ///
    /// ```no_run
    /// use secretspec::Secrets;
    ///
    /// let mut spec = Secrets::load().unwrap();
    /// spec.set_provider("dotenv:.env.production");
    /// spec.check(false).unwrap();
    /// ```
    pub fn set_provider(&mut self, provider: impl Into<String>) {
        if let Some(provider) = non_blank(&provider.into()) {
            self.provider = Some(provider);
        }
    }

    /// Sets the profile to use for secret operations
    ///
    /// This overrides the profile from global configuration.
    /// Blank input is ignored, matching [`Secrets::set_provider`].
    ///
    /// # Arguments
    ///
    /// * `profile` - The profile name (e.g., "development", "staging", "production")
    ///
    /// # Example
    ///
    /// ```no_run
    /// use secretspec::Secrets;
    ///
    /// let mut spec = Secrets::load().unwrap();
    /// spec.set_profile("production");
    /// spec.check(false).unwrap();
    /// ```
    pub fn set_profile(&mut self, profile: impl Into<String>) {
        if let Some(profile) = non_blank(&profile.into()) {
            self.profile = Some(profile);
        }
    }

    /// Sets the active secret scope for resolution.
    ///
    /// A scope narrows every subsequent resolution (`check`, `run`, `export`, and
    /// the SDK resolve paths) to the intersection of the selected profile and the
    /// scope's declared secrets, so a single service loads only what it needs.
    /// Leaving the scope unset resolves the complete profile, exactly as before
    /// scopes existed.
    ///
    /// Blank input is ignored, matching [`Secrets::set_provider`]/[`Secrets::set_profile`].
    /// Note that ignoring it is *not* on its own enough to stop a blank
    /// `--scope` from narrowing: with no scope stored, resolution falls back to
    /// an ambient `SECRETSPEC_SCOPE`. A caller that means "resolve the whole
    /// profile" must also call [`Self::set_ignore_ambient_scope`], as the CLI
    /// does for a blank flag.
    ///
    /// # Arguments
    ///
    /// * `scope` - The scope name as declared under `[scopes]` in `secretspec.toml`
    pub fn set_scope(&mut self, scope: impl Into<String>) {
        if let Some(scope) = non_blank(&scope.into()) {
            self.scope = Some(scope);
        }
    }

    /// Suppresses the ambient `SECRETSPEC_SCOPE` fallback in scope resolution.
    ///
    /// This says "the scope has been decided by this caller; do not consult the
    /// environment". Two callers mean it: the typed loaders generated by
    /// `secretspec-derive`, so an environment scope cannot narrow a typed load
    /// below the full generated struct shape it expects, and the CLI on a blank
    /// `--scope`, so an explicit opt-out clears an inherited scope instead of
    /// deferring to it. An explicitly set scope ([`Self::set_scope`]) is still
    /// honored — only the environment fallback is cut. Untyped SDK and FFI
    /// resolution that sets no scope keeps honoring `SECRETSPEC_SCOPE`.
    pub fn set_ignore_ambient_scope(&mut self, ignore: bool) {
        self.ignore_ambient_scope = ignore;
    }

    /// Suppresses the ambient `SECRETSPEC_PROVIDER` fallback in provider
    /// resolution, for sessions whose provider was decided ahead of time. An
    /// explicitly set provider ([`Self::set_provider`]) is still honored.
    #[cfg(feature = "cli")]
    pub(crate) fn set_ignore_ambient_provider(&mut self, ignore: bool) {
        self.ignore_ambient_provider = ignore;
    }

    /// Sets a human-readable reason for this session's secret access.
    ///
    /// The reason is forwarded to providers that support audit logging. For
    /// example, the Proton Pass provider passes it to `pass-cli` agent sessions,
    /// which require a reason for every audited item operation; providers that do
    /// not support auditing ignore it.
    ///
    /// Takes precedence over the `SECRETSPEC_REASON` environment variable, which
    /// [`Secrets::load`]/[`Secrets::load_from`] already resolve. A blank or
    /// whitespace-only reason is ignored (it neither satisfies the `require_reason`
    /// policy nor overrides a reason already resolved from the environment).
    ///
    /// # Example
    ///
    /// ```no_run
    /// use secretspec::Secrets;
    ///
    /// let spec = Secrets::load().unwrap().with_reason("deploy web frontend");
    /// spec.check(false).unwrap();
    /// ```
    pub fn with_reason(mut self, reason: impl Into<String>) -> Self {
        if let Some(reason) = normalize_reason(&reason.into()) {
            self.reason = Some(reason);
        }
        self
    }

    /// Requests a default authorization lifetime from providers that expose an
    /// approval surface. Available starting with SecretSpec 0.21.
    ///
    /// The provider or approving user may choose a different lifetime. A zero
    /// duration clears the request.
    pub fn with_requested_authorization_duration(mut self, duration: std::time::Duration) -> Self {
        self.requested_authorization_duration = (!duration.is_zero()).then_some(duration);
        self
    }

    /// Records the software integration that invoked SecretSpec.
    ///
    /// Caller context describes *what* is requesting secrets, while
    /// [`Secrets::with_reason`] records the user-supplied explanation of *why*.
    /// It is included in audit events and forwarded to providers, but it never
    /// satisfies the project's `require_reason` policy.
    ///
    /// Blank names are ignored. Optional fields are trimmed and blank values are
    /// dropped. The context is caller-asserted metadata rather than an
    /// authenticated identity; it must not contain credentials or secret values.
    ///
    /// Available since SecretSpec 0.20.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use secretspec::{CallerContext, Secrets};
    ///
    /// let spec = Secrets::load().unwrap().with_caller(
    ///     CallerContext::new("git")
    ///         .with_operation("credential_get")
    ///         .with_resource("github.com"),
    /// );
    /// spec.check(false).unwrap();
    /// ```
    pub fn with_caller(mut self, caller: CallerContext) -> Self {
        if let Some(caller) = caller.normalized() {
            self.caller = Some(caller);
        }
        self
    }

    /// Sets a session reason only when none is already in effect.
    ///
    /// This is the "supply a fallback" form of [`Secrets::with_reason`]: an
    /// embedding application can describe *itself* ("nightly export job") without
    /// overwriting the more specific reason its own caller passed through
    /// `SECRETSPEC_REASON`. Calling `with_reason` for that purpose would silently
    /// discard the user's reason and put the wrapper's boilerplate in every audit
    /// log entry instead.
    ///
    /// The reason is normalized like every other source, so a blank or
    /// whitespace-only argument still leaves the session without a reason rather
    /// than storing an empty one. Precedence is therefore: an explicit
    /// [`Secrets::with_reason`], then `SECRETSPEC_REASON`, then this default.
    /// A default reason still counts as a reason for policy purposes. An
    /// integration that only wants to identify itself should use
    /// [`Secrets::with_caller`] instead.
    ///
    /// Available since SecretSpec 0.19.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use secretspec::Secrets;
    ///
    /// // Uses SECRETSPEC_REASON when the caller set one, "nightly export" otherwise.
    /// let spec = Secrets::load().unwrap().with_default_reason("nightly export");
    /// spec.check(false).unwrap();
    /// ```
    pub fn with_default_reason(mut self, reason: impl Into<String>) -> Self {
        if self.reason.is_none() {
            self.reason = normalize_reason(&reason.into());
        }
        self
    }

    /// Enforces the project's `require_reason` policy.
    ///
    /// Depending on `[project].require_reason` in `secretspec.toml` (`"agents"` by
    /// default, or a boolean), secret access may require an explicit reason
    /// (`--reason`, `SECRETSPEC_REASON`, or [`Secrets::with_reason`]). Because this
    /// is enforced by the tool itself, the policy applies uniformly to every
    /// caller — humans, CI, and any AI agent — and none can bypass it. Called at
    /// the start of each public secret-accessing operation.
    fn ensure_reason(&self) -> Result<()> {
        // A supplied reason satisfies every policy, so short-circuit before any agent
        // detection (this also makes the redundant call cheap when check()/get()
        // delegate to validate()).
        if self.reason.is_some() {
            return Ok(());
        }
        // running_as_agent() probes the environment/process; only the Agents policy
        // consults it, so skip that work for the Never/Always policies.
        let is_agent = self.require_reason == RequireReason::Agents && running_as_agent();
        if policy_requires_reason(self.require_reason, is_agent) {
            return Err(SecretSpecError::ReasonRequired);
        }
        Ok(())
    }

    /// Builds a provider from a generic leaf spec (name or URI).
    ///
    /// Provider construction converges in [`Self::build_provider_with_credentials`]
    /// so the reason set via [`Secrets::with_reason`] reaches every instance.
    ///
    /// `profile` is the profile the caller resolved for the surrounding
    /// operation (`None` falls back to the session profile): an alias's
    /// convention-path credentials live at `{project}/{profile}/{credential}`,
    /// so the provider must be built for the same profile its secrets are
    /// addressed under.
    pub(crate) fn build_provider(
        &self,
        spec: String,
        profile: Option<&str>,
    ) -> Result<Box<dyn ProviderTrait>> {
        self.build_provider_for_use(spec, profile, false)
    }

    pub(crate) fn provider_supports_delete(&self, spec: &str) -> Result<bool> {
        let resolved = self.resolve_provider_spec(spec.to_string());
        if let Some(supports_delete) = crate::provider::static_delete_capability(&resolved) {
            return Ok(supports_delete);
        }
        // An external provider advertises deletion during its handshake, so
        // answering costs a full endpoint launch and teardown. Planning asks
        // this for every cached alias on every plan build, so the answer is
        // memoized per resolved spec for the life of this `Secrets`.
        if let Some(cached) = self
            .external_delete_capability
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&resolved)
        {
            return Ok(*cached);
        }
        let profile = self.resolve_profile_name(None);
        let supports_delete = self
            .build_provider(spec.to_string(), Some(&profile))
            .map(|provider| provider.supports_delete())?;
        self.external_delete_capability
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(resolved, supports_delete);
        Ok(supports_delete)
    }

    /// Builds the authoritative leaf selected by a planned route.
    ///
    /// The 0.19+ inline cache form is both a complete route and the alias for
    /// its one authoritative URI. Only planned route execution may unwrap that
    /// alias into the leaf; generic provider inputs (for example an import
    /// source) must still reject cached aliases as routes rather than silently
    /// bypassing their cache policy.
    fn build_route_provider(
        &self,
        spec: String,
        profile: Option<&str>,
    ) -> Result<Box<dyn ProviderTrait>> {
        self.build_provider_for_use(spec, profile, true)
    }

    fn build_provider_for_use(
        &self,
        spec: String,
        profile: Option<&str>,
        allow_inline_cached: bool,
    ) -> Result<Box<dyn ProviderTrait>> {
        // Reject a route where a leaf is required before resolving any of the
        // alias's credentials. Besides producing the route-specific error
        // consistently, this keeps an invalid import/source use from touching
        // credential stores merely to discover that it cannot build the alias.
        self.ensure_provider_use_allowed(&spec, allow_inline_cached)?;

        let profile = self.resolve_profile_name(profile);
        let resolved = self.resolve_provider_spec(spec.clone());
        if crate::provider::spec_uses_dynamic_credentials(&resolved)? {
            let broker = self.external_provider_credential_broker(&spec, &resolved, &profile)?;
            let mut provider = crate::provider::external_provider_from_spec(&resolved, broker)
                .map_err(|err| self.explain_unknown_provider(err, &resolved))?;
            self.apply_provider_context(provider.as_mut(), Some(&profile));
            return Ok(provider);
        }

        // Built-in providers declare a closed credential vocabulary. Resolve
        // every configured value before construction and inject that snapshot.
        // Memoized per (profile, spec) so rebuilding a provider (per-secret chain walks,
        // interactive prompting) does not refetch the same credentials from
        // the source store, while a profile switch on this instance does not
        // reuse the other profile's credentials.
        let key = (profile.clone(), spec.clone());
        let credentials = self
            .provider_credentials_cache
            .get_or_try_init(key, || self.resolve_provider_credentials(&spec, &profile))?;
        self.build_provider_with_credentials(
            &spec,
            credentials,
            allow_inline_cached,
            Some(&profile),
        )
    }

    fn external_provider_credential_broker(
        &self,
        alias: &str,
        resolved: &str,
        profile: &str,
    ) -> Result<Arc<dyn crate::provider::external::ProviderCredentialBroker>> {
        self.validate_credential_sources(alias)?;
        let declared = self
            .lookup_provider_alias_entry(alias)
            .and_then(ProviderAlias::credentials)
            .map(sorted_credential_entries)
            .unwrap_or_default()
            .into_iter()
            .map(|(name, source)| (name.clone(), source.clone()))
            .collect::<Vec<_>>();

        // Credentials sharing a source share one provider session, just as
        // they did under eager resolution. Constructing these providers is
        // side-effect free; their stores are contacted only from `get` below.
        let mut providers: HashMap<String, Arc<dyn ProviderTrait>> = HashMap::new();
        let mut configured = HashMap::new();
        for (name, source) in declared {
            let provider = match providers.entry(source.provider.clone()) {
                std::collections::hash_map::Entry::Occupied(entry) => entry.get().clone(),
                std::collections::hash_map::Entry::Vacant(entry) => {
                    let provider: Arc<dyn ProviderTrait> =
                        Arc::from(self.build_source_provider(&source.provider)?);
                    entry.insert(provider.clone());
                    provider
                }
            };
            configured.insert(name, BrokerCredentialSource { source, provider });
        }

        // The same normalized URL the external provider is built from, so the
        // principal matches the one its credential requests carry.
        let principal = crate::provider::external::ProviderCredentialPrincipal::from_url(
            &crate::provider::provider_url_from_spec(resolved)?,
        );
        Ok(Arc::new(SecretsProviderCredentialBroker {
            alias: alias.to_string(),
            principal,
            project: self.config.project.name.clone(),
            profile: profile.to_string(),
            configured,
            fallback: Default::default(),
            prompt: self.provider_credential_prompt.clone(),
            cache: Mutex::new(HashMap::new()),
            audit: self.audit.clone(),
            reason: self.reason.clone(),
            caller: self.caller.clone(),
            #[cfg(feature = "cli")]
            purpose: IPC_AUDIT_PURPOSE.with(|slot| slot.borrow().clone()),
        }))
    }

    /// [`Self::build_provider`], memoized within one resolution so repeated
    /// builds of one spec share one provider and the connection state it holds.
    /// The caller owns the cache to prevent provider-local snapshots and session
    /// metadata from surviving into a later operation.
    fn shared_provider(
        &self,
        cache: &ProviderCache,
        spec: &str,
        profile: Option<&str>,
        allow_inline_cached: bool,
    ) -> Result<Arc<dyn ProviderTrait>> {
        let key = (self.resolve_profile_name(profile), spec.to_string());
        cache.get_or_try_init(key, || {
            self.build_provider_for_use(spec.to_string(), profile, allow_inline_cached)
        })
    }
    /// Rejects cached routes in construction contexts that require one leaf.
    /// Planned execution may unwrap only the inline form into its authoritative
    /// URI; a fallback-based cached alias remains a complete multi-store route.
    fn ensure_provider_use_allowed(&self, spec: &str, allow_inline_cached: bool) -> Result<()> {
        if self.is_issuer(spec) {
            return Err(SecretSpecError::ProviderOperationFailed(
                "dynamic issuers do not support storage operations".into(),
            ));
        }
        if self
            .cached_alias(spec)
            .is_some_and(|alias| !allow_inline_cached || alias.authoritative_uri().is_none())
        {
            return Err(SecretSpecError::ProviderOperationFailed(format!(
                "cached provider alias '{spec}' is a complete route; select it through a \
                 secret's providers list, the default provider, or --provider"
            )));
        }
        Ok(())
    }

    /// Builds a leaf provider without resolving its declared credentials: for a
    /// credential source, so credential-source chains are at most one hop and
    /// cannot recurse, and for cache remediation, where the credential source
    /// itself may be what failed.
    ///
    /// Deliberately hands the provider no profile: a credential belongs to the
    /// alias rather than to any one profile ([`PROVIDER_CREDENTIAL_SCOPE`]), and
    /// [`CredentialSource::address`] must round-trip whichever profile stores and
    /// reads it. A `ref`-addressed credential would otherwise resolve in the
    /// storing profile's Infisical environment and read from the reading
    /// profile's, so a credential stored under `prod` would be missing under
    /// `dev`. Such a ref keeps needing an explicit `?env=`, which is
    /// profile-independent by construction.
    ///
    /// Cache remediation is the other caller and needs no profile either: it
    /// addresses through [`Self::cache_address`], which is a convention address
    /// carrying its own.
    pub(crate) fn build_source_provider(&self, spec: &str) -> Result<Box<dyn ProviderTrait>> {
        self.build_provider_with_credentials(spec, ProviderCredentials::new(), false, None)
    }

    /// The shared construction body behind generic, routed, and credential
    /// source providers: alias expansion, error enrichment, and the
    /// base-dir/reason/caller/project/profile hooks live only here, so those
    /// paths cannot drift.
    fn build_provider_with_credentials(
        &self,
        spec: &str,
        credentials: ProviderCredentials,
        allow_inline_cached: bool,
        profile: Option<&str>,
    ) -> Result<Box<dyn ProviderTrait>> {
        // `build_source_provider` calls this body directly, so retain the guard
        // here as well as before credential initialization in the generic path.
        self.ensure_provider_use_allowed(spec, allow_inline_cached)?;
        // Resolve provider aliases here, at the single construction chokepoint, so
        // every caller that hands us a user-supplied spec gets alias expansion for
        // free and no new entry point can forget it. Resolution is a no-op on an
        // already-resolved URI (a `scheme://...` string is never an alias key), so
        // callers that pass pre-resolved URIs (the per-secret chain) are unaffected.
        let resolved = self.resolve_provider_spec(spec.to_string());
        let mut provider = crate::provider::provider_from_spec(resolved.as_str(), credentials)
            .map_err(|err| self.explain_unknown_provider(err, &resolved))?;
        self.apply_provider_context(provider.as_mut(), profile);
        Ok(provider)
    }

    /// Overrides the user-configured provider retry policy (0.22+).
    pub fn with_retry_policy(mut self, policy: crate::provider::RetryPolicy) -> Self {
        self.retry_policy = Some(policy);
        self
    }

    fn apply_provider_context(&self, provider: &mut dyn ProviderTrait, profile: Option<&str>) {
        provider.set_retry_policy(
            self.retry_policy
                .or_else(|| {
                    self.global_config
                        .as_ref()
                        .and_then(|config| config.defaults.retry)
                })
                .unwrap_or_default(),
        );
        provider.with_base_dir(&self.config_dir);
        provider.set_reason(self.reason.clone());
        provider.set_requested_authorization_duration(self.requested_authorization_duration);
        provider.set_caller(self.caller.clone());
        provider.set_project(&self.config.project.name);
        // Context a native address cannot carry: a `ref` names coordinates only,
        // so a provider whose store is partitioned by something outside them
        // (Infisical's environment) reads the operation's profile here. It is
        // the profile the caller already resolved, so a provider and the
        // addresses handed to it never disagree about which profile is running.
        // `None` is for a credential source, which is profile-independent by
        // contract. Naming stays with the address; this never reaches
        // `uri`/`storage_identity`.
        if let Some(profile) = profile {
            provider.set_profile(profile);
        }
    }

    /// Both login and run must pin the destination of every credential before
    /// prompting, reading a store, or using the issuer's ambient identity.
    fn authorize_issuer<'a>(
        &self,
        alias: &str,
        uri: &str,
        mut targets: impl Iterator<Item = &'a str>,
    ) -> Result<(
        &crate::config::IssuancePolicy,
        HashMap<String, BootstrapSource>,
    )> {
        let denied = || {
            SecretSpecError::ProviderOperationFailed(
                "issuer authorization denied: check the alias in [defaults.providers] \
                 and its permitted targets in the user-global [issuance] table"
                    .into(),
            )
        };
        let global = self.global_config.as_ref().ok_or_else(denied)?;
        let policy = global.issuance.get(alias).ok_or_else(denied)?;
        let aliases = global.defaults.providers.as_ref().ok_or_else(denied)?;
        let pinned = aliases.get(alias).ok_or_else(denied)?;
        let effective = self.lookup_provider_alias_entry(alias).ok_or_else(denied)?;
        if pinned.is_cached()
            || effective.is_cached()
            || pinned.uri != uri
            || pinned.credentials != effective.credentials
            || policy.targets.is_empty()
            || targets.any(|target| !policy.targets.contains(target))
        {
            return Err(denied());
        }
        let mut sources = HashMap::new();
        for (name, source) in sorted_credential_entries(&pinned.credentials) {
            let trusted = aliases.get(&source.provider);
            if self.lookup_provider_alias_entry(&source.provider) != trusted
                || self.is_issuer(&source.provider)
                || trusted.is_some_and(|alias| alias.is_cached() || !alias.credentials.is_empty())
            {
                return Err(denied());
            }
            let uri = trusted.map_or(source.provider.as_str(), |alias| &alias.uri);
            let address = source.address(self.project_name(), name);
            sources.insert(name.clone(), BootstrapSource::plan(uri, address)?);
        }
        Ok((policy, sources))
    }

    /// Check all aliases before the first read, even when a later one is denied.
    fn authorize_issuances<'a>(
        &self,
        plan: &'a ResolutionPlan,
    ) -> Result<Vec<AuthorizedIssuance<'a, '_>>> {
        let mut authorized = Vec::new();
        for (alias, group) in plan.issuances() {
            let (policy, sources) =
                self.authorize_issuer(alias, group.uri, group.targets.keys().copied())?;
            authorized.push(AuthorizedIssuance {
                alias,
                group,
                policy,
                sources,
            });
        }
        Ok(authorized)
    }

    /// Resolves the credentials declared by a built-in provider alias, fetching
    /// each semantic `(name, source)` entry from its source provider.
    ///
    /// `profile` scopes the convention path a bare-string source reads from.
    /// Returns an empty map for a spec that is not an alias, or an alias with
    /// no credentials. A declared credential that cannot be found is a
    /// hard error naming exactly how to fix it. Sources pass
    /// [`Self::validate_credential_sources`] and are built without credentials, so a
    /// chain is at most one hop and cannot recurse. Each source read is audited
    /// with a `credential` marker, so the audit trail explains why the source
    /// store was touched during an operation on the target provider.
    pub(crate) fn resolve_provider_credentials(
        &self,
        spec: &str,
        profile: &str,
    ) -> Result<ProviderCredentials> {
        // Issuers must go through the authorized, environment-tracking reader.
        self.ensure_provider_use_allowed(spec, true)?;
        // Reuse a store when several credentials come from the same provider.
        let mut sources: HashMap<String, Box<dyn ProviderTrait>> = HashMap::new();
        self.read_configured_credentials(spec, profile, |_, source, address| {
            let provider = match sources.entry(source.provider.clone()) {
                std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::hash_map::Entry::Vacant(entry) => {
                    entry.insert(self.build_source_provider(&source.provider)?)
                }
            };
            let fetched = provider.get(address);
            Ok((provider.uri(), fetched))
        })
    }

    fn read_configured_credentials(
        &self,
        spec: &str,
        profile: &str,
        mut read: impl FnMut(
            &str,
            &CredentialSource,
            Address<'_>,
        ) -> Result<(String, Result<Option<SecretBytes>>)>,
    ) -> Result<ProviderCredentials> {
        let mut credentials = ProviderCredentials::new();
        let Some(declared) = self
            .lookup_provider_alias_entry(spec)
            .and_then(ProviderAlias::credentials)
            .filter(|credentials| !credentials.is_empty())
        else {
            return Ok(credentials);
        };
        self.validate_credential_sources(spec)?;

        let project = self.config.project.name.clone();

        for (name, source) in sorted_credential_entries(declared) {
            let (source_uri, fetched) = read(name, source, source.address(&project, name))?;
            // An empty credential cannot authenticate and, if kept, would
            // shadow the provider's environment fallback, so reject it here
            // where every provider's credentials are assembled.
            let fetched = fetched.and_then(|value| match value {
                Some(value) if value.expose_secret().is_empty() => Err(credential_empty_error(
                    name,
                    spec,
                    &source.location(&project, name),
                )),
                value => Ok(value),
            });
            // Audit the source read (design: every secret access is recorded).
            // The key is the semantic credential name and the event carries a
            // `credential` marker plus the source provider's credential-free
            // `uri()`, so the trail explains why this store was touched.
            let (outcome, error_kind) = match &fetched {
                Ok(Some(_)) => (AuditOutcome::Found, None),
                Ok(None) => (AuditOutcome::Missing, None),
                Err(e) => (AuditOutcome::Error, Some(e.kind())),
            };
            self.record(
                AuditAction::Get,
                profile,
                outcome,
                AuditFields {
                    key: Some(name),
                    command: Some("credential"),
                    provider_uri: Some(source_uri),
                    reference: source.reference.as_ref(),
                    error_kind,
                    ..Default::default()
                },
            );
            match fetched? {
                Some(value) => {
                    credentials.insert(name.clone(), value);
                }
                None => {
                    return Err(credential_missing_error(
                        name,
                        spec,
                        &source.location(&project, name),
                    ));
                }
            }
        }

        Ok(credentials)
    }

    /// The credentials a provider alias declares, sorted by semantic name
    /// name, for the `config provider login` flow. Validates every source before
    /// returning any credentials. Errors if the alias is not defined; returns
    /// an empty list for an alias with no `credentials`.
    #[cfg(any(feature = "cli", test))]
    pub(crate) fn declared_provider_credentials(
        &self,
        alias: &str,
    ) -> Result<Vec<(String, CredentialSource)>> {
        // Validate the complete map before returning any entry. The login CLI
        // prompts and writes only after this method succeeds, so a later-sorted
        // invalid source cannot leave earlier credentials partially stored.
        self.validate_credential_sources(alias)?;
        let entry = self
            .lookup_provider_alias_entry(alias)
            .ok_or_else(|| SecretSpecError::ProviderNotFound(alias.to_string()))?;
        if self.is_issuer(alias) {
            // Login provisions the alias without requesting any particular role.
            let (_, sources) = self.authorize_issuer(alias, &entry.uri, std::iter::empty())?;
            for (name, source) in sorted_credential_entries(&entry.credentials) {
                sources[name].check_writable(source.address(self.project_name(), name))?;
            }
        }
        Ok(entry
            .credentials()
            .map(sorted_credential_entries)
            .unwrap_or_default()
            .into_iter()
            .map(|(name, source)| (name.clone(), source.clone()))
            .collect())
    }

    /// Initializes an external provider with a caller-supplied credential
    /// broker. Used by `config provider login` to discover URI-specific
    /// requirements and store answers without a per-alias credentials table.
    #[cfg(any(feature = "cli", test))]
    pub(crate) fn initialize_external_provider_with_broker(
        &self,
        spec: &str,
        broker: Arc<dyn crate::provider::external::ProviderCredentialBroker>,
    ) -> Result<()> {
        self.ensure_provider_use_allowed(spec, false)?;
        let resolved = self.resolve_provider_spec(spec.to_string());
        let url = crate::provider::provider_url_from_spec(&resolved)?;
        let endpoint = crate::provider::external::discover(url.scheme())?
            .ok_or_else(|| SecretSpecError::ProviderNotFound(url.scheme().to_string()))?;
        let mut provider = crate::provider::external::ExternalProvider::from_url(endpoint, &url);
        provider.with_credential_broker(broker);
        provider.with_base_dir(&self.config_dir);
        provider.set_reason(self.reason.clone());
        provider.set_requested_authorization_duration(self.requested_authorization_duration);
        provider.set_caller(self.caller.clone());
        provider.set_project(&self.config.project.name);
        provider.set_profile(&self.resolve_profile_name(None));
        provider.initialize()
    }

    /// Stores one provider credential at its source provider — the exact
    /// location [`Self::resolve_provider_credentials`] later reads it from (a `ref`
    /// or the profile-independent convention path for the active project). Errors
    /// if the source provider is read-only. Returns a human-readable description
    /// of where it was stored.
    ///
    /// Like every other write path, the write is gated by the `require_reason`
    /// policy and audited (with a `credential` marker). A successful store also
    /// clears the credential memo, so a credential rotated through this instance
    /// is re-read instead of resolving to the stale cached value.
    #[cfg(any(feature = "cli", test))]
    pub(crate) fn store_provider_credential(
        &self,
        source: &CredentialSource,
        name: &str,
        value: &SecretBytes,
    ) -> Result<String> {
        self.ensure_reason_for(AuditAction::Set, Some(name))?;
        // The store location is profile-independent (see `PROVIDER_CREDENTIAL_SCOPE`);
        // the session profile attributes the audit event, and is the session
        // context handed to the provider.
        let profile = self.resolve_profile_name(None);
        let provider = self.build_source_provider(&source.provider)?;
        let project = self.config.project.name.clone();
        let address = source.address(&project, name);
        let result = provider
            .check_writable(address)
            .and_then(|()| provider.set(address, value));
        self.audit_write_result(
            &result,
            name,
            &profile,
            Some(provider.uri()),
            source.reference.as_ref(),
            Some("credential"),
        );
        result?;
        // The stored credential replaces whatever an earlier resolution
        // memoized; drop the memo so the next build re-reads it.
        self.provider_credentials_cache.clear();
        Ok(source.location(&project, name))
    }

    /// Stores one dynamically requested external-provider credential in the
    /// provider-private keyring namespace and records the write like an
    /// explicitly mapped credential source (0.21+).
    #[cfg(any(feature = "cli", test))]
    pub(crate) fn store_external_provider_credential(
        &self,
        principal: &crate::provider::external::ProviderCredentialPrincipal,
        scope: &str,
        name: &str,
        value: &SecretBytes,
    ) -> Result<String> {
        self.ensure_reason_for(AuditAction::Set, Some(name))?;
        let result =
            crate::provider::external::store_brokered_credential(principal, scope, name, value);
        let address =
            crate::provider::external::brokered_credential_address(principal, scope, name);
        let (outcome, error_kind) = match &result {
            Ok(_) => (AuditOutcome::Written, None),
            Err(error) => (AuditOutcome::Error, Some(error.kind())),
        };
        let profile = self.resolve_profile_name(None);
        self.record(
            AuditAction::Set,
            &profile,
            outcome,
            AuditFields {
                key: Some(name),
                command: Some("credential"),
                provider_uri: Some("keyring://".into()),
                reference: Some(&address),
                error_kind,
                ..Default::default()
            },
        );
        result
    }

    /// Validates a spec's `credentials` (pure map lookups, no I/O): every name
    /// must be accepted by the target provider, every source must resolve to a
    /// known provider, and no source may itself declare credentials. Credential
    /// chains are limited to one hop, which also makes cycles impossible.
    /// Run at plan time to fail fast on a routed primary or override, and again
    /// by [`Self::resolve_provider_credentials`], so every construction path —
    /// fallback links and the default provider included — enforces the same
    /// invariants instead of silently dropping a chained source's credentials.
    pub(crate) fn validate_credential_sources(&self, spec: &str) -> Result<()> {
        let Some(alias) = self.lookup_provider_alias_entry(spec) else {
            return Ok(());
        };
        let Some(credentials) = alias.credentials() else {
            return Ok(());
        };
        let resolved_target = self.resolve_provider_spec(spec.to_string());
        if self.is_issuer(spec)
            && crate::provider::acquisition::registration(&resolved_target).is_none()
        {
            return Err(SecretSpecError::ProviderOperationFailed(
                "a user-global issuer alias cannot be redirected to storage".into(),
            ));
        }
        let supported = crate::provider::credential_names_for_spec(&resolved_target)?;
        let dynamic = crate::provider::spec_uses_dynamic_credentials(&resolved_target)?;
        let provider_name = crate::provider::provider_display_name_for_spec(&resolved_target);
        for (name, source) in sorted_credential_entries(credentials) {
            if dynamic {
                validate_provider_credential_name(name)?;
            } else if !supported.iter().any(|supported| supported == name) {
                let supported_display = if supported.is_empty() {
                    "none".to_string()
                } else {
                    supported.join(", ")
                };
                return Err(SecretSpecError::ProviderOperationFailed(format!(
                    "credential '{name}' is not supported by provider '{provider_name}' \
                     for alias '{spec}' (supported credentials: {supported_display})"
                )));
            }
            // Compose the underlying error into the message instead of
            // replacing it: it carries the corrective guidance (the
            // `1password` -> `onepassword` hint, the defined-aliases listing)
            // that the other resolution paths give for the same mistakes.
            let context = |err: SecretSpecError| {
                SecretSpecError::ProviderOperationFailed(format!(
                    "credential source for '{name}' in provider alias '{spec}': {err}"
                ))
            };
            let resolved = self
                .resolve_one_provider(&source.provider)
                .map_err(context)?;
            // `resolve_one_provider` passes URI-form specs through untouched,
            // so gate the resolved spec's scheme against the registry here:
            // a typo'd scheme should fail at plan time, not surface later as
            // a construction failure a fallback chain downgrades to a warning.
            if crate::provider::acquisition::registration(&resolved).is_some() {
                return Err(SecretSpecError::ProviderOperationFailed(
                    "a dynamic issuer cannot supply bootstrap credentials".into(),
                ));
            }
            let known = crate::provider::spec_names_known_provider(&resolved).map_err(context)?;
            if !known {
                return Err(SecretSpecError::ProviderOperationFailed(format!(
                    "credential source for '{name}' in provider alias '{spec}' names an unknown \
                     provider '{}'",
                    crate::audit::redact_uri_strict(&source.provider)
                )));
            }
            if let Some(source_alias) = self.lookup_provider_alias_entry(&source.provider)
                && source_alias
                    .credentials()
                    .is_some_and(|credentials| !credentials.is_empty())
            {
                return Err(SecretSpecError::ProviderOperationFailed(format!(
                    "provider alias '{}' cannot be a credential source for '{spec}' because it \
                     declares its own credentials; credential chains are limited to one hop",
                    source.provider
                )));
            }
        }
        Ok(())
    }

    /// Enriches a provider-construction failure: when a bare token (no scheme
    /// separator) matched neither a built-in provider nor a known alias, the
    /// raw "provider not found" error is unhelpful. List the defined aliases so a
    /// mistyped alias points the user at the right names, matching the guidance
    /// [`Self::resolve_one_provider`] gives for per-secret provider chains.
    fn explain_unknown_provider(&self, err: SecretSpecError, spec: &str) -> SecretSpecError {
        match err {
            SecretSpecError::ProviderNotFound(_) if !spec.contains(':') => {
                let known = self.known_provider_aliases();
                if known.is_empty() {
                    return err;
                }
                SecretSpecError::ProviderNotFound(format!(
                    "{} (not a known provider or alias; available aliases: {})",
                    spec,
                    known.join(", ")
                ))
            }
            _ => err,
        }
    }

    /// Records one audit event with the given variable fields, if auditing is
    /// enabled (a no-op otherwise). Session-constant fields — project, caller,
    /// session reason, and whether auditing is on — are filled here so call sites
    /// specify only what varies. Single-secret (`get`/`set`/`delete`) and bulk
    /// (`check`/`run`/`import`) events go through this one method.
    fn record(
        &self,
        action: AuditAction,
        profile: &str,
        outcome: AuditOutcome,
        fields: AuditFields<'_>,
    ) {
        if let Some(logger) = &self.audit {
            #[cfg(feature = "cli")]
            let ipc_purpose = IPC_AUDIT_PURPOSE.with(|slot| slot.borrow().clone());
            #[cfg(feature = "cli")]
            let purpose = ipc_purpose.as_ref().map(|purpose| AuditPurpose {
                consumer: &purpose.consumer,
                operation: &purpose.operation,
                host: purpose.host.as_deref(),
                path: purpose.path.as_deref(),
            });
            #[cfg(not(feature = "cli"))]
            let purpose: Option<AuditPurpose<'_>> = None;
            // Scopes affect only these bulk resolution surfaces. `get`, `set`,
            // and `import` deliberately ignore an ambient scope, so attaching it
            // to those events would falsely imply that it constrained the action.
            let scope = match action {
                AuditAction::Check | AuditAction::Run | AuditAction::Export => {
                    self.resolve_scope_name(None)
                }
                AuditAction::Get
                | AuditAction::Set
                | AuditAction::Delete
                | AuditAction::Import
                | AuditAction::CacheClear
                | AuditAction::CacheRefresh => None,
            };
            logger.record(
                action,
                AuditContext {
                    project: &self.config.project.name,
                    profile,
                    scope: scope.as_deref(),
                    key: fields.key,
                    keys: fields.keys,
                    command: fields.command,
                    provider_uri: fields.provider_uri,
                    reference: fields.reference.map(NativeAddress::render),
                    outcome,
                    error_kind: fields.error_kind,
                    interaction: fields.interaction,
                    reason: self.reason.as_deref(),
                    caller: self.caller.as_ref(),
                    purpose,
                },
            );
        }
    }

    /// Audits the result of a single secret or provider-credential write: a
    /// `Written` event on success, an `Error` event (tagged with
    /// the error kind) on failure. Centralizes the write-audit so every write
    /// path records the same way and a new one cannot accidentally diverge or
    /// skip auditing. `command` marks a special-purpose credential store;
    /// `None` denotes a plain secret write.
    fn audit_write_result(
        &self,
        result: &Result<()>,
        key: &str,
        profile: &str,
        provider_uri: Option<String>,
        reference: Option<&NativeAddress>,
        command: Option<&str>,
    ) {
        let (outcome, error_kind, interaction) = match result {
            Ok(()) => (AuditOutcome::Written, None, None),
            Err(e) => (AuditOutcome::Error, Some(e.kind()), e.interaction()),
        };
        self.record(
            AuditAction::Set,
            profile,
            outcome,
            AuditFields {
                key: Some(key),
                command,
                provider_uri,
                reference,
                error_kind,
                interaction,
                ..Default::default()
            },
        );
    }

    /// Audits one durable provider deletion. `Ok(false)` is a successful,
    /// idempotent no-op and is recorded as `Missing`; cache invalidation has its
    /// own `CacheClear` events and is never conflated with this operation.
    fn audit_delete_result(
        &self,
        result: &Result<bool>,
        key: &str,
        profile: &str,
        provider_uri: Option<String>,
        reference: Option<&NativeAddress>,
    ) {
        let (outcome, error_kind, interaction) = match result {
            Ok(true) => (AuditOutcome::Deleted, None, None),
            Ok(false) => (AuditOutcome::Missing, None, None),
            Err(error) => (AuditOutcome::Error, Some(error.kind()), error.interaction()),
        };
        self.record(
            AuditAction::Delete,
            profile,
            outcome,
            AuditFields {
                key: Some(key),
                provider_uri,
                reference,
                error_kind,
                interaction,
                ..Default::default()
            },
        );
    }

    /// Records a failed single-secret operation (`get`/`set`/`delete`) as an `Error`
    /// event attributed to `key` — and to a provider and native `ref`
    /// coordinates, when they were determined before the failure. The one shape
    /// every `get`/`set` failure path records, so the paths cannot drift on
    /// which fields a failure carries.
    fn record_key_error(
        &self,
        action: AuditAction,
        profile: &str,
        key: &str,
        provider_uri: Option<String>,
        reference: Option<&NativeAddress>,
        err: &SecretSpecError,
    ) {
        self.record(
            action,
            profile,
            AuditOutcome::Error,
            AuditFields {
                key: Some(key),
                provider_uri,
                reference,
                error_kind: Some(err.kind()),
                interaction: err.interaction(),
                ..Default::default()
            },
        );
    }

    /// Enforces the `require_reason` policy and, when it denies access, records the
    /// blocked attempt as an `Error` event before returning, so a policy denial
    /// still leaves an audit trace. `action`/`key` describe the attempted
    /// operation. Used at every public secret-accessing entry point.
    fn ensure_reason_for(&self, action: AuditAction, key: Option<&str>) -> Result<()> {
        if let Err(e) = self.ensure_reason() {
            let profile = self.resolve_profile_name(None);
            self.record(
                action,
                &profile,
                AuditOutcome::Error,
                AuditFields {
                    key,
                    error_kind: Some(e.kind()),
                    ..Default::default()
                },
            );
            return Err(e);
        }
        Ok(())
    }

    /// Decode a stored representation as strict ASCII base64/base64url/hex.
    /// Exactly one trailing LF or CRLF is ignored to accommodate a value
    /// captured from command output or a file; every other non-alphabet byte
    /// remains a hard error.
    fn decode_stored_value(
        encoding: SecretEncoding,
        diagnostic_name: &str,
        value: &SecretBytes,
    ) -> Result<SecretBytes> {
        let stored = value.expose_secret();
        let encoded = stored
            .strip_suffix(b"\r\n")
            .or_else(|| stored.strip_suffix(b"\n"))
            .unwrap_or(stored);

        fn decode_base(
            encoded: &[u8],
            padded: &Encoding,
            unpadded: &Encoding,
        ) -> std::result::Result<Vec<u8>, String> {
            if encoded.contains(&b'=') {
                padded.decode(encoded).map_err(|error| error.to_string())
            } else {
                padded
                    .decode(encoded)
                    .or_else(|_| unpadded.decode(encoded))
                    .map_err(|error| error.to_string())
            }
        }

        let decoded = match encoding {
            SecretEncoding::Base64 => decode_base(encoded, &BASE64, &BASE64_NOPAD),
            SecretEncoding::Base64Url => decode_base(encoded, &BASE64URL, &BASE64URL_NOPAD),
            SecretEncoding::Hex => HEXLOWER_PERMISSIVE
                .decode(encoded)
                .map_err(|error| error.to_string()),
        }
        .map_err(|reason| SecretSpecError::DecodeFailed {
            name: diagnostic_name.to_string(),
            encoding: encoding.as_str(),
            reason,
        })?;

        Ok(SecretBytes::from_vec(decoded))
    }

    /// Encode logical bytes into the canonical stored representation.
    fn encode_logical_value(encoding: SecretEncoding, value: &SecretBytes) -> SecretBytes {
        Self::encode_logical_bytes(encoding, value.expose_secret())
    }

    fn encode_logical_bytes(encoding: SecretEncoding, bytes: &[u8]) -> SecretBytes {
        let encoded = match encoding {
            SecretEncoding::Base64 => BASE64.encode(bytes),
            SecretEncoding::Base64Url => BASE64URL_NOPAD.encode(bytes),
            SecretEncoding::Hex => HEXLOWER.encode(bytes),
        };
        SecretBytes::from_utf8(encoded)
    }

    /// Return an encoded copy only when this secret declares an encoding. The
    /// caller can otherwise pass the original value through without cloning it.
    fn encoded_for_storage(planned: &PlannedSecret, value: &SecretBytes) -> Option<SecretBytes> {
        planned
            .encoding()
            .map(|encoding| Self::encode_logical_value(encoding, value))
    }

    /// Convert operator input into the provider representation. Binary typed
    /// values are entered in their encoded form, so decode them before
    /// validating and re-encoding canonically. Text values are logical input
    /// and only need their configured storage encoding applied.
    fn prompted_value_for_storage(
        planned: &PlannedSecret,
        diagnostic_name: &str,
        value: &SecretBytes,
    ) -> Result<Option<SecretBytes>> {
        if !planned.is_typed_stored() {
            return Ok(Self::encoded_for_storage(planned, value));
        }

        let encoding = planned
            .encoding()
            .expect("binary stored types always carry an encoding");
        let bytes = Self::decode_stored_value(encoding, diagnostic_name, value)?;
        if planned.credential("password").is_none() {
            crate::x509_identity::validate(bytes.expose_secret(), diagnostic_name)?;
        }
        Ok(Some(Self::encode_logical_bytes(
            encoding,
            bytes.expose_secret(),
        )))
    }

    /// Validate a stored value before import copies it into another provider.
    /// Import moves the stored representation verbatim, so an invalid encoded
    /// source must fail before any target write (and especially before source
    /// cleanup). Logical bytes need not be UTF-8: text constraints belong to
    /// consumers, independently of whether the declaration uses `as_path`.
    fn validate_import_value(
        planned: &PlannedSecret,
        diagnostic_name: &str,
        value: &SecretBytes,
    ) -> Result<()> {
        let Some(encoding) = planned.encoding() else {
            return Ok(());
        };
        let decoded = Self::decode_stored_value(encoding, diagnostic_name, value)?;
        if planned.is_typed_stored() {
            // Import copies stored bytes without resolving the profile, so an
            // archive that a bound credential unlocks can only be checked for
            // its encoding here; an unprotected one is validated in full.
            if planned.credential("password").is_none() {
                crate::x509_identity::validate(decoded.expose_secret(), diagnostic_name)?;
            }
            return Ok(());
        }
        {}
        Ok(())
    }

    /// Select one logical value from a structured stored representation.
    /// Diagnostics deliberately include only the secret name, format, pointer,
    /// and parser location — never the stored document or selected value.
    pub(crate) fn extract_stored_value(
        extract: &SecretExtract,
        diagnostic_name: &str,
        value: &str,
    ) -> Result<SecretBytes> {
        let failed = |reason: String| SecretSpecError::DecodeFailed {
            name: diagnostic_name.to_string(),
            encoding: extract.format.as_str(),
            reason,
        };
        match extract.format {
            ExtractFormat::Json => {
                let document: serde_json::Value = serde_json::from_str(value)
                    .map_err(|error| failed(format!("stored value is not valid JSON: {error}")))?;
                let selected = document.pointer(&extract.pointer).ok_or_else(|| {
                    failed(format!(
                        "JSON Pointer '{}' did not match the stored document",
                        extract.pointer
                    ))
                })?;
                // Rendering is shared with the awssm and scaleway providers.
                // A null renders as "null" here: this caller was asked for one
                // pointer and reports what the document holds, unlike a
                // provider `field`, where a null means "not set" and the chain
                // continues. See crate::json_field.
                Ok(SecretBytes::from_utf8(
                    crate::json_field::render(selected).expose_secret(),
                ))
            }
            // The pointer grammar and the lookup that follows it live together
            // in crate::ini_field, next to the validation that rejects every
            // other shape at config time.
            ExtractFormat::Ini => crate::ini_field::select(value, &extract.pointer)
                .map(SecretBytes::from_utf8)
                .map_err(failed),
        }
    }

    /// Decode and extract a stored representation independently of its exposure
    /// shape, then either return bytes or materialize the bytes to an
    /// owner-only file. Extraction follows decoding and applies only across a
    /// storage boundary; defaults and generated values are already logical.
    fn prepare_resolved(
        &self,
        planned: &PlannedSecret,
        diagnostic_name: &str,
        value: SecretBytes,
        representation: ResolvedRepresentation,
        redactions: &mut Option<Vec<SecretBytes>>,
        storage: &crate::file_lease::FileStorage,
    ) -> Result<PreparedSecret> {
        let decoded = match (representation, planned.encoding()) {
            (ResolvedRepresentation::Stored, Some(encoding)) => {
                let value = Self::decode_stored_value(encoding, diagnostic_name, &value)?;
                Some((encoding, value))
            }
            _ => None,
        };

        let extracted = match (representation, planned.extract()) {
            (ResolvedRepresentation::Stored, Some(extract)) => {
                let text = match &decoded {
                    Some((encoding, decoded)) => {
                        decoded.try_as_utf8().map_err(|error| {
                            SecretSpecError::DecodeFailed {
                                name: diagnostic_name.to_string(),
                                encoding: encoding.as_str(),
                                reason: format!(
                                    "decoded bytes are not valid UTF-8 and cannot be extracted as {} ({error})",
                                    extract.format.as_str()
                                ),
                            }
                        })?
                    }
                    None => value.try_as_utf8().map_err(|error| {
                        SecretSpecError::DecodeFailed {
                            name: diagnostic_name.to_string(),
                            encoding: extract.format.as_str(),
                            reason: format!(
                                "stored bytes are not valid UTF-8 and cannot be extracted as {} ({error})",
                                extract.format.as_str()
                            ),
                        }
                    })?,
                };
                Some(Self::extract_stored_value(extract, diagnostic_name, text)?)
            }
            _ => None,
        };

        if let Some(redactions) = redactions {
            let bytes = extracted
                .as_ref()
                .or_else(|| decoded.as_ref().map(|(_, value)| value))
                .unwrap_or(&value);
            if !bytes.expose_secret().is_empty() {
                redactions.push(bytes.clone());
            }
        }

        if planned.as_path() {
            let bytes = extracted
                .as_ref()
                .map(|value| value.expose_secret())
                .or_else(|| decoded.as_ref().map(|(_, decoded)| decoded.expose_secret()))
                .unwrap_or_else(|| value.expose_secret());
            let (owner, path) =
                self.materialize_secret_file(bytes, planned.config().file_suffix(), storage)?;
            Ok(PreparedSecret::File { owner, path })
        } else {
            Ok(PreparedSecret::Inline(
                extracted
                    .or_else(|| decoded.map(|(_, value)| value))
                    .unwrap_or(value),
            ))
        }
    }

    /// Inserts a resolved secret into the working set, applying its optional
    /// storage decoding and extraction when the value crossed a storage
    /// boundary, then transparently materializing an `as_path` value to a
    /// file whose lifetime is tied to `temp_files`. Shared by
    /// every resolution branch so stored-value transforms cannot drift.
    #[allow(clippy::too_many_arguments)]
    fn insert_resolved(
        &self,
        secrets: &mut HashMap<String, SecretBytes>,
        temp_files: &mut Vec<crate::file_lease::SecretFile>,
        storage: &crate::file_lease::FileStorage,
        redactions: &mut Option<Vec<SecretBytes>>,
        planned: &PlannedSecret,
        diagnostic_name: &str,
        value: SecretBytes,
        representation: ResolvedRepresentation,
    ) -> Result<()> {
        match self.prepare_resolved(
            planned,
            diagnostic_name,
            value,
            representation,
            redactions,
            storage,
        )? {
            PreparedSecret::Inline(value) => {
                secrets.insert(planned.name.clone(), value);
            }
            PreparedSecret::File { owner, path } => {
                if let Some(owner) = owner {
                    temp_files.push(owner);
                }
                secrets.insert(planned.name.clone(), SecretBytes::from_utf8(path));
            }
        }
        Ok(())
    }

    /// The manifest's project name, the first coordinate of every convention
    /// address.
    pub(crate) fn project_name(&self) -> &str {
        &self.config.project.name
    }

    /// Get a reference to the project configuration. Used by `secretspec
    /// codegen` (which needs the manifest, not a provider) and by tests.
    #[cfg(any(feature = "cli", test))]
    pub(crate) fn config(&self) -> &Config {
        &self.config
    }

    /// Get a reference to the global configuration (for testing)
    #[cfg(test)]
    pub(crate) fn global_config(&self) -> &Option<GlobalConfig> {
        &self.global_config
    }

    /// Attach an audit logger (for testing which events an operation emits).
    #[cfg(test)]
    pub(crate) fn set_audit_for_test(&mut self, logger: crate::audit::AuditLogger) {
        self.audit = Some(Arc::new(logger));
    }

    /// Override the `require_reason` policy (for testing the gate without going
    /// through `load`/`load_from`, which would build a real audit logger and write
    /// to the user's real audit log).
    #[cfg(test)]
    pub(crate) fn set_require_reason(&mut self, policy: RequireReason) {
        self.require_reason = policy;
    }

    /// Resolves the profile to use based on the provided value and configuration
    ///
    /// Profile resolution order:
    /// 1. Provided profile argument
    /// 2. Profile set via set_profile()
    /// 3. SECRETSPEC_PROFILE environment variable
    /// 4. Global configuration default profile
    /// 5. "default" profile
    ///
    /// # Arguments
    ///
    /// * `profile` - Optional profile name to use
    ///
    /// # Returns
    ///
    /// The resolved profile name
    pub(crate) fn resolve_profile_name(&self, profile: Option<&str>) -> String {
        profile
            .map(|p| p.to_string())
            .or_else(|| self.profile.clone())
            .or_else(|| {
                if self.ignore_ambient_profile {
                    return None;
                }
                env::var("SECRETSPEC_PROFILE")
                    .ok()
                    .as_deref()
                    .and_then(non_blank)
            })
            .or_else(|| {
                self.global_config
                    .as_ref()
                    .and_then(|gc| gc.defaults.profile.clone())
            })
            .unwrap_or_else(|| "default".to_string())
    }

    /// Resolves the active scope name, or `None` when resolution should cover the
    /// complete profile.
    ///
    /// Precedence mirrors [`Self::resolve_profile_name`] minus the global default:
    /// an explicit argument, then the builder value ([`Self::set_scope`]), then
    /// `SECRETSPEC_SCOPE`. There is deliberately **no** user-global default — an
    /// unset scope always means "the whole profile", so a machine-level default
    /// can never silently drop secrets a project expects to resolve.
    pub(crate) fn resolve_scope_name(&self, scope: Option<&str>) -> Option<String> {
        scope
            .map(str::to_string)
            .or_else(|| self.scope.clone())
            .or_else(|| {
                // Typed loaders opt out of the ambient fallback (see
                // `ignore_ambient_scope`); an explicit scope above still applies.
                if self.ignore_ambient_scope {
                    return None;
                }
                env::var("SECRETSPEC_SCOPE")
                    .ok()
                    .as_deref()
                    .and_then(non_blank)
            })
    }

    #[cfg(feature = "cli")]
    pub(crate) fn validate_ipc_selection(&self) -> Result<()> {
        let profile = self.resolve_profile_name(None);
        Surface::Scoped.names(self, &profile).map(|_| ())
    }

    /// The set of secret names the active scope admits, or `None` when no scope
    /// is active (meaning "no filtering — the whole profile participates").
    ///
    /// A scope's membership is profile-independent; the *effective* set is the
    /// intersection of this membership with the selected profile, which callers
    /// obtain by filtering the profile's names through the returned set.
    ///
    /// # Errors
    ///
    /// Returns [`SecretSpecError::InvalidScope`] when a scope is selected but not
    /// declared under `[scopes]` in `secretspec.toml`, listing the available
    /// scopes.
    fn active_scope_members(&self) -> Result<Option<HashSet<&str>>> {
        let Some(scope_name) = self.resolve_scope_name(None) else {
            return Ok(None);
        };
        let scope = self
            .config
            .scopes
            .as_ref()
            .and_then(|scopes| scopes.get(&scope_name))
            .ok_or_else(|| {
                let mut available: Vec<&str> = self
                    .config
                    .scopes
                    .iter()
                    .flat_map(|scopes| scopes.keys())
                    .map(String::as_str)
                    .collect();
                available.sort();
                let available = if available.is_empty() {
                    "none defined".to_string()
                } else {
                    available.join(", ")
                };
                SecretSpecError::InvalidScope(format!(
                    "'{}' is not defined in secretspec.toml. Available scopes: {}",
                    scope_name, available
                ))
            })?;
        Ok(Some(scope.secrets.iter().map(String::as_str).collect()))
    }

    /// The manifest-declared names an active scope does **not** admit. Empty
    /// when no scope is active.
    ///
    /// `run --scope` must actively remove these from the child's inherited
    /// environment. Injecting only the scoped subset is not enough on its own: a
    /// shell that already loaded the full profile (a devenv `secretspec run`, a
    /// prior `eval "$(secretspec export)"`) would otherwise pass the excluded
    /// values straight through to the child. This is secret minimization, not an
    /// authorization boundary — a child still holding provider credentials could
    /// resolve another scope itself.
    ///
    /// Membership, not the visible set (scope ∩ profile), decides this. A secret
    /// the scope lists is admitted even when the *selected* profile does not
    /// declare it: the scope said this consumer may hold it, and scopes are
    /// reusable across profiles that declare different subsets, so narrowing by
    /// profile here would unset a name the operator explicitly allowed. The
    /// same rule already governs an admitted secret that fails to resolve.
    /// Composed-secret dependencies the scope leaves out are not admitted, so
    /// they stay scrubbed: they are resolved to build a value, never exposed.
    fn scope_excluded_names(&self) -> Result<Vec<String>> {
        let Some(admitted) = self.active_scope_members()? else {
            return Ok(Vec::new());
        };
        // Scrub across *all* profiles, not only the selected one: a secret
        // declared under another profile can reach the child through the
        // inherited parent environment (a devenv shell, a prior `eval
        // "$(secretspec export)"`), and filtering only the selected profile
        // would let it leak.
        let mut excluded: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        for profile in self.manifest.profiles.values() {
            for name in profile.secrets.keys() {
                if !admitted.contains(name.as_str()) {
                    excluded.insert(name.clone());
                }
            }
        }
        Ok(excluded.into_iter().collect())
    }

    /// Returns the named profile or an `InvalidProfile` error listing the profiles
    /// defined in `secretspec.toml`.
    fn require_profile(&self, profile_name: &str) -> Result<&Profile> {
        self.config.profiles.get(profile_name).ok_or_else(|| {
            let mut available: Vec<&str> =
                self.config.profiles.keys().map(String::as_str).collect();
            available.sort();
            SecretSpecError::InvalidProfile(format!(
                "'{}' is not defined in secretspec.toml. Available profiles: {}",
                profile_name,
                available.join(", ")
            ))
        })
    }

    /// Validates that the profile exists and returns its effective secret names
    /// in sorted order — the union of the profile's own and the `default`
    /// profile's secrets, as the compiled manifest records them.
    ///
    /// # Arguments
    ///
    /// * `profile` - Optional profile name to resolve (if None, uses resolved profile name)
    ///
    /// # Errors
    ///
    /// Returns `InvalidProfile` when the named profile is not defined.
    pub(crate) fn resolve_profile_secret_names(
        &self,
        profile: Option<&str>,
    ) -> Result<Vec<String>> {
        let all = self.profile_secret_names_unscoped(profile)?;
        // An active scope narrows the profile to its membership intersection —
        // the single worklist that scopes every consumer at once, failing on an
        // unknown scope before any provider is touched.
        match self.active_scope_members()? {
            None => Ok(all),
            Some(members) => Ok(all
                .into_iter()
                .filter(|name| members.contains(name.as_str()))
                .collect()),
        }
    }

    /// Suggestions for mutations and named cache clears use the full profile:
    /// these operations have no scope, and an invalid ambient scope must not
    /// mask an undeclared name or skip the caller's audit record.
    fn secret_not_defined(&self, name: &str, profile: &str) -> Result<SecretSpecError> {
        Ok(SecretSpecError::SecretNotDefined {
            name: name.to_string(),
            profile: profile.to_string(),
            available: self.profile_secret_names_unscoped(Some(profile))?,
        })
    }

    /// Every secret name in `profile` (∪ `default`), sorted, with no scope
    /// filtering. `import` uses this directly so an ambient `SECRETSPEC_SCOPE`
    /// can't narrow a command that has no `--scope`.
    pub(crate) fn profile_secret_names_unscoped(
        &self,
        profile: Option<&str>,
    ) -> Result<Vec<String>> {
        let profile_name = profile
            .map(str::to_string)
            .unwrap_or_else(|| self.resolve_profile_name(None));
        self.require_profile(&profile_name)?;
        let compiled = self
            .manifest
            .profile(&profile_name)
            .expect("raw and compiled profile sets stay identical");
        // `CompiledProfile.secrets` is a sorted `BTreeMap`.
        Ok(compiled.secrets.keys().cloned().collect())
    }

    /// Expands the *visible* set (the scope ∩ profile output) to the set
    /// resolution must **access**: `visible` plus the transitive composed-secret
    /// dependency closure. An in-scope composed secret (e.g. `DATABASE_URL`) may
    /// reference secrets the scope leaves out (`DB_USER`, `DB_PASSWORD`); those
    /// must be fetched to render the composition, but they are dropped from the
    /// output afterwards so the scope never exposes them. Names not reachable
    /// from `visible` are never planned, so no provider is contacted for them.
    ///
    /// Sorted for a deterministic plan. Used only when a scope is active; with no
    /// scope the closure equals the whole profile and this is not called.
    fn accessed_names(&self, profile_name: &str, visible: &[String]) -> Vec<String> {
        fn visit(
            name: &str,
            profile: &crate::compiled_spec::CompiledProfile,
            acc: &mut HashSet<String>,
        ) {
            if !acc.insert(name.to_string()) {
                return;
            }
            if let Some(secret) = profile.secrets.get(name) {
                for dependency in secret.dependencies() {
                    visit(dependency, profile, acc);
                }
            }
        }

        let Some(profile) = self.manifest.profile(profile_name) else {
            return visible.to_vec();
        };
        let mut acc = HashSet::new();
        for name in visible {
            visit(name, profile, &mut acc);
        }
        let mut names: Vec<String> = acc.into_iter().collect();
        names.sort();
        names
    }

    /// Returns the effective configuration for a specific secret, or `None` if
    /// the profile does not carry it. The field-level merge with the `default`
    /// profile and `[defaults]` already happened once during manifest
    /// compilation ([`crate::config::Secret::resolved`]); this only reads it.
    ///
    /// # Arguments
    ///
    /// * `name` - The name of the secret
    /// * `profile` - Optional profile to search in (if None, uses resolved profile)
    pub(crate) fn resolve_secret_config(
        &self,
        name: &str,
        profile: Option<&str>,
    ) -> Option<crate::config::Secret> {
        let profile_name = self.resolve_profile_name(profile);
        self.manifest
            .profile(&profile_name)
            .and_then(|profile| profile.secrets.get(name))
            .map(|secret| secret.config.clone())
    }

    /// The effective (field-level merged) secrets of `profile_name` in
    /// name-sorted order, read directly off the compiled manifest. This is the
    /// view `check`/`run` list, matching what resolution acts on.
    ///
    /// Backs the `check` display, which runs only after resolution has already
    /// validated the active scope, so an unknown scope cannot reach here in
    /// practice. The error is propagated rather than discarded anyway: swallowing
    /// it would silently display the *whole* profile under a scope, which is the
    /// one thing this filter exists to prevent. The displayed set stays identical
    /// to the resolved set.
    fn effective_secrets(
        &self,
        profile_name: &str,
    ) -> Result<Vec<(String, crate::config::Secret)>> {
        let members = self.active_scope_members()?;
        Ok(self
            .manifest
            .profile(profile_name)
            .into_iter()
            .flat_map(|profile| &profile.secrets)
            .filter(|(name, _)| members.as_ref().is_none_or(|m| m.contains(name.as_str())))
            .map(|(name, secret)| (name.clone(), secret.config.clone()))
            .collect())
    }

    /// Provider-alias maps in lookup order: project `secretspec.toml` first,
    /// then user-global config. Project entries win on conflict so teams can
    /// pin shareable mappings in version control while still allowing per-user
    /// overrides via the global config.
    fn provider_alias_sources(&self) -> impl Iterator<Item = &HashMap<String, ProviderAlias>> {
        self.config.providers.iter().chain(
            self.global_config
                .as_ref()
                .and_then(|gc| gc.defaults.providers.as_ref()),
        )
    }

    /// Resolves a provider alias to its full entry (URI plus any provider
    /// credentials), walking [`Self::provider_alias_sources`] in order. Project
    /// entries win over user-global ones.
    pub(crate) fn lookup_provider_alias_entry(&self, alias: &str) -> Option<&ProviderAlias> {
        self.provider_alias_sources().find_map(|m| m.get(alias))
    }

    /// Resolves a single provider alias to its URI, walking
    /// [`Self::provider_alias_sources`] in order.
    fn lookup_provider_alias(&self, alias: &str) -> Option<String> {
        self.lookup_provider_alias_entry(alias)
            // An inline cached alias still names one leaf URI. Route planning
            // sees its cache policy first; provider construction resolves the
            // same alias to this URI so its credentials remain available.
            .and_then(|alias| alias.authoritative_uri())
            .map(str::to_string)
    }

    /// The cached route `spec` names, if it names one at all.
    ///
    /// A cached alias is a complete route rather than a store, so the paths that
    /// build or display a single provider all have to recognize one; asking here
    /// keeps that one question in one place.
    pub(crate) fn cached_alias(&self, spec: &str) -> Option<&ProviderAlias> {
        self.lookup_provider_alias_entry(spec)
            .filter(|alias| alias.is_cached())
    }

    pub(crate) fn is_issuer(&self, spec: &str) -> bool {
        // A user-global grant reserves its alias even if the project tries to
        // change its scheme, use it for storage, or redirect it through a cache.
        if self
            .global_config
            .as_ref()
            .is_some_and(|global| global.issuance.contains_key(spec))
        {
            return true;
        }
        if crate::provider::acquisition::ISSUERS.is_empty() {
            return false;
        }
        if self
            .global_config
            .as_ref()
            .and_then(|global| global.defaults.providers.as_ref())
            .and_then(|aliases| aliases.get(spec))
            .is_some_and(|alias| crate::provider::acquisition::registration(&alias.uri).is_some())
        {
            return true;
        }
        let uri = self
            .lookup_provider_alias_entry(spec)
            .and_then(ProviderAlias::authoritative_uri)
            .unwrap_or(spec);
        crate::provider::acquisition::registration(uri).is_some()
    }

    pub(crate) fn resolve_provider_spec(&self, spec: String) -> String {
        self.lookup_provider_alias(&spec).unwrap_or(spec)
    }

    /// Returns the union of alias names known across all sources, sorted.
    fn known_provider_aliases(&self) -> Vec<String> {
        let mut names: Vec<String> = self
            .provider_alias_sources()
            .flat_map(|m| m.keys().cloned())
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        names.sort();
        names
    }

    /// Resolves a single provider spec to its URI. A defined alias is expanded
    /// via [`Self::lookup_provider_alias`]. A spec that is already a URI
    /// (contains `://`) passes through unchanged, so a chain can point at a
    /// store inline — `providers = ["onepassword://Production"]` — without
    /// declaring an alias for it; a `scheme://` string is never an alias key,
    /// so the two forms cannot collide. A non-alias spec that names a
    /// registered provider (a bare name like `keyring`, or `scheme:path`
    /// shorthand like `dotenv:.env.production`) also passes through, so the
    /// chain and the resolved override accept exactly the specs `--provider`
    /// and the default provider accept; `build_provider` constructs it later.
    /// Only a token that names neither an alias nor a provider errors — with
    /// the corrective "use `onepassword` instead" message when it is the
    /// common `1password` misspelling.
    ///
    /// Used both to resolve a chain's primary up front and to resolve each
    /// fallback entry lazily, in order, as a read actually reaches it.
    pub(crate) fn resolve_one_provider(&self, spec: &str) -> Result<String> {
        if spec.contains("://") {
            return Ok(spec.to_string());
        }
        if self.cached_alias(spec).is_some() {
            return Err(SecretSpecError::ProviderOperationFailed(format!(
                "cached provider alias '{spec}' is a complete route and cannot be used where a \
                 leaf provider is required"
            )));
        }
        if let Some(uri) = self.lookup_provider_alias(spec) {
            return Ok(uri);
        }
        if crate::provider::spec_names_known_provider(spec)? {
            return Ok(spec.to_string());
        }
        let known = self.known_provider_aliases();
        let msg = if known.is_empty() {
            format!(
                "Provider alias '{}' is not defined. Declare it in [providers] in secretspec.toml or in the global config.",
                spec
            )
        } else {
            format!(
                "Provider alias '{}' is not defined. Available aliases: {}",
                spec,
                known.join(", ")
            )
        };
        Err(SecretSpecError::ProviderNotFound(msg))
    }

    /// Returns the explicit provider spec from caller arg, builder, or env, in
    /// that priority order.
    ///
    /// Used as the shared head of provider resolution so the precedence between
    /// the `--provider` flag (forwarded via `set_provider`) and the
    /// `SECRETSPEC_PROVIDER` env var stays consistent across resolvers.
    pub(crate) fn explicit_provider_spec(&self, override_arg: Option<&str>) -> Option<String> {
        override_arg
            .map(|spec| spec.to_string())
            .or_else(|| self.provider.clone())
            .or_else(|| {
                if self.ignore_ambient_provider {
                    return None;
                }
                env::var("SECRETSPEC_PROVIDER")
                    .ok()
                    .as_deref()
                    .and_then(non_blank)
            })
    }

    /// Fetches one provider group's secrets through the provider's batch
    /// surface: every planned secret's [`Address`] (native `ref` coordinates or
    /// convention naming) is handed to `get_many`, which dedupes identical
    /// coordinates and batches or parallelizes as the store allows. The address
    /// is the one the plan already derived, so naming lives in exactly one place.
    fn fetch_group(
        &self,
        provider: &dyn ProviderTrait,
        provider_spec: Option<&str>,
        group: &[&PlannedSecret],
        project: &str,
        profile: &str,
    ) -> Result<HashMap<String, ProviderValue>> {
        let addresses = group
            .iter()
            .map(|planned| self.address_for_spec(planned, provider_spec, project, profile))
            .collect::<Result<Vec<_>>>()?;
        let requests: Vec<(&str, Address<'_>)> = group
            .iter()
            .zip(&addresses)
            .map(|(planned, address)| (planned.name.as_str(), address.as_address()))
            .collect();
        provider.get_many_with_metadata(&requests)
    }

    /// Cache-first read for a whole plan: one provider per distinct cache store,
    /// one batched read each.
    ///
    /// The per-secret path would build a provider and make a round trip for every
    /// cached secret before the authoritative route is even consulted — for a
    /// dotenv cache, re-reading and re-parsing the same file once per secret.
    /// Batching mirrors what [`Self::fetch_group`] already does for authoritative
    /// stores. Returns the fresh values by secret name, with the serving store's
    /// URI for provenance.
    fn read_cached_group(
        &self,
        plan: &ResolutionPlan,
        profile: &str,
        evict_stale: bool,
    ) -> HashMap<String, (ProviderValue, String, Option<u64>)> {
        // Grouped by cache spec (not URI) so an alias's `credentials` stays
        // reachable at build time, and sorted so warnings come out in a stable
        // order.
        let mut groups: BTreeMap<&str, Vec<&PlannedSecret>> = BTreeMap::new();
        for planned in &plan.secrets {
            if let Some(cache) = planned.route.as_ref().and_then(Route::cache) {
                groups.entry(cache.spec.as_str()).or_default().push(planned);
            }
        }

        let mut cached = HashMap::new();
        for (spec, group) in groups {
            let provider = match self.build_provider(spec.to_string(), Some(profile)) {
                Ok(provider) => provider,
                Err(error) => {
                    // One warning per unusable cache store, not per secret.
                    cache_read_warning(&group_names(&group), error);
                    continue;
                }
            };
            let requests: Vec<(&str, Address<'_>)> = group
                .iter()
                .map(|planned| {
                    (
                        planned.name.as_str(),
                        self.cache_address(profile, &planned.name),
                    )
                })
                .collect();
            let stored = match provider.get_many(&requests) {
                Ok(stored) => stored,
                Err(error) => {
                    cache_read_warning(&group_names(&group), error);
                    continue;
                }
            };
            let uri = provider.uri();
            for planned in group {
                let Some(stored) = stored.get(&planned.name) else {
                    continue;
                };
                let cache = planned
                    .route
                    .as_ref()
                    .and_then(Route::cache)
                    .expect("the group was built from secrets with a cached route");
                match cached_entry(planned, cache, stored, &self.config.project.name, profile) {
                    CachedEntry::Fresh {
                        value,
                        refresh_at_unix_ms,
                    } => {
                        cached.insert(
                            planned.name.clone(),
                            (value, uri.clone(), refresh_at_unix_ms),
                        );
                    }
                    CachedEntry::Stale if evict_stale => {
                        self.evict_cache_entry(provider.as_ref(), &planned.name, profile)
                    }
                    CachedEntry::Stale | CachedEntry::Foreign => {}
                }
            }
        }
        cached
    }

    /// The address a cached entry lives at: SecretSpec's logical
    /// `{project}/{profile}/{secret}` naming, even when the authoritative
    /// provider addresses the secret through a native `ref`. One place, so the
    /// read, refresh, and invalidation paths cannot address different entries.
    fn cache_address<'a>(&'a self, profile: &'a str, name: &'a str) -> Address<'a> {
        Address::convention(&self.config.project.name, profile, name)
    }

    /// Refresh a cached route after its authoritative provider returns or
    /// accepts a value. Cache writes are best-effort: losing the acceleration
    /// layer must never turn a successful authoritative operation into failure.
    ///
    /// A refresh that fails drops the entry instead of leaving it: the value it
    /// holds has been superseded, so serving it until it expired would be worse
    /// than a cache miss.
    fn write_cached_secret(
        &self,
        planned: &PlannedSecret,
        route: &Route,
        profile: &str,
        value: &ProviderValue,
    ) {
        let Some(cache) = route.cache() else {
            return;
        };
        let provider = match self.build_provider(cache.spec.clone(), Some(profile)) {
            Ok(provider) => provider,
            Err(error) => {
                self.remediate_failed_cache_refresh(planned, cache, profile, error, None);
                return;
            }
        };
        // Refusing here rather than through the remediation path: what is at that
        // address is not ours, so it must be neither overwritten nor removed.
        if let Err(error) =
            self.check_cache_address_is_ours(provider.as_ref(), &planned.name, profile)
        {
            cache_warning(&planned.name, format!("not caching: {error}"));
            return;
        }
        let serialized = match cache::encode_entry(
            &self.config.project.name,
            profile,
            cache.max_age_secs,
            planned.cache_fingerprint(cache, &self.config.project.name, profile),
            value,
        ) {
            Ok(serialized) => serialized,
            Err(error) => {
                self.remediate_failed_cache_refresh(
                    planned,
                    cache,
                    profile,
                    error,
                    Some(provider.as_ref()),
                );
                return;
            }
        };
        let address = self.cache_address(profile, &planned.name);
        // Ask the store to expire the entry at the same age the envelope does.
        // Providers that cannot expire a value write it plainly; the envelope's
        // own `expires_at` is the freshness authority either way. A store that
        // *can* expire but fails to arrange it refuses the write, which lands
        // here as a warning and drops the entry — no unexpiring copy is left.
        let result = provider.check_writable(address).and_then(|()| {
            provider.set_expiring(
                address,
                &serialized,
                Duration::from_secs(cache.max_age_secs),
            )
        });
        let (outcome, error_kind) = match &result {
            Ok(()) => (AuditOutcome::Written, None),
            Err(error) => (AuditOutcome::Error, Some(error.kind())),
        };
        self.record(
            AuditAction::CacheRefresh,
            profile,
            outcome,
            AuditFields {
                key: Some(&planned.name),
                provider_uri: Some(provider.uri()),
                error_kind,
                ..Default::default()
            },
        );
        if let Err(error) = result {
            self.remediate_failed_cache_refresh(
                planned,
                cache,
                profile,
                error,
                Some(provider.as_ref()),
            );
        }
    }

    /// Report a failed refresh and make the superseded entry unusable.
    ///
    /// When normal cache construction failed (most commonly because a declared
    /// credential source is temporarily unavailable), retry construction
    /// without those declared credentials for remediation only. Providers may
    /// still authenticate from their standard environment or agent, allowing
    /// the old entry to be removed even though the configured credential source
    /// could not be read. If a provider was already built, reuse it.
    fn remediate_failed_cache_refresh(
        &self,
        planned: &PlannedSecret,
        cache: &ResolvedCache,
        profile: &str,
        failure: impl std::fmt::Display,
        provider: Option<&dyn ProviderTrait>,
    ) {
        cache_warning(&planned.name, failure);
        let result = match provider {
            Some(provider) => self.delete_cache_entry(provider, &planned.name, profile),
            None => self
                .build_source_provider(&cache.spec)
                .and_then(|provider| {
                    self.delete_cache_entry(provider.as_ref(), &planned.name, profile)
                }),
        };
        if let Err(error) = result {
            cache_warning(
                &planned.name,
                format!(
                    "could not drop the superseded entry either: {error}. Run \
                     `secretspec cache clear {}` — until then a read may serve the old value",
                    planned.name
                ),
            );
        }
    }

    /// Drop an entry a read found unusable.
    ///
    /// Most cache stores cannot expire a value themselves, so without this an
    /// entry the route can no longer serve would sit there — plaintext, past its
    /// `max_age` — until something happened to overwrite it. A refresh only
    /// overwrites it when the authoritative read succeeds *and* the pass
    /// materializes values, so neither an offline resolve nor a value-free
    /// `check` would ever clear it.
    ///
    /// Best effort: the read has already decided not to serve this entry, so a
    /// failure to remove it cannot change the outcome of the operation.
    fn evict_cache_entry(&self, provider: &dyn ProviderTrait, name: &str, profile: &str) {
        if let Err(error) = self.delete_cache_entry(provider, name, profile) {
            cache_warning(
                name,
                format!("could not drop an unusable cache entry: {error}"),
            );
        }
    }

    /// Whether this project and profile may write to or remove what sits at a
    /// cache address, naming the reason when they may not.
    ///
    /// A cache store can be shared: a flat dotenv file gives every project the
    /// same key for a given secret name, and a store may hold values SecretSpec
    /// never wrote. Overwriting is as destructive as deleting, so both go through
    /// here, and both refuse only on *positive* evidence that the value belongs
    /// to someone else. Silence is not evidence — an address that cannot be read
    /// is still ours to write and clear, which is what keeps an
    /// expired-but-recoverable KV v2 version destroyable.
    fn check_cache_address_is_ours(
        &self,
        provider: &dyn ProviderTrait,
        name: &str,
        profile: &str,
    ) -> Result<()> {
        let Ok(Some(stored)) = provider.get(self.cache_address(profile, name)) else {
            return Ok(());
        };
        match cache::ownership(&stored, &self.config.project.name, profile) {
            CacheOwnership::Ours | CacheOwnership::Expired | CacheOwnership::OursUnreadable => {
                Ok(())
            }
            CacheOwnership::Foreign { project, profile } => {
                Err(SecretSpecError::ProviderOperationFailed(format!(
                    "the cache holds {project}/{profile}'s entry for '{name}' at this address, so \
                     it is not ours to change. Give this project's cache a store or path of its own."
                )))
            }
            CacheOwnership::Unrecognized => Err(SecretSpecError::ProviderOperationFailed(format!(
                "the value stored for '{name}' is not a SecretSpec cache entry, so it is not ours \
                 to change. Check that the cache provider addresses a store only SecretSpec writes \
                 to."
            ))),
        }
    }

    /// Drop the cached entry for `name`, reporting whether one existed.
    ///
    /// A delete that removed nothing is not audited: no secret was touched, and
    /// recording it would make an empty cache indistinguishable from a real
    /// invalidation in the audit log.
    fn delete_cache_entry(
        &self,
        provider: &dyn ProviderTrait,
        name: &str,
        profile: &str,
    ) -> Result<bool> {
        self.check_cache_address_is_ours(provider, name, profile)?;
        let result = provider.delete(self.cache_address(profile, name));
        match &result {
            Ok(true) => self.record(
                AuditAction::CacheClear,
                profile,
                AuditOutcome::Deleted,
                AuditFields {
                    key: Some(name),
                    provider_uri: Some(provider.uri()),
                    ..Default::default()
                },
            ),
            Ok(false) => {}
            Err(error) => self.record_key_error(
                AuditAction::CacheClear,
                profile,
                name,
                Some(provider.uri()),
                None,
                error,
            ),
        }
        result
    }

    /// Drop the cached entry a route holds, reporting whether one existed.
    /// `Ok(false)` for a route with no cache: there is nothing to invalidate.
    fn invalidate_cached_secret(
        &self,
        planned: &PlannedSecret,
        route: &Route,
        profile: &str,
    ) -> Result<bool> {
        let Some(cache) = route.cache() else {
            return Ok(false);
        };
        let provider = self.build_provider(cache.spec.clone(), Some(profile))?;
        self.delete_cache_entry(provider.as_ref(), &planned.name, profile)
    }

    /// Keep the cache consistent with a successful authoritative write.
    ///
    /// A write through the cached route refreshes the entry. A write that
    /// *bypassed* the cache — the documented `--provider <leaf>` escape hatch,
    /// `SECRETSPEC_PROVIDER`, the builder — has to drop the entry it superseded
    /// instead, or every later read would serve the old value until it expired.
    fn sync_cache_after_write(
        &self,
        planned: &PlannedSecret,
        route: &Route,
        profile: &str,
        value: &SecretBytes,
    ) {
        if route.cache().is_some() {
            self.write_cached_secret(
                planned,
                route,
                profile,
                &ProviderValue::new(value.clone(), None),
            );
            return;
        }
        // Only re-plan when the declared routing could name a cached route at
        // all: re-planning unconditionally would report an unrelated routing
        // problem (an undefined alias the override sidestepped) as a cache
        // warning on a write that succeeded.
        let default_spec = self.configured_default_provider_spec();
        let names_cache = planned
            .config()
            .providers
            .as_deref()
            .unwrap_or_default()
            .iter()
            .map(String::as_str)
            .chain(default_spec.as_deref())
            .any(|spec| self.cached_alias(spec).is_some());
        if !names_cache {
            return;
        }
        // An override collapses the route and drops its cache, so ask what the
        // manifest declares to find the entry this write just superseded.
        let declared = match self.route_for(planned.config(), &None) {
            Ok(declared) => declared,
            Err(error) => {
                cache_warning(&planned.name, error);
                return;
            }
        };
        if let Err(error) = self.invalidate_cached_secret(planned, &declared, profile) {
            cache_warning(
                &planned.name,
                format!(
                    "could not drop the cache entry this write superseded: {error}. Run \
                     `secretspec cache clear {}` — until then a read may serve the old value",
                    planned.name
                ),
            );
        }
    }

    /// Drop any cache entry that could otherwise keep serving a value after its
    /// authoritative copy was deleted. As with direct writes, a provider
    /// override hides the manifest's cached route, so re-plan only when the
    /// declaration could actually name a cache.
    fn sync_cache_after_delete(&self, planned: &PlannedSecret, route: &Route, profile: &str) {
        if route.cache().is_some() {
            if let Err(error) = self.invalidate_cached_secret(planned, route, profile) {
                cache_warning(
                    &planned.name,
                    format!(
                        "could not drop the cache entry for the deleted secret: {error}. Run \
                         `secretspec cache clear {}` — until then a read may serve the deleted value",
                        planned.name
                    ),
                );
            }
            return;
        }

        let default_spec = self.configured_default_provider_spec();
        let names_cache = planned
            .config()
            .providers
            .as_deref()
            .unwrap_or_default()
            .iter()
            .map(String::as_str)
            .chain(default_spec.as_deref())
            .any(|spec| self.cached_alias(spec).is_some());
        if !names_cache {
            return;
        }
        let declared = match self.route_for(planned.config(), &None) {
            Ok(declared) => declared,
            Err(error) => {
                cache_warning(&planned.name, error);
                return;
            }
        };
        if let Err(error) = self.invalidate_cached_secret(planned, &declared, profile) {
            cache_warning(
                &planned.name,
                format!(
                    "could not drop the cache entry for the deleted secret: {error}. Run \
                     `secretspec cache clear {}` — until then a read may serve the deleted value",
                    planned.name
                ),
            );
        }
    }

    /// Builds the provider a write goes to for a resolved [`Route`]: the primary
    /// store, or the default provider when the route sets none. A write never
    /// consults the fallback, so an undefined alias further down the chain does
    /// not affect it. `profile` is the profile the write is addressed under.
    fn write_provider_for_route(
        &self,
        route: &Route,
        profile: Option<&str>,
    ) -> Result<Box<dyn ProviderTrait>> {
        // Build from the primary spec (not the resolved URI) so an alias's
        // `credentials` is applied to the write target too.
        self.get_route_provider(route.group_key(), profile)
    }

    /// Refuses an invalid write before the value is requested, then reports
    /// its credential-free destination when the caller installed a reporter.
    /// Both `set` and interactive `check` use this one pre-write path so their
    /// target preview and refusal behavior cannot drift apart.
    fn preflight_write(
        &self,
        planned: &PlannedSecret,
        profile: &str,
        backend: &dyn ProviderTrait,
    ) -> Result<()> {
        let address = self.address_for_spec(
            planned,
            planned.route.as_ref().and_then(Route::group_key),
            &self.config.project.name,
            profile,
        )?;
        let addr = address.as_address();
        backend.check_writable(addr)?;

        let Some(reporter) = &self.write_target_reporter else {
            return Ok(());
        };
        reporter(&WriteTarget {
            name: planned.name.clone(),
            provider_uri: backend.uri(),
            profile: profile.to_string(),
            target: backend.describe_write_target(addr)?,
        });
        Ok(())
    }

    /// Gets the provider instance to use for secret operations
    ///
    /// Provider resolution order:
    /// 1. Provided provider argument
    /// 2. Provider set via builder (used by the CLI to forward `--provider`)
    /// 3. Environment variable (SECRETSPEC_PROVIDER)
    /// 4. Global configuration default provider
    /// 5. Error if no provider is configured
    ///
    /// # Arguments
    ///
    /// * `provider_arg` - Optional provider specification (name or URI)
    /// * `profile` - The profile the operation is addressed under (`None`
    ///   falls back to the session profile); scopes any provider credentials
    ///   fetched during construction
    ///
    /// # Returns
    ///
    /// A boxed provider instance
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - No provider is configured
    /// - The specified provider is not found
    pub(crate) fn get_provider(
        &self,
        provider_arg: Option<&str>,
        profile: Option<&str>,
    ) -> Result<Box<dyn ProviderTrait>> {
        let provider_spec = self.default_provider_spec(provider_arg)?;

        // Alias resolution happens inside `build_provider`.
        let provider = self.build_provider(provider_spec, profile)?;

        Ok(provider)
    }

    /// The routed sibling of [`Self::get_provider`]: resolves `provider_arg`
    /// against the default provider, then builds it as a planned route's
    /// primary, so an inline cached alias (0.19+) unwraps to its authoritative
    /// leaf instead of being rejected as a route.
    fn get_route_provider(
        &self,
        provider_arg: Option<&str>,
        profile: Option<&str>,
    ) -> Result<Box<dyn ProviderTrait>> {
        let provider_spec = self.default_provider_spec(provider_arg)?;
        self.build_route_provider(provider_spec, profile)
    }

    /// The raw provider spec [`Self::get_provider`] would build for
    /// `provider_arg`: the explicit override, else the user-global default.
    /// Split out so display paths can name the provider without constructing
    /// it (construction fetches provider credentials, so a display-only build
    /// could fail or do I/O).
    fn default_provider_spec(&self, provider_arg: Option<&str>) -> Result<String> {
        self.explicit_provider_spec(provider_arg)
            .or_else(|| self.configured_default_provider_spec())
            .ok_or(SecretSpecError::NoProviderConfigured)
    }

    /// User-global default provider spec, without applying explicit overrides.
    /// Planning uses this only when it names a cached alias; ordinary defaults
    /// retain the existing lazy `Route { primary: None }` representation.
    pub(crate) fn configured_default_provider_spec(&self) -> Option<String> {
        self.global_config
            .as_ref()
            .and_then(|config| config.defaults.provider.clone())
    }

    /// Returns a provider URI for validation result metadata without forcing a
    /// user-global default when every secret used an explicit or per-secret provider.
    ///
    /// The returned URI lands in the `provider` field of the resolution report and
    /// the resolve response, which `check --explain` prints, `--json` emits, and the
    /// other-language SDKs read over the FFI boundary. A user-authored alias or
    /// override may embed a credential (`vault+token:s3cr3t@host`,
    /// `vault://host?token=...`), so raw URIs are run through `redact_uri_strict`
    /// first. The `provider.uri()` paths below are already credential-free.
    fn validation_report_provider_uri<'a>(
        &self,
        override_uri: Option<&str>,
        primary_uris: impl Iterator<Item = Option<&'a str>>,
        profile: Option<&str>,
    ) -> Result<String> {
        if let Some(uri) = override_uri {
            return Ok(crate::audit::redact_uri_strict(uri));
        }

        // Collecting into `Option` yields `None` as soon as any secret sits on
        // the default provider, which then names the report.
        let provider_uris: Option<Vec<&str>> = primary_uris.collect();
        match provider_uris.and_then(|uris| uris.into_iter().min()) {
            Some(uri) => Ok(crate::audit::redact_uri_strict(uri)),
            // A secret on the default provider, or no secrets at all.
            None => {
                let spec = self.default_provider_spec(None)?;
                // A cached default alias cannot be constructed — it is a route,
                // not a store — so name the store it reads first instead of
                // failing a report that needed no provider at all.
                if self.cached_alias(&spec).is_some() {
                    return Ok(crate::audit::redact_uri_strict(
                        &self.override_display_uri(&spec)?,
                    ));
                }
                self.get_provider(Some(&spec), profile)
                    .map(|provider| provider.uri())
            }
        }
    }

    /// Gets a secret from a chain of provider specs with fallback.
    ///
    /// Walks one secret's fallback chain lazily until a provider answers.
    ///
    /// A broken alias, provider construction failure, or read error warns and
    /// advances to the next link. If every attempted provider errored without
    /// any healthy "not found" response, the last error is returned so an
    /// outage is not silently downgraded to a missing secret.
    fn read_fallback_chain(
        &self,
        provider_cache: &ProviderCache,
        request: FallbackReadRequest<'_>,
    ) -> Result<FallbackRead> {
        let mut last_error: Option<SecretSpecError> = None;
        let mut any_healthy = false;
        let mut last_uri: Option<String> = None;
        let mut last_reference: Option<NativeAddress> = None;

        for spec in request.provider_specs {
            // Resolve each link only when the preceding providers have missed.
            let uri = match self.resolve_one_provider(spec) {
                Ok(uri) => uri,
                Err(error) => {
                    warn_provider_failure(
                        &crate::audit::redact_uri_strict(spec),
                        request.diagnostic_name,
                        &error,
                    );
                    last_error = Some(error);
                    continue;
                }
            };

            // Build from the raw spec so alias credentials are applied. The
            // operation-scoped cache shares provider connection state between
            // concurrent per-secret fallback walks.
            let provider =
                match self.shared_provider(provider_cache, spec, Some(request.profile), false) {
                    Ok(provider) => provider,
                    Err(error) => {
                        warn_provider_failure(
                            &crate::audit::redact_uri_strict(&uri),
                            request.diagnostic_name,
                            &error,
                        );
                        last_error = Some(error);
                        continue;
                    }
                };

            let provider_uri = provider.uri();
            last_uri = Some(provider_uri.clone());
            let address = self.address_for_spec(
                request.planned,
                Some(spec),
                request.project,
                request.profile,
            )?;
            last_reference = address.native().cloned();
            match provider.get_with_metadata(address.as_address()) {
                Ok(Some(value)) => {
                    return Ok(FallbackRead {
                        value: Some(value),
                        provider_uri: Some(provider_uri),
                        native_address: last_reference,
                    });
                }
                Ok(None) => {
                    any_healthy = true;
                }
                Err(error) => {
                    warn_provider_failure(&provider_uri, request.diagnostic_name, &error);
                    last_error = Some(error);
                }
            }
        }

        match last_error {
            Some(error) if !any_healthy => Err(error),
            _ => Ok(FallbackRead::missing(last_uri, last_reference)),
        }
    }
    ///
    /// When `name` is `None`, every declared secret using a cached route is
    /// cleared. A named secret must exist and use a cached route.
    ///
    /// The count is the number of entries actually removed, not the number of
    /// cached secrets declared, so an empty cache reports `0` and a real
    /// invalidation is distinguishable from a no-op.
    ///
    /// Provider overrides are ignored: this maintains the cache the manifest
    /// declares, and an override would collapse the route and hide the very
    /// entry that needs clearing.
    pub fn clear_cache(&self, name: Option<&str>) -> Result<usize> {
        self.ensure_reason_for(AuditAction::CacheClear, name)?;
        let profile = self.resolve_profile_name(None);
        let named = name.is_some();
        let names = match name {
            Some(name) => {
                // `resolve_profile_secret_names` validates the profile for the
                // sweep; a named secret needs the same check explicitly, or an
                // unknown profile would be reported as an unknown secret.
                self.require_profile(&profile)?;
                vec![name.to_string()]
            }
            None => self.resolve_profile_secret_names(Some(&profile))?,
        };
        let mut cleared = 0;
        let mut failures: Vec<(String, SecretSpecError)> = Vec::new();

        for name in names {
            let planned = match self.plan_declared_secret(&name, &profile)? {
                Some(planned) => planned,
                None => {
                    return Err(self.secret_not_defined(&name, &profile)?);
                }
            };
            let Some(route) = &planned.route else {
                if named {
                    return Err(SecretSpecError::ProviderOperationFailed(format!(
                        "secret '{name}' is derived and has no provider cache"
                    )));
                }
                continue;
            };
            if route.cache().is_none() {
                if named {
                    return Err(SecretSpecError::ProviderOperationFailed(format!(
                        "secret '{name}' does not use a cached provider route"
                    )));
                }
                continue;
            }
            match self.invalidate_cached_secret(&planned, route, &profile) {
                Ok(deleted) => cleared += usize::from(deleted),
                // One unreachable cache store must not leave the rest of the
                // profile's entries in place: clear what can be cleared, then
                // report what could not, with the count that did succeed.
                Err(error) if named => return Err(error),
                Err(error) => failures.push((name, error)),
            }
        }

        if let Some((name, error)) = failures.first() {
            return Err(SecretSpecError::ProviderOperationFailed(format!(
                "cleared {cleared} cache {entries}, but {count} could not be cleared \
                 ('{name}': {error})",
                entries = if cleared == 1 { "entry" } else { "entries" },
                count = failures.len(),
            )));
        }
        Ok(cleared)
    }

    /// Sets arbitrary secret bytes in the provider. Available starting with
    /// SecretSpec 0.21.
    ///
    /// # Arguments
    ///
    /// * `name` - The name of the secret to set
    /// * `value` - Arbitrary bytes to set
    /// # Returns
    ///
    /// `Ok(())` if the secret was successfully set
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - The secret is not defined in the specification
    /// - The provider doesn't support setting values
    /// - The storage operation fails
    ///
    /// # Example
    ///
    /// ```no_run
    /// use secretspec::{SecretBytes, Secrets};
    ///
    /// let spec = Secrets::load().unwrap();
    /// spec.set("DATABASE_URL", SecretBytes::from_utf8("postgres://localhost"))
    ///     .unwrap();
    /// ```
    pub fn set(&self, name: &str, value: SecretBytes) -> Result<()> {
        self.set_with_input(name, |_| Ok(value))
    }

    /// Stores a UTF-8 secret value. Available starting with SecretSpec 0.21.
    pub fn set_text(&self, name: &str, value: &str) -> Result<()> {
        self.set_with_input_format(name, |_| Ok(SecretBytes::from_utf8(value)), true)
    }

    /// Prompts for a textual secret value and stores it. Available starting
    /// with SecretSpec 0.21.
    ///
    /// When stdin is not a terminal the value is read from it as text with
    /// surrounding whitespace trimmed, so `echo value | secretspec set NAME`
    /// stores `value`. Use [`Self::set`] or `secretspec set --from-file` to
    /// store exact bytes.
    pub fn prompt_and_set(&self, name: &str) -> Result<()> {
        self.set_with_input_format(
            name,
            |profile_name| {
                if io::stdin().is_terminal() {
                    let secret = inquire::Password::new(&format!(
                        "Enter value for {name} (profile: {profile_name}):"
                    ))
                    .without_confirmation()
                    .prompt_checked()?;
                    Ok(SecretBytes::from_utf8(secret))
                } else {
                    // Read from stdin when input is piped
                    let mut buffer = Vec::new();
                    io::stdin().read_to_end(&mut buffer)?;
                    let text = SecretBytes::from_vec(buffer);
                    let text =
                        text.try_as_utf8_for(name)
                            .map_err(|_| SecretSpecError::SecretNotText {
                                name: name.to_string(),
                                reason:
                                    "piped input is not valid UTF-8; use `--from-file -` to store \
                                 exact bytes"
                                        .to_string(),
                            })?;
                    Ok(SecretBytes::from_utf8(text.trim()))
                }
            },
            true,
        )
    }

    /// Requests the value only after validating and reporting the write destination.
    pub(crate) fn set_with_input(
        &self,
        name: &str,
        input: impl FnOnce(&str) -> Result<SecretBytes>,
    ) -> Result<()> {
        self.set_with_input_format(name, input, false)
    }

    fn set_with_input_format(
        &self,
        name: &str,
        input: impl FnOnce(&str) -> Result<SecretBytes>,
        encoded_typed_input: bool,
    ) -> Result<()> {
        let stored = self.store_secret_with_input(name, input, encoded_typed_input)?;
        eprintln!(
            "{} Secret '{}' saved to {} (profile: {})",
            "✓".green(),
            name,
            stored.provider_name,
            stored.profile
        );
        Ok(())
    }

    fn store_secret_with_input(
        &self,
        name: &str,
        input: impl FnOnce(&str) -> Result<SecretBytes>,
        encoded_typed_input: bool,
    ) -> Result<StoredSecret> {
        self.ensure_reason_for(AuditAction::Set, Some(name))?;
        // Check if the secret exists in the spec
        let profile_name = self.resolve_profile_name(None);
        self.require_profile(&profile_name)?;

        // Plan the secret exactly as batch resolution would, so the write
        // target, address, and effective config are the same decisions
        // `check`/`run` make. `None` means it is not declared in this profile.
        let planned = match self.plan_secret(name, &profile_name, None) {
            Ok(Some(planned)) => planned,
            // Planning failed (e.g. an undefined provider alias). Still an
            // attempted write, so audit it like the batch path audits every
            // planning failure; no provider can be attributed yet.
            Err(err) => {
                self.record_key_error(AuditAction::Set, &profile_name, name, None, None, &err);
                return Err(err);
            }
            Ok(None) => {
                let err = self.secret_not_defined(name, &profile_name)?;
                // Provider is unknown for an undefined secret, so attribute to None.
                self.record_key_error(AuditAction::Set, &profile_name, name, None, None, &err);
                return Err(err);
            }
        };

        if planned.extract().is_some() && planned.from().is_none() {
            let err = SecretSpecError::ExtractedSecretReadOnly(name.to_string());
            self.record_key_error(
                AuditAction::Set,
                &profile_name,
                name,
                planned
                    .route
                    .as_ref()
                    .and_then(|route| route.primary().map(str::to_string)),
                planned.reference(),
                &err,
            );
            return Err(err);
        }

        // A derived secret plans no route: its value is produced from other
        // secrets, so a write has nowhere to go.
        let Some(route) = &planned.route else {
            let err = Self::derived_read_only(&planned);
            self.record_key_error(AuditAction::Set, &profile_name, name, None, None, &err);
            return Err(err);
        };

        let backend = match self.write_provider_for_route(route, Some(&profile_name)) {
            Ok(backend) => backend,
            Err(err) => {
                self.record_key_error(AuditAction::Set, &profile_name, name, None, None, &err);
                return Err(err);
            }
        };

        let address = self.address_for_spec(
            &planned,
            route.group_key(),
            &self.config.project.name,
            &profile_name,
        )?;
        let addr = address.as_address();
        // Refuse before prompting for a value. The provider states the reason:
        // a store may be writable through the convention layout yet reject the
        // `ref` this secret names. A CLI-owned reporter also previews the
        // resolved destination here; SDK/library callers install none.
        if let Err(err) = self.preflight_write(&planned, &profile_name, backend.as_ref()) {
            self.record_key_error(
                AuditAction::Set,
                &profile_name,
                name,
                Some(backend.uri()),
                None,
                &err,
            );
            return Err(err);
        }

        // Reading the value (a file, stdin, or a prompt) can fail after the
        // destination was already previewed; the audit trail must close that
        // attempt like every other failure here does.
        let value = match input(&profile_name) {
            Ok(value) => value,
            Err(err) => {
                self.record_key_error(
                    AuditAction::Set,
                    &profile_name,
                    name,
                    Some(backend.uri()),
                    None,
                    &err,
                );
                return Err(err);
            }
        };

        if value.expose_secret().is_empty() {
            let err = SecretSpecError::ProviderOperationFailed(
                "Secret value cannot be empty".to_string(),
            );
            self.record_key_error(
                AuditAction::Set,
                &profile_name,
                name,
                Some(backend.uri()),
                None,
                &err,
            );
            return Err(err);
        }

        // Terminal input represents typed binary values in their declared
        // encoding. Byte APIs and --from-file already supply logical bytes.
        let prepared = if encoded_typed_input {
            Self::prompted_value_for_storage(&planned, name, &value)
        } else {
            let valid = if planned.is_typed_stored() && planned.credential("password").is_none() {
                crate::x509_identity::validate(value.expose_secret(), name)
            } else {
                Ok(())
            };
            valid.map(|()| Self::encoded_for_storage(&planned, &value))
        };
        let encoded_value = match prepared {
            Ok(value) => value,
            Err(err) => {
                self.record_key_error(
                    AuditAction::Set,
                    &profile_name,
                    name,
                    Some(backend.uri()),
                    None,
                    &err,
                );
                return Err(err);
            }
        };
        let stored_value = encoded_value.as_ref().unwrap_or(&value);
        let result = backend.set(addr, stored_value);
        self.audit_write_result(
            &result,
            name,
            &profile_name,
            Some(backend.uri()),
            address.native(),
            None,
        );
        result?;
        self.sync_cache_after_write(&planned, route, &profile_name, stored_value);

        Ok(StoredSecret {
            profile: profile_name,
            provider_name: backend.name().to_string(),
            provider_uri: backend.uri(),
        })
    }

    /// Deletes one secret value from its authoritative provider. Available
    /// since SecretSpec 0.18.
    ///
    /// The provider route and address are resolved exactly as for [`Self::set`]:
    /// without an override, only the primary write provider is changed; fallback
    /// copies are never traversed and deleted implicitly. A successful deletion
    /// also invalidates the manifest's cache so a later read cannot return the
    /// removed value. Missing values are an idempotent `Ok(false)`.
    pub fn delete(&self, name: &str) -> Result<bool> {
        Ok(self.delete_secret(name)?.deleted)
    }

    /// Shared core of [`Self::delete`] and the resolver's `resolver.delete`,
    /// reporting the provider the removal was addressed to.
    fn delete_secret(&self, name: &str) -> Result<DeletedSecret> {
        self.ensure_reason_for(AuditAction::Delete, Some(name))?;
        let profile_name = self.resolve_profile_name(None);
        self.require_profile(&profile_name)?;

        let planned = match self.plan_secret(name, &profile_name, None) {
            Ok(Some(planned)) => planned,
            Err(error) => {
                self.record_key_error(AuditAction::Delete, &profile_name, name, None, None, &error);
                return Err(error);
            }
            Ok(None) => {
                let error = self.secret_not_defined(name, &profile_name)?;
                self.record_key_error(AuditAction::Delete, &profile_name, name, None, None, &error);
                return Err(error);
            }
        };

        if planned.extract().is_some() && planned.from().is_none() {
            let error = SecretSpecError::ExtractedSecretReadOnly(name.to_string());
            self.record_key_error(
                AuditAction::Delete,
                &profile_name,
                name,
                planned
                    .route
                    .as_ref()
                    .and_then(|route| route.primary().map(str::to_string)),
                planned.reference(),
                &error,
            );
            return Err(error);
        }
        let Some(route) = &planned.route else {
            let error = Self::derived_read_only(&planned);
            self.record_key_error(AuditAction::Delete, &profile_name, name, None, None, &error);
            return Err(error);
        };
        let backend = match self.write_provider_for_route(route, Some(&profile_name)) {
            Ok(backend) => backend,
            Err(error) => {
                self.record_key_error(
                    AuditAction::Delete,
                    &profile_name,
                    name,
                    None,
                    planned.reference(),
                    &error,
                );
                return Err(error);
            }
        };

        let address = self.address_for_spec(
            &planned,
            route.group_key(),
            &self.config.project.name,
            &profile_name,
        )?;
        let result = backend.delete(address.as_address());
        self.audit_delete_result(
            &result,
            name,
            &profile_name,
            Some(backend.uri()),
            address.native(),
        );
        let deleted = result?;
        // Even a no-op authoritative delete must invalidate the cache: the
        // cache may still contain the only surviving copy of the value.
        self.sync_cache_after_delete(&planned, route, &profile_name);
        Ok(DeletedSecret {
            deleted,
            provider_uri: backend.uri(),
        })
    }

    /// Resolves one secret and prints it to stdout: the CLI's `secretspec get`.
    ///
    /// A secret declared `as_path` prints the path to its materialized file,
    /// which outlives this process; every other secret prints its value. A
    /// value from the manifest's `default`, a `generate` config, or a
    /// composition prints like any other.
    ///
    /// Since 0.21, inline values are written verbatim without a trailing newline.
    /// A materialized path is still followed by a newline.
    ///
    /// Library callers can use [`Self::resolve_named_bytes`], which returns the value
    /// instead of printing it and distinguishes an undeclared name from a
    /// declared secret with no value.
    ///
    /// # Errors
    ///
    /// [`SecretSpecError::SecretNotFound`] when the name is not declared on the
    /// active profile and scope, or is declared but produced no value. Provider
    /// and configuration failures surface as their own errors.
    pub fn get(&self, name: &str) -> Result<()> {
        let stdout = io::stdout();
        let interactive = stdout.is_terminal();
        self.get_to(name, &mut stdout.lock(), interactive)
    }

    /// Prints the value exactly when `interactive` is false, so a pipe or
    /// redirect receives the stored bytes and nothing else. On a terminal a
    /// newline follows the value, keeping the shell prompt off the secret.
    pub(crate) fn get_to(
        &self,
        name: &str,
        out: &mut dyn io::Write,
        interactive: bool,
    ) -> Result<()> {
        // A printer over the library API, so the CLI's single-secret read makes
        // exactly the resolution decisions `resolve_named` makes (and audits
        // them once, there) rather than maintaining a second single-secret path.
        match self.resolve_named_within(name, Surface::WholeProfile, |_, value| Ok(value))? {
            NamedResolution::Resolved(secret) => {
                // File ownership was handed to the CLI caller (or embedding
                // process), so returning does not invalidate the printed path.
                if let Some(value) = secret.value {
                    out.write_all(value.expose_secret())?;
                    if interactive {
                        out.write_all(b"\n")?;
                    }
                } else {
                    writeln!(out, "{}", secret.path.expect("a resolved file has a path"))?;
                }
                Ok(())
            }
            // Undeclared and missing are one error for the CLI: either way there
            // is nothing to print. Both are already audited by `resolve_named`.
            NamedResolution::Missing { .. } | NamedResolution::Undeclared => {
                Err(SecretSpecError::SecretNotFound(name.to_string()))
            }
        }
    }

    /// Ensures all required secrets are present, optionally prompting for missing ones
    ///
    /// This method validates all secrets and, in interactive mode, prompts the
    /// user to provide values for any missing required secrets.
    ///
    /// # Arguments
    ///
    /// * `provider_arg` - Optional provider to use
    /// * `profile` - Optional profile to use
    /// * `interactive` - Whether to prompt for missing secrets
    ///
    /// # Returns
    ///
    /// A `ValidatedSecrets` with the final state of all secrets
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - Required secrets are missing and interactive mode is disabled
    /// - Storage operations fail
    pub fn ensure_secrets(
        &self,
        provider_arg: Option<String>,
        profile: Option<String>,
        interactive: bool,
    ) -> Result<ValidatedSecrets> {
        self.ensure_secrets_with(provider_arg, profile, interactive, Materialize::Values)
    }

    fn ensure_secrets_with(
        &self,
        provider_arg: Option<String>,
        profile: Option<String>,
        interactive: bool,
        mode: Materialize,
    ) -> Result<ValidatedSecrets> {
        let profile_display = self.resolve_profile_name(profile.as_deref());

        // First validate to see what's missing. Use the non-auditing variant:
        // the caller that owns this operation (`check`, `run`) records its own
        // audit event, so re-validating here must not emit another `Check`. This
        // is the value-injecting path (`run`), so it materializes fully.
        let validation_result = self.validate_audited(false, mode)?;

        match validation_result {
            Ok(valid_secrets) => Ok(valid_secrets),
            Err(validation_errors) => {
                // If we're in interactive mode and have missing required secrets, prompt for them
                if interactive && !validation_errors.missing_required.is_empty() {
                    if !io::stdin().is_terminal() {
                        return Err(validation_failure(validation_errors));
                    }

                    let missing =
                        self.scoped_promptable_missing(&validation_errors, &profile_display)?;
                    if missing.is_empty() {
                        return Err(validation_failure(validation_errors));
                    }
                    // Extraction cannot be inverted into a containing document.
                    // Reject the whole interactive write pass before prompting
                    // for (and possibly storing) any earlier secret.
                    if let Some(name) = missing.iter().find(|name| {
                        self.resolve_secret_config(name, Some(&profile_display))
                            .is_some_and(|secret| secret.extract.is_some())
                    }) {
                        return Err(SecretSpecError::ExtractedSecretReadOnly(name.clone()));
                    }
                    let total = missing.len();
                    // Name the provider without constructing it: this value is
                    // display-only (each prompted write builds its own route's
                    // provider below), and construction now fetches provider
                    // credentials, so a display-only build could hard-error on
                    // a credential-backed default alias no missing secret routes to.
                    let default_backend_name = crate::provider::provider_display_name_for_spec(
                        &self.resolve_provider_spec(
                            self.default_provider_spec(provider_arg.as_deref())?,
                        ),
                    );

                    // List all missing secrets upfront
                    eprintln!(
                        "\n{} required {} missing in profile {} with provider {}:\n",
                        total,
                        if total == 1 {
                            "secret is"
                        } else {
                            "secrets are"
                        },
                        profile_display.bold(),
                        default_backend_name.bold(),
                    );
                    for secret_name in &missing {
                        let description = self
                            .resolve_secret_config(secret_name, Some(&profile_display))
                            .and_then(|c| c.description)
                            .unwrap_or_default();
                        if description.is_empty() {
                            eprintln!("  {} {}", "-".dimmed(), secret_name.bold());
                        } else {
                            eprintln!(
                                "  {} {} - {}",
                                "-".dimmed(),
                                secret_name.bold(),
                                description
                            );
                        }
                    }
                    eprintln!();

                    // Prompt for each missing secret. Each write goes through the
                    // plan's route and address, the same decisions `set` executes.
                    for (i, secret_name) in missing.iter().enumerate() {
                        if let Some(planned) = self.plan_secret(
                            secret_name,
                            &profile_display,
                            provider_arg.as_deref(),
                        )? {
                            let route = planned
                                .route
                                .as_ref()
                                .expect("prompted names are provider-backed leaves");
                            let backend =
                                self.write_provider_for_route(route, Some(&profile_display))?;
                            if let Err(error) =
                                self.preflight_write(&planned, &profile_display, backend.as_ref())
                            {
                                self.record_key_error(
                                    AuditAction::Set,
                                    &profile_display,
                                    secret_name,
                                    Some(backend.uri()),
                                    planned.reference(),
                                    &error,
                                );
                                return Err(error);
                            }

                            let prompt_msg =
                                format!("[{}/{}] Enter value for {}:", i + 1, total, secret_name,);
                            let prompt = inquire::Password::new(&prompt_msg).without_confirmation();

                            let value = SecretBytes::from_utf8(prompt.prompt_checked()?);

                            let encoded_value = match Self::prompted_value_for_storage(
                                &planned,
                                secret_name,
                                &value,
                            ) {
                                Ok(value) => value,
                                Err(error) => {
                                    self.record_key_error(
                                        AuditAction::Set,
                                        &profile_display,
                                        secret_name,
                                        Some(backend.uri()),
                                        planned.reference(),
                                        &error,
                                    );
                                    return Err(error);
                                }
                            };
                            let stored_value = encoded_value.as_ref().unwrap_or(&value);
                            let address = self.address_for_spec(
                                &planned,
                                route.group_key(),
                                &self.config.project.name,
                                &profile_display,
                            )?;
                            let set_result = backend.set(address.as_address(), stored_value);
                            self.audit_write_result(
                                &set_result,
                                secret_name,
                                &profile_display,
                                Some(backend.uri()),
                                address.native(),
                                None,
                            );
                            set_result?;
                            self.sync_cache_after_write(
                                &planned,
                                route,
                                &profile_display,
                                stored_value,
                            );
                            eprintln!(
                                "{} Secret '{}' saved to {} (profile: {})",
                                "✓".green(),
                                secret_name,
                                backend.name(),
                                profile_display
                            );
                        }
                    }

                    eprintln!("\nAll required secrets have been set.");

                    // Re-validate to get the updated results
                    // Re-validate after prompting; still part of the same
                    // operation, so do not emit another `Check` event.
                    match self.validate_audited(false, mode)? {
                        Ok(valid_secrets) => Ok(valid_secrets),
                        Err(still_errors) => Err(validation_failure(still_errors)),
                    }
                } else {
                    // Not interactive or no missing required secrets
                    Err(validation_failure(validation_errors))
                }
            }
        }
    }

    /// Checks the status of all secrets and optionally prompts for missing required ones
    ///
    /// This method displays the status of all secrets defined in the specification,
    /// showing which are present, missing, or using defaults. Unless `no_prompt` is set,
    /// it then prompts the user to provide values for any missing required secrets.
    ///
    /// # Arguments
    ///
    /// * `no_prompt` - If true, don't prompt for missing secrets and return an error instead
    ///
    /// # Returns
    ///
    /// A `ValidatedSecrets` if all required secrets are present
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - The provider cannot be initialized
    /// - Storage operations fail
    /// - Required secrets are missing (when `no_prompt` is true)
    ///
    /// # Example
    ///
    /// ```no_run
    /// use secretspec::Secrets;
    ///
    /// let mut spec = Secrets::load().unwrap();
    /// let validated = spec.check(false).unwrap();
    /// ```
    pub fn check(&self, no_prompt: bool) -> Result<ValidatedSecrets> {
        self.check_with_writer(no_prompt, &mut io::stderr())
    }

    /// Checks the status of all secrets, writing the human-readable report to `out`.
    ///
    /// This is the writer-based counterpart to [`Self::check`]. Prompts and
    /// diagnostics still use their standard streams; only the report containing
    /// the header, per-secret statuses, constraint violations, and summary is
    /// written to `out`.
    pub fn check_with_writer(
        &self,
        no_prompt: bool,
        out: &mut dyn Write,
    ) -> Result<ValidatedSecrets> {
        self.ensure_reason_for(AuditAction::Check, None)?;
        let profile_display = self.resolve_profile_name(None);

        writeln!(
            out,
            "Checking secrets in {} (profile: {})...\n",
            self.config.project.name.bold(),
            profile_display.cyan()
        )?;

        // Validate and display results
        // The validation pass records the bulk read audit.
        match self.validate_audited(true, Materialize::Check)? {
            Ok(valid) => {
                self.display_validation_success(out, &valid)?;
                // All secrets present - return early without re-validating
                Ok(valid)
            }
            Err(errors) => {
                self.display_validation_errors(out, &errors)?;
                // Missing secrets - prompt if interactive (and not no_prompt) and re-validate
                self.ensure_secrets_with(None, None, !no_prompt, Materialize::Check)
            }
        }
    }

    /// Display validation success results
    fn display_validation_success(
        &self,
        out: &mut dyn Write,
        valid: &ValidatedSecrets,
    ) -> Result<()> {
        let mut found_count = 0;
        let mut optional_count = 0;
        let default_names = valid
            .with_defaults
            .iter()
            .map(|(name, _)| name)
            .collect::<HashSet<_>>();
        let issuable: HashSet<_> = valid
            .resolution
            .iter()
            .filter(|entry| entry.issuable)
            .map(|entry| entry.name.as_str())
            .collect();
        let missing_optional: HashSet<&String> = valid.missing_optional.iter().collect();

        for (name, config) in &self.effective_secrets(&valid.resolved.profile)? {
            let label = format_secret_label(name, config.description.as_deref());
            if issuable.contains(name.as_str()) {
                found_count += 1;
                writeln!(out, "{} {} (issuable, unchecked)", "○".blue(), label)?;
            } else if missing_optional.contains(&name) {
                optional_count += 1;
                writeln!(out, "{} {} {}", "○".blue(), label, "(optional)".blue())?;
            } else if config.default.is_some() && default_names.contains(&name) {
                found_count += 1;
                writeln!(
                    out,
                    "{} {} {}",
                    "○".yellow(),
                    label,
                    "(has default)".yellow()
                )?;
            } else {
                found_count += 1;
                writeln!(out, "{} {}", "✓".green(), label)?;
            }
        }

        writeln!(
            out,
            "\n{}",
            Self::format_summary(found_count, 0, optional_count)
        )?;

        Ok(())
    }

    /// Display validation error results
    fn display_validation_errors(
        &self,
        out: &mut dyn Write,
        errors: &ValidationErrors,
    ) -> Result<()> {
        let mut found_count = 0;
        let mut missing_count = 0;
        let mut optional_count = 0;
        let default_names = errors
            .with_defaults
            .iter()
            .map(|(name, _)| name)
            .collect::<HashSet<_>>();

        let issuable: HashSet<_> = errors
            .resolution
            .iter()
            .filter(|entry| entry.issuable)
            .map(|entry| entry.name.as_str())
            .collect();

        for (name, config) in &self.effective_secrets(&errors.profile)? {
            let label = format_secret_label(name, config.description.as_deref());
            if errors.missing_required.contains(name) {
                missing_count += 1;
                writeln!(out, "{} {} {}", "✗".red(), label, "(required)".red())?;
            } else if errors.missing_optional.contains(name) {
                optional_count += 1;
                writeln!(out, "{} {} {}", "○".blue(), label, "(optional)".blue())?;
            } else {
                found_count += 1;
                if issuable.contains(name.as_str()) {
                    writeln!(out, "{} {} (issuable, unchecked)", "○".blue(), label)?;
                } else if default_names.contains(name) {
                    writeln!(
                        out,
                        "{} {} {}",
                        "○".yellow(),
                        label,
                        "(has default)".yellow()
                    )?;
                } else {
                    writeln!(out, "{} {}", "✓".green(), label)?;
                }
            }
        }

        writeln!(
            out,
            "\n{}",
            Self::format_summary(found_count, missing_count, optional_count)
        )?;
        for violation in &errors.constraint_violations {
            writeln!(out, "{} {}", "Constraint failed:".red().bold(), violation)?;
        }

        Ok(())
    }

    /// Build the trailing "Summary: X found, Y missing[, Z optional]" line.
    /// The `optional` segment is appended only when at least one optional
    /// secret is unset, so the all-set output keeps its previous two-segment
    /// form.
    pub(crate) fn format_summary(found: usize, missing: usize, optional: usize) -> String {
        if optional > 0 {
            format!(
                "Summary: {} found, {} missing, {} optional",
                found.to_string().green(),
                missing.to_string().red(),
                optional.to_string().blue()
            )
        } else {
            format!(
                "Summary: {} found, {} missing",
                found.to_string().green(),
                missing.to_string().red()
            )
        }
    }

    /// Finds effective leaf aliases whose provider shares a storage container
    /// with a literal import source but whose active address mapping reaches a
    /// different entry for at least one imported secret.
    ///
    /// This is diagnostic only. A literal keeps convention semantics even when
    /// exactly one alias matches, because aliases are identities and multiple
    /// aliases may intentionally map one container in different ways. Candidate
    /// providers are built without resolving their declared credentials so a
    /// warning can never touch credential stores or break an otherwise valid
    /// literal import.
    fn literal_import_alias_divergences(
        &self,
        source_spec: &str,
        source_provider: &dyn ProviderTrait,
        planned: &[PlannedSecret],
        profile: &str,
    ) -> Vec<ImportAliasDivergence> {
        if self.lookup_provider_alias_entry(source_spec).is_some() {
            return Vec::new();
        }

        self.known_provider_aliases()
            .into_iter()
            .filter_map(|alias_name| {
                let alias = self.lookup_provider_alias_entry(&alias_name)?;
                if alias.is_cached() {
                    return None;
                }

                let has_active_mapping = alias.reference_template().is_some()
                    || planned.iter().any(|secret| {
                        secret
                            .config()
                            .refs
                            .as_ref()
                            .is_some_and(|refs| refs.contains_key(&alias_name))
                    });
                if !has_active_mapping {
                    return None;
                }

                // Identity comparison needs only provider configuration. Do not
                // resolve this alias's credentials merely to produce a warning.
                let alias_provider = self.build_source_provider(&alias_name).ok()?;
                if !same_storage_container(source_provider, alias_provider.as_ref()) {
                    return None;
                }

                let addressed = planned
                    .iter()
                    .filter_map(|secret| {
                        let literal_address = self
                            .address_for_spec(
                                secret,
                                Some(source_spec),
                                &self.config.project.name,
                                profile,
                            )
                            .ok()?;
                        let alias_address = self
                            .address_for_spec(
                                secret,
                                Some(&alias_name),
                                &self.config.project.name,
                                profile,
                            )
                            .ok()?;
                        Some((secret, literal_address, alias_address))
                    })
                    .collect::<Vec<_>>();

                // Resolve both sides in one batch each, so a provider that
                // reads storage to canonicalize coordinates reads it once per
                // side rather than once per secret.
                let literal_addresses: Vec<Address<'_>> = addressed
                    .iter()
                    .map(|(_, literal, _)| literal.as_address())
                    .collect();
                let alias_addresses: Vec<Address<'_>> = addressed
                    .iter()
                    .map(|(_, _, alias)| alias.as_address())
                    .collect();
                let batched = source_provider
                    .entry_coordinates_many(&literal_addresses)
                    .and_then(|literal| {
                        Ok((
                            literal,
                            alias_provider.entry_coordinates_many(&alias_addresses)?,
                        ))
                    });

                let affected_secrets = addressed
                    .iter()
                    .enumerate()
                    .filter_map(|(index, (secret, literal_address, alias_address))| {
                        let same = match &batched {
                            Ok((literal, alias)) => Ok(literal[index] == alias[index]),
                            // One unresolvable address fails the batch; compare
                            // each secret alone so the others keep their answer.
                            Err(_) => source_provider.same_entries(
                                literal_address.as_address(),
                                alias_provider.as_ref(),
                                alias_address.as_address(),
                            ),
                        };
                        let differs = match same {
                            Ok(same) => !same,
                            // An alias address that the provider cannot compare
                            // still represents behavior the literal bypasses.
                            // Keep the warning non-fatal and suppress it only if
                            // both address models are structurally identical.
                            Err(_) => literal_address != alias_address,
                        };
                        differs.then(|| secret.name.clone())
                    })
                    .collect::<Vec<_>>();

                (!affected_secrets.is_empty()).then_some(ImportAliasDivergence {
                    alias: alias_name,
                    affected_secrets,
                })
            })
            .collect()
    }

    fn warn_literal_import_alias_divergences(
        source_uri: &str,
        divergences: &[ImportAliasDivergence],
    ) {
        for divergence in divergences {
            let count = divergence.affected_secrets.len();
            let noun = if count == 1 { "secret" } else { "secrets" };
            let example = &divergence.affected_secrets[0];
            eprintln!(
                "{} import source {} uses convention naming, but provider alias {} addresses {} {} differently in the same storage container (for example, {}). Use that alias as the source if its alias-specific coordinates are intended; keep the literal source to use convention-named entries.",
                "warning:".yellow(),
                source_uri.bold(),
                format!("'{}'", divergence.alias).bold(),
                count,
                noun,
                example.bold(),
            );
        }
    }

    /// Imports secrets from one provider to another
    ///
    /// This method copies all secrets defined in the specification from the
    /// source provider to the default provider configured in the global settings.
    ///
    /// # Arguments
    ///
    /// * `from_provider` - The provider specification to import from
    ///
    /// # Returns
    ///
    /// `Ok(())` if the import completes (even if some secrets were not found)
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - The source provider cannot be initialized
    /// - The target provider cannot be initialized
    /// - Storage operations fail
    ///
    /// # Example
    ///
    /// ```no_run
    /// use secretspec::Secrets;
    ///
    /// let spec = Secrets::load().unwrap();
    /// spec.import("dotenv://.env.production").unwrap();
    /// ```
    pub fn import(&self, from_provider: &str) -> Result<()> {
        self.import_internal(from_provider, false)
    }

    /// Imports secrets and deletes each source value only after the destination
    /// is verified to contain the same value. Available since SecretSpec 0.18.
    ///
    /// A destination value that already differs is never overwritten and its
    /// source is retained. The source and destination must be different stores.
    pub fn import_with_delete_source(&self, from_provider: &str) -> Result<()> {
        self.import_internal(from_provider, true)
    }

    fn import_internal(&self, from_provider: &str, delete_source: bool) -> Result<()> {
        self.ensure_reason_for(AuditAction::Import, None)?;

        let mut plan = ImportPlan::new(
            self,
            from_provider,
            self.resolve_profile_name(None),
            delete_source,
        );
        if let Err(error) = plan.run() {
            self.record(
                AuditAction::Import,
                &plan.profile,
                AuditOutcome::Error,
                AuditFields {
                    keys: &plan.read_names,
                    provider_uri: plan.source_uri.clone(),
                    error_kind: Some(error.kind()),
                    ..Default::default()
                },
            );
            return Err(error);
        }

        eprintln!(
            "\nSummary: {} imported, {} already exists, {} not found in source",
            plan.summary.imported.to_string().green(),
            plan.summary.already_exists.to_string().yellow(),
            plan.summary.not_found.to_string().red()
        );
        if delete_source {
            eprintln!(
                "Source cleanup: {} deleted, {} retained because the target differs",
                plan.summary.deleted_from_source.to_string().green(),
                plan.summary.kept_in_source.to_string().yellow()
            );
        }

        if plan.summary.imported > 0 {
            eprintln!(
                "\n{} Successfully imported {} secrets from {}",
                "✓".green(),
                plan.summary.imported,
                plan.source_display
                    .as_deref()
                    .unwrap_or("configured provider"),
            );
        }

        self.record(
            AuditAction::Import,
            &plan.profile,
            plan.summary.audit_outcome(),
            AuditFields {
                keys: &plan.read_names,
                provider_uri: plan.source_uri.clone(),
                ..Default::default()
            },
        );

        Ok(())
    }

    /// Whether a generated value for this secret would outlive the resolution
    /// that mints it, i.e. whether its write route actually stores it.
    ///
    /// Capability inspection only: `generated_value_persistence` is documented
    /// as pure, so this asks the store nothing over the wire and mints nothing.
    /// A store that cannot even be built cannot be shown to be ephemeral, so it
    /// counts as storing — the answer that reports a required secret as missing
    /// rather than promising a value that may never materialize.
    fn generated_value_is_stored(&self, planned: &PlannedSecret, profile_name: &str) -> bool {
        planned
            .route
            .as_ref()
            .and_then(|route| {
                self.write_provider_for_route(route, Some(profile_name))
                    .ok()
            })
            .is_none_or(|backend| {
                backend.generated_value_persistence() == ProducedValuePersistence::Persist
            })
    }

    /// Attempts to generate a secret if it has generation config.
    ///
    /// Returns `Ok(Some(value))` if generation succeeded,
    /// `Ok(None)` if generation is not configured,
    /// or `Err` if generation was configured but failed.
    fn try_generate_secret(
        &self,
        planned: &PlannedSecret,
        profile_name: &str,
    ) -> Result<Option<GeneratedValue>> {
        let name = planned.name.as_str();
        let gen_config = match &planned.config().generate {
            Some(config) if config.is_enabled() => config,
            _ => return Ok(None),
        };
        if planned.extract().is_some() {
            return Err(SecretSpecError::ExtractedSecretReadOnly(
                planned.name.clone(),
            ));
        }

        let secret_type = match &planned.config().secret_type {
            Some(t) => t.as_str(),
            None => {
                return Err(SecretSpecError::GenerationFailed(format!(
                    "Secret '{}' has generate config but no type",
                    name
                )));
            }
        };

        let value = if secret_type == "x509_identity" {
            GeneratedValue::Binary(crate::x509_identity::generate(gen_config)?)
        } else {
            GeneratedValue::Text(crate::generator::generate(secret_type, gen_config)?)
        };

        // Store the generated value at the plan's address, through the plan's
        // write route: the same decisions every other write path executes.
        let route = planned
            .route
            .as_ref()
            .expect("a generating secret is provider-backed");
        let address = self.address_for_spec(
            planned,
            route.group_key(),
            &self.config.project.name,
            profile_name,
        )?;
        let addr = address.as_address();
        let backend = self.write_provider_for_route(route, Some(profile_name))?;

        if backend.generated_value_persistence() == ProducedValuePersistence::Ephemeral {
            if self.progress {
                eprintln!(
                    "{} {} - generated for this resolution without provider storage (profile: {})",
                    "✓".green(),
                    name,
                    profile_name
                );
            }
            return Ok(Some(value));
        }

        // Checked only on the persisting branch: an ephemeral provider returned
        // above without touching a store, and refusing that would deny a read
        // that never wrote anything.
        self.ensure_produced_write_allowed(name)?;

        // The provider states why a write is refused; wrapping it here would
        // only nest a second "Provider operation failed" prefix.
        backend.check_writable(addr)?;
        let encoded_value = match &value {
            GeneratedValue::Text(value) => Self::encoded_for_storage(planned, value),
            GeneratedValue::Binary(value) => Some(Self::encode_logical_bytes(
                planned
                    .encoding()
                    .expect("binary generators require a validated encoding"),
                value.expose_secret(),
            )),
        };
        let stored_value = match (&value, encoded_value.as_ref()) {
            (_, Some(value)) => value,
            (GeneratedValue::Text(value), None) => value,
            (GeneratedValue::Binary(_), None) => {
                unreachable!("binary generators require a stored encoding")
            }
        };
        let set_result = backend.set(addr, stored_value);
        // Generating a secret writes a brand-new value to the provider; record it
        // like any other write so the audit log captures every stored secret.
        self.audit_write_result(
            &set_result,
            name,
            profile_name,
            Some(backend.uri()),
            address.native(),
            None,
        );
        set_result?;
        self.sync_cache_after_write(
            planned,
            planned
                .route
                .as_ref()
                .expect("a generating secret is provider-backed"),
            profile_name,
            stored_value,
        );

        if self.progress {
            eprintln!(
                "{} {} - generated and saved to {} (profile: {})",
                "✓".green(),
                name,
                backend.name(),
                profile_name
            );
        }

        Ok(Some(value))
    }

    /// Reads one missing value from the controlling terminal during `run`.
    /// The Console backend requires terminal stderr and reads from `/dev/tty`
    /// on Unix when stdin is redirected, preserving the child's stdin stream.
    /// Persistence is deliberately handled by
    /// [`Self::try_prompt_secret`], after this input-only step succeeds.
    fn prompt_run_secret(
        &self,
        name: &str,
        profile: &str,
        target_provider: Option<&str>,
    ) -> Result<SecretBytes> {
        let value = if let Some(reader) = &self.prompt_reader {
            reader(name, profile, target_provider)?
        } else {
            let message = format!("Enter value for {name} (profile: {profile}):");
            let entered = inquire::Password::new(&message)
                .without_confirmation()
                .prompt_checked()
                .map_err(|error| match error {
                    inquire::InquireError::NotTTY | inquire::InquireError::IO(_) => {
                        SecretSpecError::PromptUnavailable(name.to_string())
                    }
                    other => SecretSpecError::InquireError(other),
                })?;
            SecretBytes::from_utf8(entered)
        };

        if value.expose_secret().is_empty() {
            return Err(SecretSpecError::PromptValueEmpty(name.to_string()));
        }
        Ok(value)
    }

    /// Acquires a missing value for `prompt = true` and applies the primary
    /// provider's persistence policy. Storage providers persist by default,
    /// making the prompt a first-use provisioning step; explicitly ephemeral
    /// providers such as `null` return the answer only to this `run`.
    fn try_prompt_secret(
        &self,
        planned: &PlannedSecret,
        profile_name: &str,
    ) -> Result<SecretBytes> {
        let name = planned.name.as_str();
        let route = planned
            .route
            .as_ref()
            .expect("a prompted secret is provider-backed");
        let address = self.address_for_spec(
            planned,
            route.group_key(),
            &self.config.project.name,
            profile_name,
        )?;
        let addr = address.as_address();
        let backend = self.write_provider_for_route(route, Some(profile_name))?;
        let persistence = backend.prompted_value_persistence();

        // A durable answer is a write. Resolve and preview the exact target,
        // and reject a read-only destination, before asking the operator for a
        // value. Ephemeral providers explicitly bypass the write path.
        if persistence == ProducedValuePersistence::Persist {
            // Refused before anyone is asked: a person who answers a prompt
            // whose answer is then thrown away has been asked for nothing.
            self.ensure_produced_write_allowed(name)?;
            self.preflight_write(planned, profile_name, backend.as_ref())?;
        }

        // Named only when the answer is actually going to be stored there, so a
        // person is never shown a destination that will not receive it.
        let target_provider =
            (persistence == ProducedValuePersistence::Persist).then(|| backend.uri());
        let value = self.prompt_run_secret(name, profile_name, target_provider.as_deref())?;
        if persistence == ProducedValuePersistence::Ephemeral {
            if self.progress {
                eprintln!(
                    "{} {} - entered for this run without provider storage (profile: {})",
                    "✓".green(),
                    name,
                    profile_name
                );
            }
            return Ok(value);
        }

        let encoded_value = Self::encoded_for_storage(planned, &value);
        let stored_value = encoded_value.as_ref().unwrap_or(&value);
        let set_result = backend.set(addr, stored_value);
        self.audit_write_result(
            &set_result,
            name,
            profile_name,
            Some(backend.uri()),
            address.native(),
            None,
        );
        set_result?;
        self.sync_cache_after_write(planned, route, profile_name, stored_value);

        if self.progress {
            eprintln!(
                "{} {} - entered and saved to {} (profile: {})",
                "✓".green(),
                name,
                backend.name(),
                profile_name
            );
        }
        Ok(value)
    }

    /// The read-only error for a secret that plans no route: a `from` secret
    /// names the source to change, a composed one has no single source.
    fn derived_read_only(planned: &PlannedSecret) -> SecretSpecError {
        match planned.from() {
            Some(source) => SecretSpecError::DerivedSecretReadOnly {
                name: planned.name.clone(),
                from: source.to_string(),
            },
            None => SecretSpecError::ComposedSecretReadOnly(planned.name.clone()),
        }
    }

    /// Materialize logical bytes in the selected storage, or invoke the caller's
    /// explicit materializer. File-lease and custom failures never fall back to disk.
    fn materialize_secret_file(
        &self,
        secret: &[u8],
        suffix: Option<&str>,
        storage: &crate::file_lease::FileStorage,
    ) -> Result<(Option<crate::file_lease::SecretFile>, String)> {
        if let Some(materialize) = &self.as_path_materializer {
            let path = materialize(secret, suffix)?;
            if !path.is_absolute() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Custom as_path materializer must return an absolute path",
                )
                .into());
            }
            let path = path.into_os_string().into_string().map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Custom as_path materializer must return a UTF-8 path",
                )
            })?;
            return Ok((None, path));
        }

        let file = storage.materialize(secret, suffix)?;
        let path = file
            .path()
            .to_str()
            .ok_or_else(|| io::Error::other("Non-UTF-8 secret file path"))?
            .to_owned();
        Ok((Some(file), path))
    }

    /// Validates all secrets in the specification
    ///
    /// This method checks all secrets defined in the current profile (and default
    /// profile if different) and returns detailed information about their status.
    ///
    /// Uses batch fetching when possible to improve performance with providers
    /// that have high latency (like 1Password).
    ///
    /// # Returns
    ///
    /// A `ValidatedSecrets` containing the status of all secrets
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - The provider cannot be initialized
    /// - The specified profile doesn't exist
    /// - Storage operations fail
    ///
    /// # Example
    ///
    /// ```no_run
    /// use secretspec::Secrets;
    ///
    /// let mut spec = Secrets::load().unwrap();
    /// let result = spec.validate().unwrap();
    /// if let Ok(validated) = result {
    ///     println!("All required secrets are present!");
    /// }
    /// ```
    ///
    /// This public read/resolution entry point records exactly one `Check`
    /// audit event per call.
    pub fn validate(&self) -> Result<std::result::Result<ValidatedSecrets, ValidationErrors>> {
        self.validate_audited(true, Materialize::Values)
    }

    /// Load a generated Rust type, including prompting and conversion in the
    /// read audit outcome (0.21+). Temporary files transfer only on success.
    #[doc(hidden)]
    pub fn load_typed<T>(
        &self,
        prompt_missing: bool,
        convert: impl FnOnce(&HashMap<String, SecretBytes>) -> Result<T>,
    ) -> Result<Resolved<T>> {
        self.validate_audited_outcome_with(true, Materialize::Values, |outcome| {
            let validated = match outcome {
                Ok(validated) => validated,
                Err(errors) if prompt_missing && !errors.missing_required.is_empty() => {
                    self.ensure_secrets(None, None, true)?
                }
                Err(errors) => return Ok(Err(errors)),
            };
            let data = convert(&validated.resolved.secrets)?;
            Ok(Ok(validated.into_resolved(data)))
        })?
        .map_err(validation_failure)
    }

    /// Resolve every declared secret into a value-carrying [`ResolveResponse`],
    /// the authoritative output other-language SDKs consume over the C ABI.
    ///
    /// Unlike [`Self::validate`], the returned payload **carries secret
    /// values** (or, for `as_path` secrets, a path in the selected file storage).
    /// Treat its bytes as sensitive. When a required secret is missing the
    /// resolution failed: `secrets` is empty and `missing_required` is
    /// populated, mirroring the derive crate's `load()`.
    ///
    /// `as_path` files are handed to the embedding process so paths stay valid for
    /// the caller; this is a one-shot boundary and the caller owns their
    /// lifetime thereafter.
    /// Inline values must be UTF-8; use [`Self::resolve_bytes`] for arbitrary bytes.
    pub fn resolve(&self) -> Result<ResolveResponse> {
        self.resolve_impl(true, |name, value| {
            Ok(value.try_as_utf8_for(name)?.to_owned())
        })
    }

    /// Resolve inline values as arbitrary bytes (0.21+).
    ///
    /// Like [`Self::resolve`], but without converting inline values to text.
    /// `as_path` values return paths in the selected file storage.
    pub fn resolve_bytes(&self) -> Result<ResolveResponse<SecretBytes>> {
        self.resolve_impl(true, |_, value| Ok(value))
    }

    /// Like [`Self::resolve`], but value-free and side-effect-free: every
    /// `value`/`path` in the response is `None`, no `as_path` temp file is ever
    /// written, and no missing generatable secret is minted or stored. Structure
    /// and provenance (`as_path`, `source`, `source_provider`,
    /// `missing_optional`) are still populated. This backs the `no_values`
    /// request path, so a policy/preflight consumer gets the resolve shape
    /// without persisting a secret to disk or mutating a provider. Resolution
    /// still queries providers so provenance can be reported — a value may
    /// transit memory transiently to learn whether it is present — but nothing
    /// is materialized; a missing required secret still fails the same way as
    /// [`Self::resolve`]. For a value-free view that tolerates missing required
    /// secrets, use [`Self::report`].
    pub fn resolve_without_values(&self) -> Result<ResolveResponse> {
        self.resolve_impl(false, |name, value| {
            Ok(value.try_as_utf8_for(name)?.to_owned())
        })
    }

    /// Resolve one declared secret by name.
    ///
    /// [`Self::resolve`] answers "can this whole profile be satisfied", which is
    /// the wrong question for a consumer that needs a single secret: an
    /// unrelated missing required secret fails the call and yields nothing, even
    /// though the requested secret is sitting there. This resolves only `name`
    /// and the composition inputs it derives from, so no other declaration can
    /// fail it, and it separates the outcomes a batch resolve conflates — see
    /// [`NamedResolution`].
    ///
    /// The active profile and scope both apply. A secret the scope hides is
    /// reported as [`NamedResolution::Undeclared`]: it is not on the surface
    /// this session resolves, and reporting it as merely missing would leak that
    /// the scope hides it. Genuine provider and configuration failures (an
    /// undefined alias, an unreachable vault) stay errors instead of collapsing
    /// into a missing value.
    ///
    /// Whole-profile presence constraints (`at_least_one`, `exactly_one`) are
    /// not evaluated, matching the CLI's single-secret `get`: whether a group is
    /// satisfied is a property of the profile, and this read deliberately never
    /// looks at the rest of it.
    ///
    /// Like [`Self::resolve`], this carries the value, mints a generatable
    /// secret, and hands an `as_path` file to the embedding process so its path outlives
    /// the call. Treat the payload as sensitive.
    /// Inline values must be UTF-8; use [`Self::resolve_named_bytes`] for arbitrary bytes.
    ///
    /// Available since SecretSpec 0.19.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use secretspec::{NamedResolution, Secrets};
    ///
    /// let spec = Secrets::load().unwrap();
    /// match spec.resolve_named("DATABASE_URL").unwrap() {
    ///     NamedResolution::Resolved(secret) => println!("got {:?}", secret.source),
    ///     NamedResolution::Missing { required } => println!("missing (required: {required})"),
    ///     NamedResolution::Undeclared => println!("not declared in this profile"),
    /// }
    /// ```
    pub fn resolve_named(&self, name: &str) -> Result<NamedResolution> {
        self.resolve_named_within(name, Surface::Scoped, |name, value| {
            Ok(value.try_as_utf8_for(name)?.to_owned())
        })
    }

    /// Resolve one inline value as arbitrary bytes (0.21+).
    ///
    /// Uses the same scope, missing-value rules, and temporary-file lifetime
    /// as [`Self::resolve_named`], without requiring inline UTF-8.
    pub fn resolve_named_bytes(&self, name: &str) -> Result<NamedResolution<SecretBytes>> {
        self.resolve_named_within(name, Surface::Scoped, |_, value| Ok(value))
    }

    /// Read one inline secret as bytes (0.22+).
    ///
    /// Uses the same scope and missing-value outcomes as [`Self::resolve_named_bytes`].
    /// Returns an error if the secret or any dependency uses `as_path`, or if
    /// a missing value would require generation. Existing generated values can
    /// be read. This method skips provider cache updates and temporary file
    /// creation. Reads are still audited.
    pub fn resolve_named_bytes_read_only(
        &self,
        name: &str,
    ) -> Result<NamedResolution<SecretBytes>> {
        self.resolve_named_owned_within(
            name,
            Surface::Scoped,
            Materialize::ReadOnlyInline,
            |_, value| Ok(value),
        )?
        .into_embedded(self.detached_file_owner)
    }

    /// Named resolution retaining every materialized file owner, as the
    /// resolver sees it but without its caller attribution or prompting.
    #[cfg(test)]
    pub(crate) fn resolve_named_owned(&self, name: &str) -> Result<OwnedNamedResolution> {
        self.resolve_named_owned_within(
            name,
            Surface::Scoped,
            Materialize::Values,
            |name, value| Ok(value.try_as_utf8_for(name)?.to_owned()),
        )
    }

    /// Resolver-mode resolution with structured caller attribution scoped to the
    /// blocking worker that performs the read (0.21+).
    ///
    /// `interactive` decides whether a `prompt = true` declaration with no
    /// stored value may ask for one. It is true only when the session's client
    /// advertised that it can reach a person; otherwise the declaration is left
    /// to fail as unavailable rather than blocking on a question nobody will
    /// see.
    #[cfg(feature = "cli")]
    pub(crate) fn resolve_named_owned_for_ipc(
        &self,
        name: &str,
        purpose: IpcAuditPurpose,
        interactive: bool,
    ) -> Result<OwnedNamedResolution> {
        let materialize = if interactive {
            Materialize::IpcPrompt
        } else {
            Materialize::Values
        };
        with_ipc_audit_purpose(purpose, || {
            self.resolve_named_owned_within(name, Surface::Scoped, materialize, |name, value| {
                Ok(value.try_as_utf8_for(name)?.to_owned())
            })
        })
    }

    /// Inspect the scoped declaration without resolving providers or values.
    #[cfg(feature = "cli")]
    pub(crate) fn ipc_secret_as_path(&self, name: &str) -> Result<Option<bool>> {
        let profile = self.resolve_profile_name(None);
        if !Surface::Scoped
            .names(self, &profile)?
            .iter()
            .any(|item| item == name)
        {
            return Ok(None);
        }
        Ok(self
            .resolve_secret_config(name, Some(&profile))
            .map(|secret| secret.as_path.unwrap_or(false)))
    }

    /// Resolver-mode write of one declared name (0.21+).
    ///
    /// The value goes where a resolver read of the same name would look for it,
    /// so a consumer that stores and then resolves never has to model routing.
    /// The session's scope bounds this exactly as it bounds a read: a name the
    /// scope does not offer is not a name this session may write, which is why
    /// the surface is checked here rather than left to the CLI's unscoped rule.
    #[cfg(feature = "cli")]
    pub(crate) fn store_named_for_ipc(
        &self,
        name: &str,
        value: String,
        purpose: IpcAuditPurpose,
    ) -> Result<StoredSecret> {
        with_ipc_audit_purpose(purpose, || {
            self.require_ipc_surface(AuditAction::Set, name)?;
            // IPC carries text, so typed binary values use their declared
            // encoding just as they do in `set_text` and inline reads.
            self.store_secret_with_input(name, |_| Ok(SecretBytes::from_utf8(value)), true)
        })
    }

    /// Resolver-mode removal of one declared name's stored value (0.21+), under
    /// the same scope rule as [`Self::store_named_for_ipc`].
    #[cfg(feature = "cli")]
    pub(crate) fn delete_named_for_ipc(
        &self,
        name: &str,
        purpose: IpcAuditPurpose,
    ) -> Result<DeletedSecret> {
        with_ipc_audit_purpose(purpose, || {
            self.require_ipc_surface(AuditAction::Delete, name)?;
            self.delete_secret(name)
        })
    }

    /// Rejects a mutation of a name the session's scope does not offer, and
    /// audits the attempt the way a read of a hidden name is audited.
    #[cfg(feature = "cli")]
    fn require_ipc_surface(&self, action: AuditAction, name: &str) -> Result<()> {
        let profile_name = self.resolve_profile_name(None);
        let visible = match Surface::Scoped.names(self, &profile_name) {
            Ok(visible) => visible,
            Err(err) => {
                self.record_key_error(action, &profile_name, name, None, None, &err);
                return Err(err);
            }
        };
        if visible.iter().any(|declared| declared == name) {
            return Ok(());
        }
        let err = SecretSpecError::SecretNotFound(name.to_string());
        self.record_key_error(action, &profile_name, name, None, None, &err);
        Err(err)
    }

    /// Shared core of [`Self::resolve_named`] and [`Self::get`].
    ///
    /// They differ only in which surface decides that a name exists: the SDK
    /// resolves what the session exposes (a scope narrows it), while the CLI's
    /// `get` names one secret and has no `--scope`, so an ambient or configured
    /// scope must not hide a secret from it.
    fn resolve_named_within<T>(
        &self,
        name: &str,
        surface: Surface,
        convert: impl FnOnce(&str, SecretBytes) -> Result<T>,
    ) -> Result<NamedResolution<T>> {
        if self.as_path_materializer.is_some() {
            // Named compositions can contain paths from hidden dependencies.
            // NamedResolution cannot retain the callback that owns those paths.
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Custom as_path resources require a live owner and cannot be persisted",
            )
            .into());
        }
        self.resolve_named_owned_within(name, surface, Materialize::Values, convert)?
            .into_embedded(self.detached_file_owner)
    }

    fn resolve_named_owned_within<T>(
        &self,
        name: &str,
        surface: Surface,
        materialize: Materialize,
        convert: impl FnOnce(&str, SecretBytes) -> Result<T>,
    ) -> Result<OwnedNamedResolution<T>> {
        self.ensure_reason_for(AuditAction::Get, Some(name))?;
        let profile_name = self.resolve_profile_name(None);

        // Decide whether this surface offers the name at all, before any
        // provider is contacted.
        let visible = match surface.names(self, &profile_name) {
            Ok(visible) => visible,
            Err(err) => {
                self.record_key_error(AuditAction::Get, &profile_name, name, None, None, &err);
                return Err(err);
            }
        };
        if !visible.iter().any(|declared| declared == name) {
            // An attempted read of a name this surface does not offer is still
            // an attempted read, and is audited as one (matching how `set`
            // records an undefined secret). No provider can be attributed.
            let err = SecretSpecError::SecretNotFound(name.to_string());
            self.record_key_error(AuditAction::Get, &profile_name, name, None, None, &err);
            return Ok(OwnedNamedResolution::Undeclared);
        }

        // The target plus its transitive composition inputs: the same
        // least-access plan `get` builds, so an unrelated required secret is
        // never read and can never fail this call.
        let names = self.composed_dependency_names(name, &profile_name);
        let plan = match self.build_plan_from_names(profile_name.clone(), names) {
            Ok(plan) => plan,
            Err(err) => {
                self.record_key_error(AuditAction::Get, &profile_name, name, None, None, &err);
                return Err(err);
            }
        };
        // No output filter: the dependency closure has to resolve, and a filter
        // would additionally enable the whole-profile constraint checks that a
        // single-secret read does not own.
        let mut read_addresses = HashMap::new();
        let outcome = match self.execute_plan(&plan, materialize, None, Some(&mut read_addresses)) {
            Ok(outcome) => outcome,
            Err(err) => {
                let reference = read_addresses.get(name);
                self.record_key_error(AuditAction::Get, &profile_name, name, None, reference, &err);
                return Err(err);
            }
        };
        // Exactly the coordinates the read reached, never the declared ones: an
        // alias `ref` template resolves to a different address per provider, and
        // a read served from cache addressed no authoritative store at all.
        let reference = read_addresses.get(name);

        match outcome {
            Ok(mut validated) => {
                // Cloned so the entry outlives the `&mut` borrow that persisting
                // the temp files needs.
                let entry = validated
                    .resolution
                    .iter()
                    .find(|entry| entry.name == name)
                    .expect("the planned target always has a resolution entry")
                    .clone();
                if entry.status != ResolutionStatus::Resolved {
                    self.record(
                        AuditAction::Get,
                        &profile_name,
                        AuditOutcome::Missing,
                        AuditFields {
                            key: Some(name),
                            reference,
                            ..Default::default()
                        },
                    );
                    return Ok(OwnedNamedResolution::Missing {
                        required: entry.required,
                    });
                }

                let raw = validated
                    .resolved
                    .secrets
                    .remove(name)
                    .expect("a Resolved entry always has a value");
                let converted = if entry.as_path {
                    raw.try_as_utf8_for(name)
                        .map(|path| (None, Some(path.to_owned())))
                } else {
                    convert(name, raw).map(|value| (Some(value), None))
                };
                let (value, path) = match converted {
                    Ok(converted) => converted,
                    Err(err) => {
                        self.record_key_error(
                            AuditAction::Get,
                            &profile_name,
                            name,
                            None,
                            reference,
                            &err,
                        );
                        return Err(err);
                    }
                };

                self.record(
                    AuditAction::Get,
                    &profile_name,
                    if entry.default_applied {
                        AuditOutcome::Default
                    } else {
                        AuditOutcome::Found
                    },
                    AuditFields {
                        key: Some(name),
                        provider_uri: entry.source_provider.clone(),
                        reference,
                        ..Default::default()
                    },
                );
                let source = resolved_source(&entry);
                let source_provider = entry.source_provider;
                let expires_at_unix_ms = validated.secret_expiries.remove(name);
                let refresh_at_unix_ms = validated.refreshes.remove(name);
                let revision = validated.revisions.remove(name);
                let mut supporting_files = std::mem::take(&mut validated.temp_files);
                if entry.as_path {
                    // Every resolution branch materializes an `as_path` value
                    // through `insert_resolved`, so the owner is expected to be
                    // present. This stays an error rather than a panic because
                    // it runs inside the public SDK entry point and the resolver's
                    // blocking worker, where every other failure is recoverable.
                    let target = supporting_files
                        .iter()
                        .position(|file| {
                            Some(file.path().to_string_lossy().as_ref()) == path.as_deref()
                        })
                        .ok_or_else(|| {
                            SecretSpecError::ProviderOperationFailed(format!(
                                "secret '{name}' is declared `as_path` but its resolved value has \
                                 no retained file owner"
                            ))
                        })?;
                    let file = supporting_files.swap_remove(target);
                    Ok(OwnedNamedResolution::File {
                        file,
                        source,
                        source_provider,
                        expires_at_unix_ms,
                        refresh_at_unix_ms,
                        revision,
                        supporting_files,
                    })
                } else {
                    Ok(OwnedNamedResolution::Value {
                        value: value.expect("inline value was converted"),
                        source,
                        source_provider,
                        expires_at_unix_ms,
                        refresh_at_unix_ms,
                        revision,
                        supporting_files,
                    })
                }
            }
            Err(errors) => {
                // Constraints are skipped for this partial plan, so a violation
                // here would mean the resolver changed its mind about that;
                // surface it rather than reporting a missing value.
                if !errors.constraint_violations.is_empty() {
                    let err = SecretSpecError::ValidationFailed(Box::new(errors));
                    self.record_key_error(
                        AuditAction::Get,
                        &profile_name,
                        name,
                        None,
                        reference,
                        &err,
                    );
                    return Err(err);
                }
                // The target is missing; a composed target whose input is
                // missing reports against the target, which is what the caller
                // asked about.
                let required = errors
                    .resolution
                    .iter()
                    .find(|entry| entry.name == name)
                    .is_none_or(|entry| entry.required);
                self.record(
                    AuditAction::Get,
                    &profile_name,
                    AuditOutcome::Missing,
                    AuditFields {
                        key: Some(name),
                        reference,
                        ..Default::default()
                    },
                );
                Ok(OwnedNamedResolution::Missing { required })
            }
        }
    }

    /// Shared core of [`Self::resolve`]/[`Self::resolve_without_values`].
    /// `include_values` gates whether resolved secret values are copied into the
    /// response and, in turn, whether the underlying pass mints generated
    /// secrets and writes `as_path` temp files at all.
    fn resolve_impl<T>(
        &self,
        include_values: bool,
        convert: impl Fn(&str, SecretBytes) -> Result<T>,
    ) -> Result<ResolveResponse<T>> {
        let materialize = if include_values {
            Materialize::Values
        } else {
            Materialize::None
        };
        let outcome = self.validate_audited_with(true, materialize, |mut validated| {
            let mut secrets = BTreeMap::new();
            for entry in &validated.resolution {
                if entry.status != ResolutionStatus::Resolved {
                    continue;
                }
                let source = resolved_source(entry);
                // Only copy the secret value out when the caller wants it;
                // otherwise the bytes never enter the response.
                let (value, path) = if !include_values {
                    (None, None)
                } else {
                    let raw = validated
                        .resolved
                        .secrets
                        .remove(&entry.name)
                        .expect("a Resolved entry always has a value");
                    if entry.as_path {
                        (None, Some(raw.try_as_utf8_for(&entry.name)?.to_owned()))
                    } else {
                        (Some(convert(&entry.name, raw)?), None)
                    }
                };
                secrets.insert(
                    entry.name.clone(),
                    ResolvedSecret {
                        value,
                        path,
                        as_path: entry.as_path,
                        source,
                        source_provider: entry.source_provider.clone(),
                    },
                );
            }

            let file_lease_id = if include_values {
                crate::file_lease::retain_group(
                    validated.keep_files_for(self.detached_file_owner)?,
                )?
            } else {
                None
            };
            let mut missing_optional = validated.missing_optional.clone();
            missing_optional.sort();

            Ok(ResolveResponse {
                file_lease_id,
                schema_version: RESOLVE_SCHEMA_VERSION,
                provider: validated.resolved.provider.clone(),
                profile: validated.resolved.profile.clone(),
                scope: self.resolve_scope_name(None),
                secrets,
                missing_required: Vec::new(),
                missing_optional,
            })
        })?;
        match outcome {
            Ok(response) => Ok(response),
            Err(errors) => {
                if !errors.constraint_violations.is_empty() {
                    return Err(SecretSpecError::ValidationFailed(Box::new(errors)));
                }
                let mut missing_required = errors.missing_required.clone();
                missing_required.sort();
                let mut missing_optional = errors.missing_optional.clone();
                missing_optional.sort();
                Ok(ResolveResponse {
                    file_lease_id: None,
                    schema_version: RESOLVE_SCHEMA_VERSION,
                    provider: errors.provider.clone(),
                    profile: errors.profile.clone(),
                    scope: self.resolve_scope_name(None),
                    secrets: BTreeMap::new(),
                    missing_required,
                    missing_optional,
                })
            }
        }
    }

    /// Resolve every declared secret into a value-free [`ResolutionReport`]:
    /// per-secret status (resolved / missing-required / missing-optional) plus
    /// provenance, never a value. Unlike [`Self::resolve`], a missing required
    /// secret is reported as a `MissingRequired` status rather than failing the
    /// call, so this is the inventory/preflight view: it answers "what is
    /// declared and how would each secret resolve" even for a profile whose
    /// secrets the caller cannot fully provide. It is the same report the CLI
    /// surfaces as `check --json` / `check --explain`, exposed to the SDKs.
    ///
    /// This pass is value-free and side-effect-free: it never mints or stores a
    /// generatable secret and never writes an `as_path` temp file. A secret that
    /// *would* be generated on a real resolve is reported as resolved
    /// (`generated`) when generation is how its value is meant to appear — an
    /// optional secret, or a store that never retains a generated value. A
    /// required secret whose store keeps what it mints is reported
    /// `MissingRequired` until a pass actually provisions it, so this preflight
    /// never reports a value the store does not hold.
    pub fn report(&self) -> Result<ResolutionReport> {
        let mut report = match self.validate_audited(true, Materialize::None)? {
            Ok(validated) => validated.report(),
            Err(errors) => errors.report(),
        };
        // Surface the active scope so `check --json`/`--explain` shows the scoped
        // surface it resolved against; `None` (unscoped) is omitted from output.
        report.scope = self.resolve_scope_name(None);
        Ok(report)
    }

    /// Resolves all secrets. `emit_check` controls whether this pass records a
    /// `Check` audit event.
    ///
    /// Top-level reads ([`Self::validate`], `check`) pass `true`. Internal
    /// re-validations inside [`Self::ensure_secrets`] and the `run` resolver pass
    /// `false`, so one user action does not also emit a `Check`. The trade-off:
    /// a direct
    /// `ensure_secrets` call (rare; not the path `secretspec-derive` uses) does
    /// not emit a `Check` read event, though any writes it performs are audited.
    ///
    /// `materialize` gates value production, generated-secret persistence,
    /// `as_path` files, and run-only prompting for missing values.
    /// [`Materialize::None`] runs the same provider resolution without those
    /// effects; see [`Materialize`].
    fn validate_audited(
        &self,
        emit_check: bool,
        materialize: Materialize,
    ) -> Result<std::result::Result<ValidatedSecrets, ValidationErrors>> {
        self.validate_audited_with(emit_check, materialize, Ok)
    }

    /// Include consumer conversion in the read audit outcome. Text conversion
    /// failures must be recorded before a response is reported as successful.
    fn validate_audited_with<T>(
        &self,
        emit_check: bool,
        materialize: Materialize,
        finish: impl FnOnce(ValidatedSecrets) -> Result<T>,
    ) -> Result<std::result::Result<T, ValidationErrors>> {
        self.validate_audited_outcome_with(emit_check, materialize, |outcome| match outcome {
            Ok(validated) => finish(validated).map(Ok),
            Err(errors) => Ok(Err(errors)),
        })
    }

    fn validate_audited_outcome_with<T>(
        &self,
        emit_check: bool,
        materialize: Materialize,
        finish: impl FnOnce(
            std::result::Result<ValidatedSecrets, ValidationErrors>,
        ) -> Result<std::result::Result<T, ValidationErrors>>,
    ) -> Result<std::result::Result<T, ValidationErrors>> {
        // Enforce the reason policy. For the top-level read (`emit_check`) a denial
        // is itself audited; internal re-validations (emit_check=false) re-check the
        // gate silently, since the reason is already present by the time they run.
        if emit_check {
            self.ensure_reason_for(AuditAction::Check, None)?;
        } else {
            self.ensure_reason()?;
        }

        let profile_name = self.resolve_profile_name(None);
        // The *visible* set (scope ∩ profile, or the whole profile when no scope
        // is active) is what the action exposes and audits. Resolved once; its
        // sorted names are the audit keys, and — when unscoped — the plan's input
        // directly.
        let visible_result = self.resolve_profile_secret_names(Some(&profile_name));
        let visible: Vec<String> = visible_result.as_ref().ok().cloned().unwrap_or_default();

        // When a scope is active, resolution must additionally fetch the
        // composed-secret dependency closure of the visible set (an in-scope
        // `DATABASE_URL` may reference out-of-scope `DB_USER`/`DB_PASSWORD`), then
        // filter the output back to `visible` so those inputs resolve without
        // being exposed. Unscoped, the closure equals the whole profile, so the
        // worklist is just `visible` and nothing is filtered.
        // Unscoped, `visible` moves into the worklist rather than being cloned:
        // there is no filter to build from it afterwards.
        let scoped = self.resolve_scope_name(None).is_some();
        let (worklist, output_filter): (Vec<String>, Option<HashSet<String>>) = if scoped {
            let worklist = self.accessed_names(&profile_name, &visible);
            (worklist, Some(visible.into_iter().collect()))
        } else {
            (visible, None)
        };

        // Keys for the single read-audit event, computed before any planning can
        // fail (e.g. on an undefined alias) so a failed read is still attributed
        // to every secret it attempted; they stay empty only if the
        // profile/scope itself fails to resolve. This is the *accessed* set, not
        // the visible one: the audit answers "what was read from a provider",
        // and a hidden composition input is read even though it is never
        // exposed. Recording only the visible names would understate provider
        // access, which is the one thing the log exists to capture. Cloned only
        // when auditing is on, like the other event sites.
        let audit_keys: Vec<String> = if self.audit.is_some() {
            worklist.clone()
        } else {
            Vec::new()
        };

        // Decide the whole plan up front (pure, no I/O), then execute it. Each
        // step returns `Result`, so *any* error — an undefined alias, an
        // unsupported `ref` coordinate, a fallback-chain outage, a report-URI
        // failure — is captured in `result` and recorded as the single `Check`
        // event below rather than escaping unaudited. `record` is a no-op when
        // auditing is off.
        let result: Result<std::result::Result<T, ValidationErrors>> = visible_result
            .and_then(|_| self.build_plan_from_names(profile_name.clone(), worklist))
            .and_then(|plan| self.execute_plan(&plan, materialize, output_filter.as_ref(), None))
            .and_then(finish);

        // Record exactly one `Check` event for the whole batch when this is a
        // top-level read, regardless of how the resolution exited — so a failed
        // attempt (bad alias, fallback-chain error, report-URI failure) is audited
        // too, not only success/missing. `record` is a no-op when auditing is off.
        if emit_check {
            let (outcome, error_kind) = match &result {
                Ok(Ok(_)) => (AuditOutcome::Found, None),
                Ok(Err(_)) => (AuditOutcome::Missing, None),
                Err(e) => (AuditOutcome::Error, Some(e.kind())),
            };
            self.record(
                AuditAction::Check,
                &profile_name,
                outcome,
                AuditFields {
                    keys: &audit_keys,
                    error_kind,
                    ..Default::default()
                },
            );
        }

        result
    }

    /// The target plus its transitive declared dependencies, sorted for a
    /// deterministic, least-access `get` plan.
    fn composed_dependency_names(&self, target: &str, profile_name: &str) -> Vec<String> {
        fn visit(
            name: &str,
            profile: &crate::compiled_spec::CompiledProfile,
            names: &mut HashSet<String>,
        ) {
            if !names.insert(name.to_string()) {
                return;
            }
            for dependency in profile.secrets[name].dependencies() {
                visit(dependency, profile, names);
            }
        }

        let profile = self
            .manifest
            .profile(profile_name)
            .expect("profile is validated before dependency planning");
        let mut names = HashSet::new();
        visit(target, profile, &mut names);
        let mut names: Vec<String> = names.into_iter().collect();
        names.sort();
        names
    }

    /// Replace missing derived nodes with the unresolved provider-backed leaves
    /// a user can actually set. This also permits an optional leaf to be
    /// prompted when a required composition depends on it.
    fn promptable_missing_names(
        &self,
        errors: &ValidationErrors,
        profile_name: &str,
    ) -> Vec<String> {
        let statuses: HashMap<&str, &ResolutionStatus> = errors
            .resolution
            .iter()
            .map(|entry| (entry.name.as_str(), &entry.status))
            .collect();
        let fetched_from_provider: HashSet<&str> = errors
            .resolution
            .iter()
            .filter(|entry| entry.source_provider.is_some())
            .map(|entry| entry.name.as_str())
            .collect();
        let profile = self
            .manifest
            .profile(profile_name)
            .expect("profile is validated before prompting");

        fn visit(
            name: &str,
            profile: &crate::compiled_spec::CompiledProfile,
            statuses: &HashMap<&str, &ResolutionStatus>,
            fetched_from_provider: &HashSet<&str>,
            promptable: &mut HashSet<String>,
        ) {
            let secret = &profile.secrets[name];
            // A stored typed value can be fetched successfully but remain
            // unresolved because a credential is missing. It is a dependency
            // node in that state, not a missing leaf: prompting for it would
            // overwrite the archive that is already present.
            if secret
                .config
                .typed_contract()
                .is_some_and(|contract| contract.is_stored())
                && fetched_from_provider.contains(name)
            {
                for (_, credential) in secret.config.credential_secrets() {
                    if statuses.get(credential).copied() != Some(&ResolutionStatus::Resolved) {
                        visit(
                            credential,
                            profile,
                            statuses,
                            fetched_from_provider,
                            promptable,
                        );
                    }
                }
                return;
            }
            if !secret.config.is_derived() {
                promptable.insert(name.to_string());
                return;
            }
            for dependency in secret.dependencies() {
                if statuses.get(dependency).copied() != Some(&ResolutionStatus::Resolved) {
                    visit(
                        dependency,
                        profile,
                        statuses,
                        fetched_from_provider,
                        promptable,
                    );
                }
            }
        }

        let mut promptable = HashSet::new();
        for name in &errors.missing_required {
            visit(
                name,
                profile,
                &statuses,
                &fetched_from_provider,
                &mut promptable,
            );
        }
        let mut promptable: Vec<String> = promptable.into_iter().collect();
        promptable.sort();
        promptable
    }

    /// The secrets an interactive resolution may prompt the operator for: the
    /// promptable missing leaves ([`Self::promptable_missing_names`]), restricted
    /// to the visible set when a scope is active.
    ///
    /// The restriction is load-bearing. A missing out-of-scope composition
    /// dependency reaches `promptable_missing_names` because the visible-only
    /// resolution list makes its status look unresolved, so the raw set descends
    /// into hidden leaves. Prompting for those would disclose a hidden secret's
    /// name (and overwrite an already-present value on entry), breaking the scope
    /// guarantee. When a scope is active the operator may therefore be prompted
    /// only for secrets the scope itself exposes; unscoped, nothing is filtered.
    pub(crate) fn scoped_promptable_missing(
        &self,
        errors: &ValidationErrors,
        profile_name: &str,
    ) -> Result<Vec<String>> {
        let mut missing = self.promptable_missing_names(errors, profile_name);
        if self.resolve_scope_name(None).is_some() {
            let visible: HashSet<String> = self
                .resolve_profile_secret_names(Some(profile_name))?
                .into_iter()
                .collect();
            missing.retain(|name| visible.contains(name));
        }
        Ok(missing)
    }

    /// What a provider diagnostic may call `name` under `output_filter`.
    ///
    /// A scoped resolution fetches the composed-secret dependencies of the
    /// visible set and then drops them from the output, so the consumer never
    /// receives their values. Naming one in a warning would hand over exactly
    /// what the filter removed, which is why prompting is filtered the same way
    /// (see [`Self::scoped_promptable_missing`]). The real name is still what
    /// the read is addressed by; only the text a human sees changes.
    ///
    /// Unfiltered (no scope active), every name is its own label.
    ///
    /// This governs secretspec's own diagnostics. A provider's error string is
    /// authored by the provider and may still embed the address it searched.
    pub(crate) fn diagnostic_secret_name<'a>(
        name: &'a str,
        output_filter: Option<&HashSet<String>>,
    ) -> &'a str {
        match output_filter {
            Some(filter) if !filter.contains(name) => HIDDEN_SECRET_LABEL,
            _ => name,
        }
    }

    /// Rejects a `ref` routed at exactly one store that cannot honor its
    /// coordinates. Run per primary-store group right after the provider is
    /// built and before any fetch is spawned, so the definite error surfaces up
    /// front (and, in the value-free report, without a fetch at all).
    ///
    /// A single store is consulted when the route has no fallback — an
    /// override, a single-provider chain, or the default provider — so no other
    /// store could answer instead. A `ref` on a multi-store chain is
    /// deliberately skipped: its coordinates are validated per store as the
    /// chain is walked at read time, so a coordinate a later store cannot
    /// express never blocks a primary that can.
    ///
    /// [`Provider::resolve_coords`](crate::provider::Provider::resolve_coords)
    /// reads the provider's declared supported coordinates and does no I/O for
    /// a native address.
    fn check_single_store_ref_coords(
        &self,
        provider_spec: Option<&str>,
        group: &[&PlannedSecret],
        provider: &dyn ProviderTrait,
        project: &str,
        profile: &str,
    ) -> Result<()> {
        for planned in group {
            // Only the routes that consult exactly one store; a chain with a
            // fallback defers coordinate checking to per-store read time.
            // (Groups never contain a routeless composed secret.)
            let Some(route) = &planned.route else {
                continue;
            };
            if route.fallback_specs().is_some() {
                continue;
            }
            let address = self.address_for_spec(planned, provider_spec, project, profile)?;
            if address.native().is_some() {
                provider.resolve_coords(address.as_address())?;
            }
        }
        Ok(())
    }

    /// Executes a [`ResolutionPlan`]: the I/O half of resolution.
    ///
    /// Consumes the plan's already-decided groups, routes, and addresses — it
    /// derives nothing itself. It builds a provider per primary-store group,
    /// fetches the groups concurrently, then walks each secret: a primary hit is
    /// recorded; a miss falls through the secret's resolved fallback chain, then
    /// its compiled missing-value policy (prompt, generation, default, or
    /// absence). A
    /// primary that *errored* (rather than merely lacked the secret) with no
    /// fallback to try surfaces that error instead of a spurious "missing", so a
    /// machine consumer can tell an outage from an unprovisioned secret.
    ///
    /// `materialize` gates values and their effects. [`Materialize::Run`] also
    /// enables explicit missing-value prompts; [`Materialize::None`] skips all value
    /// production, provider/cache writes, and temp files.
    ///
    /// `read_addresses` collects the native coordinates each secret was actually
    /// read from, for the callers that audit a single secret. A cache hit
    /// contributes nothing: the authoritative coordinates were not consulted, so
    /// recording them would overstate what the read touched.
    fn execute_plan(
        &self,
        plan: &ResolutionPlan,
        materialize: Materialize,
        output_filter: Option<&HashSet<String>>,
        read_addresses: Option<&mut HashMap<String, NativeAddress>>,
    ) -> ExecutionResult {
        ResolutionExecution::new(self, plan, materialize, output_filter, read_addresses).run()
    }

    /// Runs a command with secrets injected as environment variables
    ///
    /// This method validates that all required secrets are present, then runs
    /// the specified command with all secrets injected as environment variables.
    /// Starting in 0.22, exact secret values are masked in child stdout and stderr
    /// automatically for every resolved secret.
    /// Filtering uses pipes and may change terminal detection and buffering.
    ///
    /// # Arguments
    ///
    /// * `command` - The command and arguments to run
    /// * `provider_arg` - Optional provider to use
    /// * `profile` - Optional profile to use
    ///
    /// # Returns
    ///
    /// This method executes the command and exits with the command's exit code.
    /// Returns an error if validation fails, the command cannot be started, or
    /// output filtering or forwarding fails.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - No command is specified
    /// - Required secrets are missing
    /// - The command cannot be executed
    /// - Child output cannot be filtered or forwarded (0.22+)
    ///
    /// # Example
    ///
    /// ```no_run
    /// use secretspec::Secrets;
    ///
    /// let mut spec = Secrets::load().unwrap();
    /// spec.run(vec!["npm".to_string(), "start".to_string()]).unwrap();
    /// ```
    pub fn run(&self, command: Vec<String>) -> Result<()> {
        self.run_with_config_env(command, ConfigEnv::Inherit)
    }

    pub(crate) fn run_with_config_env(
        &self,
        command: Vec<String>,
        config_env: ConfigEnv,
    ) -> Result<()> {
        self.ensure_reason_for(AuditAction::Run, None)?;
        let exit_code = self.run_command_with_config_env(command, config_env)?;
        std::process::exit(exit_code);
    }

    #[cfg(test)]
    pub(crate) fn run_command(&self, command: Vec<String>) -> Result<i32> {
        self.run_command_with_config_env(command, ConfigEnv::Inherit)
    }

    /// Runs a command with secrets injected and returns its exit code.
    ///
    /// Splitting this out from [`Self::run`] ensures that any temporary files
    /// backing `as_path` secrets are dropped (and removed from disk) before
    /// `std::process::exit` is called — `exit` does not run destructors.
    fn run_command_with_config_env(
        &self,
        command: Vec<String>,
        config_env: ConfigEnv,
    ) -> Result<i32> {
        if command.is_empty() {
            return Err(SecretSpecError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "No command specified. Usage: secretspec run -- <command> [args...]",
            )));
        }

        // Resolve all secrets for this invocation. Run mode may acquire dynamic
        // credentials and ask for an explicitly `prompt = true` value;
        // the prompt backend uses the controlling terminal and leaves the
        // child's inherited stdin untouched.
        // `validation_result` owns the temp files for `as_path` secrets and
        // must stay alive until the child process has terminated.
        let resolution = self
            .validate_audited(false, Materialize::Run)
            .and_then(|result| result.map_err(validation_failure))
            .and_then(|mut validated| {
                let matcher =
                    crate::redaction::Matcher::new(std::mem::take(&mut validated.redactions))?;
                let values = validated
                    .resolved
                    .secrets
                    .iter()
                    .map(|(key, secret)| {
                        secret
                            .try_as_env_value_for(key)
                            .map(|value| (key.clone(), value.to_owned()))
                    })
                    .collect::<Result<Vec<_>>>()?;
                Ok((validated, values, matcher))
            });
        let (validation_result, env_vars, matcher) = match resolution {
            Ok(v) => v,
            Err(e) => {
                // Record the attempt even when validation fails and the command
                // never runs, so a failed/blocked run is still auditable.
                self.record(
                    AuditAction::Run,
                    &self.resolve_profile_name(None),
                    AuditOutcome::Error,
                    AuditFields {
                        command: Some(&command[0]),
                        error_kind: Some(e.kind()),
                        ..Default::default()
                    },
                );
                return Err(e);
            }
        };

        // When a scope is active, the secrets it does not admit must not reach
        // the child even if the parent already holds them (a devenv shell, a
        // prior `eval "$(secretspec export)"`). Computed here and stripped at the
        // `Command` level below — filtering the overlay map is not enough, since
        // the child inherits the real parent environment by default. Resolution
        // already validated the scope (`ensure_secrets` above), so this cannot
        // fail on an unknown scope here.
        let excluded = self.scope_excluded_names()?;
        let config_excluded = config_env.removed_names();
        // Record which secrets were injected into which command (argv[0] only —
        // arguments may contain secrets). Keys are computed before the spawn but
        // the event is emitted after it so the outcome reflects whether the
        // command actually started.
        let keys: Vec<String> = if self.audit.is_some() {
            let mut keys: Vec<String> = validation_result
                .resolved
                .secrets
                .keys()
                .filter(|key| !config_excluded.contains(&key.as_str()))
                .cloned()
                .collect();
            keys.sort();
            keys
        } else {
            Vec::new()
        };

        let mut cmd = Command::new(&command[0]);
        cmd.args(&command[1..]);
        // Command preserves inherited OS strings and applies native key comparison
        // on Windows. Remove authentication inputs before overlaying application values.
        for issuance in &validation_result.issued {
            for name in &issuance.bootstrap_env_names {
                cmd.env_remove(name);
            }
        }
        cmd.envs(env_vars);
        // `env_remove` overrides inheritance, so a scope-excluded secret the
        // parent exported is unset in the child rather than merely left out of
        // the overlay. No-ops when no scope is active (`excluded` is empty).
        for key in &excluded {
            cmd.env_remove(key);
        }
        // Apply after the secret overlay so these names are absent even when
        // declared as application secrets. Only the spawned child is changed;
        // this invocation and provider subprocesses retain their configuration.
        for key in config_excluded {
            cmd.env_remove(key);
        }

        // Set up Unix signal handling before `spawn`: when SecretSpec is PID 1,
        // the kernel ignores terminating signals with their default disposition,
        // and any signal received in a post-spawn setup window would be lost.
        #[cfg(unix)]
        let mut signal_forwarder = ChildSignalForwarder::prepare()?;

        let mut deadline = validation_result
            .issued
            .iter()
            .filter_map(|issuance| issuance.deadline)
            .reduce(crate::supervision::RunDeadline::combine);
        if let Some(deadline) = &mut deadline
            && let Some(expiry) = validation_result.secret_expiries.values().min()
        {
            deadline.limit_to(*expiry)?;
        }

        if matcher.is_some() || deadline.is_some() {
            let status = crate::redaction::run(cmd, matcher, deadline, |spawned| {
                // Do PID-dependent setup before potentially blocking audit I/O.
                let initialized = if let Ok(pid) = &spawned {
                    #[cfg(unix)]
                    signal_forwarder.start(*pid);
                    validation_result.handoff_files_to(*pid)
                } else {
                    Ok(())
                };
                self.record(
                    AuditAction::Run,
                    &validation_result.resolved.profile,
                    if spawned.is_ok() {
                        AuditOutcome::Started
                    } else {
                        AuditOutcome::Error
                    },
                    AuditFields {
                        keys: &keys,
                        command: Some(&command[0]),
                        error_kind: spawned.as_ref().err().map(|_| "io"),
                        ..Default::default()
                    },
                );
                initialized
            })?;
            return Ok(command_exit_code(status));
        }

        // Spawn (rather than `status`) so the Run event is recorded the moment the
        // child starts, before the potentially long-running wait. A long-lived
        // command (e.g. a dev server) would otherwise not be logged until it exits,
        // and would be lost entirely if secretspec were killed first. A failure to
        // start is recorded as an error. `Child::wait` closes stdin and inherits
        // stdio just like `Command::status`, so behavior is otherwise unchanged.
        let child = cmd.spawn();
        let (outcome, error_kind) = match &child {
            Ok(_) => (AuditOutcome::Started, None),
            Err(_) => (AuditOutcome::Error, Some("io")),
        };
        // `record` is a no-op when auditing is off, so no `self.audit.is_some()`
        // guard is needed here (the `keys` collection above is still guarded to
        // skip the sort).
        self.record(
            AuditAction::Run,
            &validation_result.resolved.profile,
            outcome,
            AuditFields {
                keys: &keys,
                command: Some(&command[0]),
                error_kind,
                ..Default::default()
            },
        );

        let mut child = child?;
        #[cfg(unix)]
        signal_forwarder.start(child.id());

        if let Err(error) = validation_result.handoff_files_to(child.id()) {
            // A very short-lived consumer can exit before handoff is acknowledged.
            if let Some(status) = child.try_wait()? {
                return Ok(command_exit_code(status));
            }
            let _ = child.kill();
            let _ = child.wait();
            return Err(error.into());
        }

        let status = child.wait()?;
        Ok(command_exit_code(status))
    }

    /// Resolves every secret for the active profile and emits them in `format`,
    /// without executing a command. This is the non-interactive, scripting
    /// counterpart to [`Secrets::run`]: it never prompts and errors when a
    /// required secret is missing, so CI can gate on it.
    ///
    /// Temporary files are persisted for the caller to clean up. With opt-in
    /// file leases (0.22+), paths are handed to the caller's process instead.
    ///
    /// Output is written to `out` rather than directly to stdout, so an SDK/FFI
    /// caller can capture the formatted bytes and a broken pipe surfaces as a
    /// returned error (and is audited) instead of a panic. The CLI passes a
    /// locked stdout handle.
    pub fn export(&self, format: ExportFormat, out: &mut dyn io::Write) -> Result<()> {
        self.ensure_reason_for(AuditAction::Export, None)?;
        let profile = self.resolve_profile_name(None);

        let mut validated = match self.ensure_secrets(None, None, false) {
            Ok(v) => v,
            Err(e) => {
                self.record(
                    AuditAction::Export,
                    &profile,
                    AuditOutcome::Error,
                    AuditFields {
                        error_kind: Some(e.kind()),
                        ..Default::default()
                    },
                );
                return Err(e);
            }
        };

        if let Err(err) = validated
            .resolved
            .secrets
            .iter()
            .try_for_each(|(key, value)| value.try_as_utf8_for(key).map(|_| ()))
        {
            self.record(
                AuditAction::Export,
                &profile,
                AuditOutcome::Error,
                AuditFields {
                    error_kind: Some(err.kind()),
                    ..Default::default()
                },
            );
            return Err(err);
        }

        // Complete ownership handoff before exposing paths to the consumer.
        if let Err(e) = validated.keep_files_for(self.detached_file_owner) {
            let err = SecretSpecError::Io(e);
            self.record(
                AuditAction::Export,
                &validated.resolved.profile,
                AuditOutcome::Error,
                AuditFields {
                    error_kind: Some(err.kind()),
                    ..Default::default()
                },
            );
            return Err(err);
        }

        // Deterministic key order regardless of HashMap iteration. Values are
        // borrowed (not copied) out of the resolved map, so secret material is
        // not duplicated into a second set of heap buffers.
        let mut entries: Vec<(&str, &str)> = validated
            .resolved
            .secrets
            .iter()
            .map(|(key, value)| {
                (
                    key.as_str(),
                    value
                        .try_as_utf8()
                        .expect("export text was validated above"),
                )
            })
            .collect();
        entries.sort_by(|(a, _), (b, _)| a.cmp(b));

        let keys: Vec<String> = if self.audit.is_some() {
            entries.iter().map(|(key, _)| key.to_string()).collect()
        } else {
            Vec::new()
        };

        let result = write_export(format, &entries, out);
        self.record(
            AuditAction::Export,
            &validated.resolved.profile,
            if result.is_ok() {
                AuditOutcome::Found
            } else {
                AuditOutcome::Error
            },
            AuditFields {
                keys: &keys,
                error_kind: result.as_ref().err().map(|e| e.kind()),
                ..Default::default()
            },
        );
        result?;

        Ok(())
    }
}

fn validate_provider_credential_name(name: &str) -> Result<()> {
    let mut chars = name.chars();
    if name.len() > 256
        || !matches!(chars.next(), Some('a'..='z'))
        || chars.any(|character| !matches!(character, 'a'..='z' | '0'..='9' | '_'))
    {
        return Err(SecretSpecError::ProviderOperationFailed(format!(
            "invalid provider credential name '{name}'"
        )));
    }
    Ok(())
}

/// Output format for [`Secrets::export`]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
#[cfg_attr(feature = "cli", derive(clap::ValueEnum))]
pub enum ExportFormat {
    /// `export KEY='value'` lines for `eval "$(secretspec export)"`
    #[default]
    Shell,
    /// `KEY=value` lines in dotenv syntax
    Dotenv,
    /// A single JSON object mapping each secret name to its value
    Json,
    /// GitHub/Forgejo Actions `$GITHUB_ENV` file plus `::add-mask::` on stdout
    Gha,
}

/// Write entries (pre-sorted by key) to `out` in the given format. Writing to
/// an injected sink (rather than `print!`) lets an SDK caller capture the bytes
/// and turns a broken pipe into a returned error instead of a panic.
fn write_export(
    format: ExportFormat,
    entries: &[(&str, &str)],
    out: &mut dyn io::Write,
) -> Result<()> {
    match format {
        ExportFormat::Shell => {
            let mut buf = String::new();
            for (key, value) in entries {
                buf.push_str("export ");
                buf.push_str(key);
                buf.push('=');
                buf.push_str(&shell_single_quote(value));
                buf.push('\n');
            }
            out.write_all(buf.as_bytes()).map_err(SecretSpecError::Io)?;
        }
        ExportFormat::Dotenv => {
            // entries are already sorted, so serialize them directly instead of
            // rebuilding and re-sorting a map (which would also re-copy values).
            let content = crate::provider::dotenv::serialize_dotenv_pairs(
                entries.iter().map(|(key, value)| (*key, *value)),
            )?;
            out.write_all(content.as_bytes())
                .map_err(SecretSpecError::Io)?;
        }
        ExportFormat::Json => {
            let map: BTreeMap<&str, &str> = entries.iter().copied().collect();
            let json = serde_json::to_string(&map)
                .map_err(|e| SecretSpecError::Io(io::Error::other(e)))?;
            out.write_all(json.as_bytes())
                .and_then(|()| out.write_all(b"\n"))
                .map_err(SecretSpecError::Io)?;
        }
        ExportFormat::Gha => write_gha(entries, out)?,
    }

    Ok(())
}

/// POSIX single-quote escaping so the value survives `eval` verbatim
pub(crate) fn shell_single_quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('\'');
    for ch in value.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// GitHub/Forgejo Actions writer that masks every value line on `out` and
/// appends the assignments to `$GITHUB_ENV`. Multi-line values use the heredoc
/// form so they survive. Errors when `$GITHUB_ENV` is unset.
fn write_gha(entries: &[(&str, &str)], out: &mut dyn io::Write) -> Result<()> {
    use std::io::Write;

    let github_env = env::var("GITHUB_ENV").map_err(|_| {
        SecretSpecError::Io(io::Error::new(
            io::ErrorKind::NotFound,
            "GITHUB_ENV is not set; `--format gha` only works inside a GitHub/Forgejo Actions runner",
        ))
    })?;

    // Mask every value line so the runner scrubs accidental echoes. The data
    // must be percent-encoded the way the runner expects, since it *unescapes*
    // add-mask data before registering the mask; emitting the raw value would
    // register a different string and leave the true secret unmasked.
    let mut masks = String::new();
    for (_, value) in entries {
        for line in value.split('\n') {
            if !line.is_empty() {
                masks.push_str("::add-mask::");
                masks.push_str(&gha_escape_data(line));
                masks.push('\n');
            }
        }
    }
    out.write_all(masks.as_bytes())
        .map_err(SecretSpecError::Io)?;

    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&github_env)
        .map_err(SecretSpecError::Io)?;

    let mut block = String::new();
    for (key, value) in entries {
        if value.contains('\n') {
            let delimiter = gha_heredoc_delimiter(value);
            block.push_str(key);
            block.push_str("<<");
            block.push_str(&delimiter);
            block.push('\n');
            block.push_str(value);
            block.push('\n');
            block.push_str(&delimiter);
            block.push('\n');
        } else {
            block.push_str(key);
            block.push('=');
            block.push_str(value);
            block.push('\n');
        }
    }

    // Record the length before appending so a partial write can be rolled back:
    // a truncated heredoc opener with no closing delimiter would otherwise
    // corrupt `$GITHUB_ENV` parsing for every later step in the job.
    let start_len = file.metadata().map_err(SecretSpecError::Io)?.len();
    if let Err(e) = file.write_all(block.as_bytes()) {
        let _ = file.set_len(start_len);
        return Err(SecretSpecError::Io(e));
    }

    Ok(())
}

/// Percent-encodes workflow-command data the way the Actions runner expects (it
/// unescapes the data before registering the mask), so the masked string equals
/// the real secret. Mirrors `@actions/core`'s `escapeData`. `%` is escaped first
/// so an embedded `%25`/`%0D`/`%0A` in the value is not later read back as `%`,
/// CR, or LF.
fn gha_escape_data(value: &str) -> String {
    value
        .replace('%', "%25")
        .replace('\r', "%0D")
        .replace('\n', "%0A")
}

/// A heredoc delimiter that does not collide with any line of `value`
fn gha_heredoc_delimiter(value: &str) -> String {
    loop {
        let delimiter = format!("ghadelimiter_{}", uuid::Uuid::new_v4().simple());
        if !value.lines().any(|line| line == delimiter) {
            return delimiter;
        }
    }
}

#[cfg(test)]
mod construction_tests {
    use super::*;

    #[test]
    fn from_spec_uses_explicit_logical_base_directory() {
        let spec = Spec::from_toml(
            r#"
            [project]
            name = "embedded"
            revision = "1.0"
            require_reason = false

            [profiles.default]
            TOKEN = { description = "Embedded token", required = false }
        "#,
        )
        .unwrap();
        let base_dir = PathBuf::from("a-base-directory-that-does-not-exist");

        let secrets = Secrets::from_spec_at(spec, &base_dir).unwrap();

        assert_eq!(secrets.config_dir, base_dir);
    }
}

#[cfg(test)]
mod write_target_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingProvider {
        writability_checks: AtomicUsize,
        descriptions: AtomicUsize,
    }

    impl ProviderTrait for CountingProvider {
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

        fn check_writable(&self, _addr: Address<'_>) -> Result<()> {
            self.writability_checks.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        fn describe_write_target(&self, _addr: Address<'_>) -> Result<String> {
            self.descriptions.fetch_add(1, Ordering::SeqCst);
            Ok("described".to_string())
        }

        fn name(&self) -> &str {
            "counting"
        }

        fn uri(&self) -> String {
            "counting".to_string()
        }
    }

    #[test]
    fn library_preflight_skips_target_description_without_a_reporter() {
        let config = crate::tests::resolve_test_config(HashMap::from([(
            "API_KEY".to_string(),
            crate::config::Secret {
                description: Some("API key".to_string()),
                ..Default::default()
            },
        )]));
        let spec = Secrets::new(config, None, None, None);
        let planned = spec
            .plan_secret("API_KEY", "default", None)
            .unwrap()
            .unwrap();
        let provider = CountingProvider {
            writability_checks: AtomicUsize::new(0),
            descriptions: AtomicUsize::new(0),
        };

        spec.preflight_write(&planned, "default", &provider)
            .unwrap();

        assert_eq!(provider.writability_checks.load(Ordering::SeqCst), 1);
        assert_eq!(provider.descriptions.load(Ordering::SeqCst), 0);
    }
}

#[cfg(test)]
mod display_tests {
    use super::*;

    #[test]
    fn secret_label_emphasizes_the_name_and_deemphasizes_the_description() {
        assert_eq!(
            format_secret_label("DATABASE_URL", Some("PostgreSQL connection string")),
            format!(
                "{} {} {}",
                "DATABASE_URL".cyan().bold(),
                "-".dimmed(),
                "PostgreSQL connection string".dimmed()
            )
        );
    }

    #[test]
    fn secret_label_omits_a_missing_description_without_a_placeholder() {
        let label = format_secret_label("DATABASE_URL", None);

        assert_eq!(label, "DATABASE_URL".cyan().bold().to_string());
        assert!(!label.contains("No description"));
        assert!(!label.contains('-'));
    }
}

#[cfg(test)]
mod export_tests {
    use super::*;

    /// A POSIX shell evaluating `export K=<quoted>` must read the variable back
    /// as exactly the original value. This round-trip is the real contract that
    /// `shell_single_quote` defends, across quotes, spaces, `$`, `"`, and empty.
    #[cfg(unix)]
    #[test]
    fn shell_single_quote_round_trips_through_sh() {
        let cases = ["abc'123", "a b c", "pa$$word", "he said \"hi\"", "", "'"];

        for value in cases {
            let script = format!("export K={}; printf '%s' \"$K\"", shell_single_quote(value));

            let output = std::process::Command::new("sh")
                .arg("-c")
                .arg(&script)
                .output()
                .expect("sh should be available in the test environment");

            assert!(
                output.status.success(),
                "sh failed for {value:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );

            let read_back = String::from_utf8(output.stdout).expect("sh stdout is utf-8");
            assert_eq!(read_back, value, "round-trip mismatch for {value:?}");
        }
    }

    fn rendered(format: ExportFormat, entries: &[(&str, &str)]) -> String {
        let mut buf = Vec::new();
        write_export(format, entries, &mut buf).expect("write_export should succeed");
        String::from_utf8(buf).expect("export output is utf-8")
    }

    #[test]
    fn shell_format_quotes_each_value() {
        let out = rendered(ExportFormat::Shell, &[("A", "x y"), ("B", "a'b")]);
        assert_eq!(out, "export A='x y'\nexport B='a'\\''b'\n");
    }

    #[test]
    fn json_format_is_compact() {
        let out = rendered(ExportFormat::Json, &[("A", "1"), ("B", "2")]);
        assert_eq!(out, "{\"A\":\"1\",\"B\":\"2\"}\n");
    }

    #[test]
    fn dotenv_format_uses_minimal_round_trip_quoting() {
        let out = rendered(ExportFormat::Dotenv, &[("A", "pa$$"), ("B", "x")]);
        assert_eq!(out, "A=pa$$\nB=x\n");
    }

    /// The runner unescapes add-mask data before registering it, so the data we
    /// emit must be percent-encoded or the true value is left unmasked.
    #[test]
    fn gha_escape_data_encodes_percent_cr_and_lf() {
        assert_eq!(gha_escape_data("plain"), "plain");
        assert_eq!(gha_escape_data("a%b"), "a%25b");
        assert_eq!(gha_escape_data("a\rb"), "a%0Db");
        assert_eq!(gha_escape_data("a\nb"), "a%0Ab");
        // `%` is escaped first, so a literal `%0A` is not decoded back to a newline.
        assert_eq!(gha_escape_data("a%0Ab"), "a%250Ab");
    }
}

#[cfg(test)]
mod policy_tests {
    use super::*;

    #[test]
    fn policy_decision_matrix() {
        use RequireReason::*;
        assert!(!policy_requires_reason(Never, true));
        assert!(!policy_requires_reason(Never, false));
        assert!(policy_requires_reason(Always, false));
        assert!(policy_requires_reason(Always, true));
        assert!(policy_requires_reason(Agents, true));
        assert!(!policy_requires_reason(Agents, false));
    }

    #[test]
    fn normalize_reason_trims_and_blanks_to_none() {
        assert_eq!(
            normalize_reason("  deploy web  "),
            Some("deploy web".to_string())
        );
        assert_eq!(normalize_reason("deploy"), Some("deploy".to_string()));
        assert_eq!(normalize_reason(""), None);
        assert_eq!(normalize_reason("   "), None);
        assert_eq!(normalize_reason("\t\n"), None);
    }

    /// A default reason fills the gap but never overwrites one the caller
    /// already supplied: a wrapper describing itself must not replace the more
    /// specific reason its own caller passed in.
    #[test]
    fn with_default_reason_only_fills_an_absent_reason() {
        let spec = || {
            Secrets::new(
                crate::tests::resolve_test_config(HashMap::new()),
                None,
                None,
                None,
            )
        };

        // No reason yet: the default is adopted, normalized like any other.
        assert_eq!(
            spec().with_default_reason("  nightly export  ").reason,
            Some("nightly export".to_string())
        );

        // A reason already in effect wins, whichever order the calls come in.
        assert_eq!(
            spec()
                .with_reason("running migrations")
                .with_default_reason("nightly export")
                .reason,
            Some("running migrations".to_string())
        );

        // A blank default is no reason at all, so the session stays unreasoned
        // rather than storing an empty string that would satisfy nothing.
        assert_eq!(spec().with_default_reason("   ").reason, None);
        // ...and a blank default cannot clear a real reason either.
        assert_eq!(
            spec().with_reason("deploy").with_default_reason("").reason,
            Some("deploy".to_string())
        );
    }

    #[test]
    fn caller_context_is_normalized_but_never_counts_as_a_reason() {
        let mut spec = Secrets::new(
            crate::tests::resolve_test_config(HashMap::new()),
            None,
            None,
            None,
        )
        .with_caller(
            CallerContext::new("  git  ")
                .with_operation(" credential_get ")
                .with_resource(" github.com "),
        );

        assert_eq!(
            spec.caller,
            Some(
                CallerContext::new("git")
                    .with_operation("credential_get")
                    .with_resource("github.com")
            )
        );
        spec.require_reason = RequireReason::Always;
        assert!(matches!(
            spec.ensure_reason(),
            Err(SecretSpecError::ReasonRequired)
        ));

        // A real reason remains independent and satisfies the policy.
        assert!(spec.with_reason("release package").ensure_reason().is_ok());
    }

    #[test]
    fn non_blank_trims_and_blanks_to_none() {
        // A padded-but-nonblank override (e.g. a `$(cat file)` trailing newline)
        // is trimmed, not used verbatim, so it cannot select a nonexistent
        // profile/provider.
        assert_eq!(non_blank("production\n"), Some("production".to_string()));
        assert_eq!(non_blank("  keyring  "), Some("keyring".to_string()));
        // Blank input (empty or whitespace-only) is dropped.
        assert_eq!(non_blank(""), None);
        assert_eq!(non_blank("   "), None);
        assert_eq!(non_blank("\t\n"), None);
    }

    /// A non-UTF-8 environment variable must not crash detection: the offending
    /// entry is dropped and the UTF-8 entries survive. This guards against the
    /// `std::env::vars()` panic in `detect-coding-agent`, which auditing (on by
    /// default) would otherwise trigger on every command.
    #[cfg(unix)]
    #[test]
    fn utf8_env_drops_non_utf8_entries_without_panicking() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        let bad_key = OsString::from_vec(vec![0x66, 0x6f, 0xff]); // "fo\xff"
        let bad_val = OsString::from_vec(vec![0xfe, 0xfe]);
        let vars = vec![
            (OsString::from("CLEAN_KEY"), OsString::from("clean_value")),
            (bad_key, OsString::from("value_for_bad_key")),
            (OsString::from("KEY_WITH_BAD_VALUE"), bad_val),
        ];

        let env = utf8_env_from(vars);

        // Only the fully-UTF-8 entry survives; the two non-UTF-8 entries are skipped.
        assert_eq!(
            env.get("CLEAN_KEY").map(String::as_str),
            Some("clean_value")
        );
        assert_eq!(env.len(), 1);
    }
}

#[cfg(test)]
mod provider_credentials_cache_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Barrier};
    use std::thread;
    use std::time::Duration;

    #[test]
    fn concurrent_population_for_one_key_is_single_flight() {
        const CALLERS: usize = 8;
        let cache = Arc::new(ProviderCredentialsCache::default());
        let start = Arc::new(Barrier::new(CALLERS));
        let fetches = Arc::new(AtomicUsize::new(0));

        let threads: Vec<_> = (0..CALLERS)
            .map(|_| {
                let cache = Arc::clone(&cache);
                let start = Arc::clone(&start);
                let fetches = Arc::clone(&fetches);
                thread::spawn(move || {
                    start.wait();
                    cache
                        .get_or_try_init(("default".into(), "target".into()), || {
                            fetches.fetch_add(1, Ordering::SeqCst);
                            // Keep the first population in flight long enough for
                            // every caller to contend on the same key.
                            thread::sleep(Duration::from_millis(50));
                            let mut credentials = ProviderCredentials::new();
                            credentials.insert("token".into(), SecretBytes::from_utf8("value"));
                            Ok(credentials)
                        })
                        .unwrap()
                })
            })
            .collect();

        for thread in threads {
            let credentials = thread.join().unwrap();
            assert_eq!(
                credentials.get("token").map(|value| value.expose_secret()),
                Some(b"value".as_slice())
            );
        }
        assert_eq!(fetches.load(Ordering::SeqCst), 1);
    }
}

#[cfg(test)]
mod external_provider_credential_broker_tests {
    use super::*;
    use crate::provider::external::ProviderCredentialBroker;

    fn prompting_app(dir: &tempfile::TempDir) -> Secrets {
        let mut config = crate::tests::resolve_test_config(HashMap::new());
        config.providers = Some(HashMap::from([(
            "remote".into(),
            ProviderAlias::leaf(
                "example://team-a",
                HashMap::from([(
                    "password".into(),
                    CredentialSource::from(format!(
                        "dotenv://{}",
                        dir.path().join("credentials.env").display()
                    )),
                )]),
            ),
        )]));
        Secrets::new(config, None, None, None)
    }

    fn example_principal() -> crate::ProviderCredentialPrincipal {
        crate::ProviderCredentialPrincipal::new("example", "example://team-a")
    }

    #[test]
    fn a_broker_refuses_a_request_for_another_configured_uri() {
        let dir = tempfile::tempdir().unwrap();
        let app = prompting_app(&dir);
        let broker = prompting_broker(&app, "default");
        let other = crate::ProviderCredentialPrincipal::new("example", "example://team-b");
        let error = broker
            .get(&other, &password_request(false))
            .expect_err("a broker is bound to one configured provider URI");
        assert!(error.to_string().contains("principal changed"), "{error}");
    }

    fn password_request(required: bool) -> crate::ProviderCredentialRequest {
        crate::ProviderCredentialRequest {
            name: "password".into(),
            scope: "example://team-a".into(),
            required,
        }
    }

    // Exercise the host broker with a real credential store, independently of
    // process-wide endpoint registration and an external executable.
    fn prompting_broker(app: &Secrets, profile: &str) -> SecretsProviderCredentialBroker {
        let source = app
            .lookup_provider_alias_entry("remote")
            .unwrap()
            .credentials()
            .unwrap()["password"]
            .clone();
        let provider = Arc::from(app.build_source_provider(&source.provider).unwrap());
        SecretsProviderCredentialBroker {
            alias: "remote".into(),
            principal: example_principal(),
            project: app.config.project.name.clone(),
            profile: profile.into(),
            configured: HashMap::from([(
                "password".into(),
                BrokerCredentialSource { source, provider },
            )]),
            fallback: Default::default(),
            prompt: app.provider_credential_prompt.clone(),
            cache: Mutex::new(HashMap::new()),
            audit: None,
            reason: None,
            caller: None,
            #[cfg(feature = "cli")]
            purpose: None,
        }
    }

    #[test]
    fn missing_required_external_credential_is_prompted_stored_and_reused() {
        let _env = crate::tests::scrub_resolution_env();
        let dir = tempfile::TempDir::new().unwrap();
        let mut app = prompting_app(&dir);
        let prompts = Arc::new(Mutex::new(0));
        let observed = prompts.clone();
        app.set_provider_credential_prompt(move |alias, scheme, request, source| {
            assert_eq!(alias, "remote");
            assert_eq!(scheme, "example");
            assert_eq!(request.name, "password");
            assert!(source.unwrap().provider.starts_with("dotenv://"));
            *observed.lock().unwrap() += 1;
            Ok(Some(SecretBytes::from_utf8("entered-password")))
        });
        let broker = prompting_broker(&app, "default");
        // Optional requests do not open a prompt, even with an explicit source.
        assert!(
            broker
                .get(&example_principal(), &password_request(false))
                .is_err()
        );
        assert_eq!(*prompts.lock().unwrap(), 0);
        for _ in 0..2 {
            assert_eq!(
                broker
                    .get(&example_principal(), &password_request(true))
                    .unwrap()
                    .unwrap()
                    .expose_secret(),
                b"entered-password"
            );
        }
        assert_eq!(*prompts.lock().unwrap(), 1);
        // A new broker in another profile reads the persisted credential.
        let broker = prompting_broker(&app, "production");
        assert_eq!(
            broker
                .get(&example_principal(), &password_request(true))
                .unwrap()
                .unwrap()
                .expose_secret(),
            b"entered-password"
        );
        assert_eq!(*prompts.lock().unwrap(), 1);
    }

    #[test]
    fn external_credential_declined_or_failed_prompt_does_not_write() {
        let _env = crate::tests::scrub_resolution_env();
        let dir = tempfile::TempDir::new().unwrap();
        let mut app = prompting_app(&dir);
        app.set_provider_credential_prompt(|_, _, _, _| Ok(None));
        let broker = prompting_broker(&app, "default");
        assert!(
            broker
                .get(&example_principal(), &password_request(true))
                .unwrap()
                .is_none()
        );
        assert!(!dir.path().join("credentials.env").exists());
        app.set_provider_credential_prompt(|_, _, _, _| {
            Err(SecretSpecError::ProviderOperationFailed("cancelled".into()))
        });
        let broker = prompting_broker(&app, "default");
        assert!(
            broker
                .get(&example_principal(), &password_request(true))
                .is_err()
        );
        assert!(!dir.path().join("credentials.env").exists());
    }

    #[test]
    fn external_credential_without_a_prompt_handler_remains_missing() {
        let _env = crate::tests::scrub_resolution_env();
        let dir = tempfile::TempDir::new().unwrap();
        let app = prompting_app(&dir);
        let broker = prompting_broker(&app, "default");
        assert!(
            broker
                .get(&example_principal(), &password_request(true))
                .is_err()
        );
        assert!(!dir.path().join("credentials.env").exists());
    }

    struct RecordingSource {
        reads: Arc<Mutex<Vec<String>>>,
    }

    impl ProviderTrait for RecordingSource {
        fn convention_address(
            &self,
            _project: &str,
            _profile: &str,
            key: &str,
        ) -> Result<NativeAddress> {
            Ok(NativeAddress {
                item: key.to_string(),
                ..NativeAddress::default()
            })
        }

        fn get(&self, address: Address<'_>) -> Result<Option<SecretBytes>> {
            let item = match address {
                Address::Native(address) => address.item.clone(),
                Address::Convention { key, .. } => key.to_string(),
            };
            self.reads.lock().unwrap().push(item.clone());
            Ok(Some(SecretBytes::from_utf8(format!("value-for-{item}"))))
        }

        fn set(&self, _address: Address<'_>, _value: &SecretBytes) -> Result<()> {
            Ok(())
        }

        fn name(&self) -> &str {
            "recording"
        }

        fn uri(&self) -> String {
            "recording://".into()
        }
    }

    #[test]
    fn configured_external_credentials_are_read_only_when_requested_and_memoized() {
        let reads = Arc::new(Mutex::new(Vec::new()));
        let source: Arc<dyn ProviderTrait> = Arc::new(RecordingSource {
            reads: reads.clone(),
        });
        let configured = [("access_token", "token-a"), ("client_secret", "token-b")]
            .into_iter()
            .map(|(name, item)| {
                (
                    name.to_string(),
                    BrokerCredentialSource {
                        source: CredentialSource {
                            provider: "recording://".into(),
                            reference: Some(NativeAddress {
                                item: item.into(),
                                ..NativeAddress::default()
                            }),
                        },
                        provider: source.clone(),
                    },
                )
            })
            .collect();
        let broker = SecretsProviderCredentialBroker {
            alias: "remote".into(),
            principal: example_principal(),
            project: "payments".into(),
            profile: "production".into(),
            configured,
            fallback: Default::default(),
            prompt: None,
            cache: Mutex::new(HashMap::new()),
            audit: None,
            reason: None,
            caller: None,
            #[cfg(feature = "cli")]
            purpose: None,
        };
        let request = secretspec_ipc::protocol::callback::CredentialParams {
            name: "access_token".into(),
            scope: "example://team-a".into(),
            required: true,
        };

        let first = broker.get(&example_principal(), &request).unwrap().unwrap();
        let second = broker.get(&example_principal(), &request).unwrap().unwrap();

        assert_eq!(first.expose_secret(), b"value-for-token-a");
        assert_eq!(second.expose_secret(), b"value-for-token-a");
        assert_eq!(reads.lock().unwrap().as_slice(), ["token-a"]);
    }
}

#[cfg(test)]
mod provider_cache_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Barrier};
    use std::thread;
    use std::time::Duration;

    fn env_provider() -> Result<Box<dyn ProviderTrait>> {
        crate::provider::provider_from_spec("env://", ProviderCredentials::new())
    }

    /// A fallback chain is walked per secret, so N secrets sharing one link
    /// must not build N providers.
    #[test]
    fn one_key_builds_once_and_hands_back_the_same_instance() {
        let cache = ProviderCache::default();
        let builds = AtomicUsize::new(0);
        let key = ("default".to_string(), "env://".to_string());

        let first = cache
            .get_or_try_init(key.clone(), || {
                builds.fetch_add(1, Ordering::SeqCst);
                env_provider()
            })
            .unwrap();
        let second = cache
            .get_or_try_init(key, || {
                builds.fetch_add(1, Ordering::SeqCst);
                env_provider()
            })
            .unwrap();

        assert_eq!(builds.load(Ordering::SeqCst), 1);
        assert!(Arc::ptr_eq(&first, &second));
    }

    /// The profile is part of the key: a provider carries the credentials of
    /// the profile it was built under.
    #[test]
    fn distinct_keys_build_independently() {
        let cache = ProviderCache::default();
        let builds = AtomicUsize::new(0);

        let build_under = |profile: &str| {
            cache
                .get_or_try_init((profile.to_string(), "env://".to_string()), || {
                    builds.fetch_add(1, Ordering::SeqCst);
                    env_provider()
                })
                .unwrap()
        };
        let default = build_under("default");
        let production = build_under("production");

        assert_eq!(builds.load(Ordering::SeqCst), 2);
        assert!(!Arc::ptr_eq(&default, &production));
    }

    /// Failures are not memoized, so a provider that was unavailable can be
    /// built by a later operation in the same session.
    #[test]
    fn failures_are_not_memoized() {
        let cache = ProviderCache::default();
        let key = ("default".to_string(), "env://".to_string());

        let failed = cache.get_or_try_init(key.clone(), || {
            Err(SecretSpecError::ProviderOperationFailed("nope".into()))
        });
        assert!(failed.is_err());

        assert!(cache.get_or_try_init(key, env_provider).is_ok());
    }

    #[test]
    fn concurrent_construction_for_one_key_is_single_flight() {
        const CALLERS: usize = 8;
        let cache = Arc::new(ProviderCache::default());
        let start = Arc::new(Barrier::new(CALLERS));
        let builds = Arc::new(AtomicUsize::new(0));

        let threads: Vec<_> = (0..CALLERS)
            .map(|_| {
                let cache = Arc::clone(&cache);
                let start = Arc::clone(&start);
                let builds = Arc::clone(&builds);
                thread::spawn(move || {
                    start.wait();
                    cache
                        .get_or_try_init(("default".into(), "env://".into()), || {
                            builds.fetch_add(1, Ordering::SeqCst);
                            // Hold the first construction in flight long enough
                            // for every caller to contend on the same key.
                            thread::sleep(Duration::from_millis(50));
                            env_provider()
                        })
                        .unwrap()
                })
            })
            .collect();

        let providers: Vec<_> = threads
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .collect();

        assert_eq!(builds.load(Ordering::SeqCst), 1);
        for provider in &providers {
            assert!(Arc::ptr_eq(provider, &providers[0]));
        }
    }
}

#[cfg(test)]
mod provider_credential_scope_tests {
    use super::*;
    use crate::config::{CredentialSource, Profile, ProviderAlias, Secret};
    use crate::tests::{resolve_test_config, scrub_resolution_env};
    use tempfile::TempDir;

    /// A provider's authentication credential belongs to the alias, not to any
    /// one profile: `config provider login` stores under the session profile,
    /// but the same credential must resolve when the provider is used under a
    /// different profile. Before the fix the convention path embedded the active
    /// profile, so a credential stored under `default` was invisible to
    /// `production` and resolution hard-errored "credential not found".
    #[test]
    fn provider_credentials_resolve_under_any_profile() {
        let _env = scrub_resolution_env();
        let _cwd = crate::secrets::lock_cwd();
        let _store = TempDir::new().unwrap();

        // `access_token` is sourced from a writable, profile-namespacing store.
        let providers = HashMap::from([(
            "bws".to_string(),
            ProviderAlias::leaf(
                "bws://proj",
                HashMap::from([(
                    "access_token".to_string(),
                    CredentialSource::from("memtest://"),
                )]),
            ),
        )]);

        let mut config =
            resolve_test_config(HashMap::from([("API_KEY".to_string(), Secret::default())]));
        config.profiles.insert(
            "production".to_string(),
            Profile {
                defaults: None,
                secrets: HashMap::new(),
            },
        );
        config.providers = Some(providers);

        // `login` runs under the session/default profile.
        let logged_in = Secrets::new(config.clone(), None, None, None);
        let source = logged_in
            .declared_provider_credentials("bws")
            .unwrap()
            .into_iter()
            .next()
            .expect("alias declares one credential")
            .1;
        logged_in
            .store_provider_credential(&source, "access_token", &SecretBytes::from_utf8("tok-123"))
            .unwrap();

        // Resolving the same alias under `production` must still find it.
        let resolver = Secrets::new(config, None, None, Some("production".to_string()));
        let resolved = resolver
            .resolve_provider_credentials("bws", "production")
            .expect("a stored provider credential must resolve under any profile");
        assert_eq!(
            resolved
                .get("access_token")
                .map(|value| value.expose_secret()),
            Some(b"tok-123".as_slice()),
        );
    }
}

/// Serializes tests that mutate the process-global current directory. The current
/// directory is shared across all threads, so two `set_current_dir` tests running
/// concurrently (the default under `cargo test`) would corrupt each other. Any test
/// that calls `set_current_dir` must hold this guard for its whole body. Poisoning
/// is recovered from (a panicking test leaves the lock poisoned but the data — unit
/// — is meaningless), so one failing test does not cascade into the others.
#[cfg(test)]
pub(crate) static CWD_GUARD: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Locks [`CWD_GUARD`], recovering from a previous test's poison.
#[cfg(test)]
pub(crate) fn lock_cwd() -> std::sync::MutexGuard<'static, ()> {
    CWD_GUARD.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
mod config_discovery_tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    /// Walking up from a nested subdirectory finds the nearest ancestor
    /// `secretspec.toml`. This is the library half of "run secretspec from a
    /// subdirectory" (issue #59). It exercises `find_config_file_from` directly so
    /// no current-directory mutation is needed — the walk is fully deterministic.
    #[test]
    fn find_config_file_walks_up_to_nearest_ancestor() {
        let root = TempDir::new().unwrap();
        let manifest = root.path().join("secretspec.toml");
        fs::write(&manifest, "[project]\nname=\"x\"\nrevision=\"1.0\"\n").unwrap();

        let nested = root.path().join("a").join("b").join("c");
        fs::create_dir_all(&nested).unwrap();

        let found = find_config_file_from(nested).unwrap();
        // Compare canonicalized paths: on macOS the temp dir lives under a
        // `/var -> /private/var` symlink, so the raw paths differ.
        assert_eq!(
            found.canonicalize().unwrap(),
            manifest.canonicalize().unwrap()
        );
    }

    /// With no `secretspec.toml` anywhere up the tree, the walk reports a missing
    /// manifest rather than looping or panicking. (Assumes the temp dir's ancestors
    /// contain no `secretspec.toml`, which holds for the OS temp directory.)
    #[test]
    fn find_config_file_reports_missing_manifest() {
        let empty = TempDir::new().unwrap();
        assert!(matches!(
            find_config_file_from(empty.path().to_path_buf()),
            Err(SecretSpecError::NoManifest)
        ));
    }

    /// Loading via an explicit **relative** path resolves against the current
    /// directory — both a bare filename and a `../`-relative parent path. This is
    /// the `-f ../secretspec.toml` form from issue #59, and it is the case that
    /// regressed on Windows: `Config::try_from` calls `Path::canonicalize`, whose
    /// behavior on relative paths differs from Unix. Mutates the current directory,
    /// so it holds [`CWD_GUARD`].
    #[test]
    fn try_from_resolves_relative_paths_against_cwd() {
        let _cwd = lock_cwd();

        let root = TempDir::new().unwrap();
        fs::write(
            root.path().join("secretspec.toml"),
            "[project]\nname=\"x\"\nrevision=\"1.0\"\n\n[profiles.default]\n",
        )
        .unwrap();
        let sub = root.path().join("sub");
        fs::create_dir_all(&sub).unwrap();

        let original = env::current_dir().unwrap();

        // Bare filename from the manifest's own directory (the working case).
        env::set_current_dir(root.path()).unwrap();
        let from_cwd = Config::try_from(Path::new("secretspec.toml"));

        // `../`-relative path from a subdirectory (the case that failed on Windows).
        env::set_current_dir(&sub).unwrap();
        let from_parent = Config::try_from(Path::new("../secretspec.toml"));

        // Restore the current directory before any assertion (and before the
        // TempDir is dropped) so a failure cannot leave the process — or TempDir
        // cleanup, which cannot remove the current directory on Windows — wedged.
        env::set_current_dir(&original).unwrap();

        assert!(from_cwd.is_ok(), "bare filename: {:?}", from_cwd.err());
        assert!(
            from_parent.is_ok(),
            "../ relative path: {:?}",
            from_parent.err()
        );
    }
}

#[cfg(test)]
mod encoding_tests {
    use super::*;

    #[test]
    fn decoding_accepts_exactly_one_trailing_line_ending() {
        for encoded in ["Zg==\n", "Zg==\r\n"] {
            let value = SecretBytes::from_utf8(encoded);
            let decoded =
                Secrets::decode_stored_value(SecretEncoding::Base64, "VALUE", &value).unwrap();
            assert_eq!(decoded.expose_secret(), b"f", "{encoded:?}");
        }
    }

    #[test]
    fn decoding_rejects_other_whitespace() {
        for encoded in ["Zg==\n\n", "Zg==\r", " Zg==", "Zg ==", "Zg==\t"] {
            let value = SecretBytes::from_utf8(encoded);
            let error =
                Secrets::decode_stored_value(SecretEncoding::Base64, "VALUE", &value).unwrap_err();
            assert_eq!(error.kind(), "decode_failed", "{encoded:?}");
        }
    }

    #[test]
    fn encoding_uses_canonical_storage_representations() {
        let cases = [
            (SecretEncoding::Base64, "value", "dmFsdWU="),
            (SecretEncoding::Base64Url, "hello?", "aGVsbG8_"),
            (SecretEncoding::Hex, "value", "76616c7565"),
        ];

        for (encoding, logical, expected) in cases {
            let logical = SecretBytes::from_utf8(logical);
            let stored = Secrets::encode_logical_value(encoding, &logical);
            assert_eq!(stored.expose_secret(), expected.as_bytes());
        }
    }

    #[test]
    fn prompted_binary_value_is_decoded_before_canonical_storage() {
        let generated = crate::x509_identity::generate(&crate::config::GenerateConfig::Options(
            crate::config::GenerateOptions {
                san: Some(vec!["dns:localhost".to_string()]),
                ..Default::default()
            },
        ))
        .unwrap();
        let canonical = BASE64.encode(generated.expose_secret());
        let entered = SecretBytes::from_utf8(format!("{canonical}\n"));

        let config = crate::tests::resolve_test_config(HashMap::from([(
            "TLS_IDENTITY".to_string(),
            crate::config::Secret {
                description: Some("identity".to_string()),
                secret_type: Some("x509_identity".to_string()),
                ..Default::default()
            },
        )]));
        let spec = Secrets::new(config, None, None, None);
        let planned = spec
            .plan_secret("TLS_IDENTITY", "default", None)
            .unwrap()
            .unwrap();

        let stored = Secrets::prompted_value_for_storage(&planned, "TLS_IDENTITY", &entered)
            .unwrap()
            .unwrap();
        assert_eq!(stored.expose_secret(), canonical.as_bytes());
    }
}

#[cfg(test)]
mod report_provider_tests {
    use super::*;

    /// The `provider` field of the resolution report / resolve response must not
    /// echo a credential embedded in a user-authored override or alias URI. That
    /// field is shown by `check --explain`, emitted by `--json`, and crosses the
    /// SDK boundary, so `validation_report_provider_uri` runs raw URIs through
    /// `redact_uri_strict` (the `provider.uri()` paths are already credential-free).
    #[test]
    fn report_provider_uri_redacts_credentials() {
        let spec = Secrets::new(
            Config {
                defaults: None,
                project: crate::config::Project {
                    name: "redact-test".to_string(),
                    ..Default::default()
                },
                profiles: HashMap::new(),
                providers: None,
                scopes: None,
            },
            None,
            None,
            None,
        );

        // Override branch: userinfo and query token are stripped.
        let got = spec
            .validation_report_provider_uri(
                Some("vault+token:s3cr3t@host/db?token=abc"),
                std::iter::empty(),
                None,
            )
            .unwrap();
        assert_eq!(got, "vault+token:host/db");
        assert!(!got.contains("s3cr3t") && !got.contains("abc"));

        // Per-secret alias branch: the first sorted primary URI is redacted too.
        let got = spec
            .validation_report_provider_uri(
                None,
                [Some("vault://host?token=zzz")].into_iter(),
                None,
            )
            .unwrap();
        assert_eq!(got, "vault://host");
        assert!(!got.contains("zzz"));
    }
}

#[cfg(test)]
mod run_prompt_tests {
    use super::*;
    use crate::config::Secret;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn prompted_spec() -> Secrets {
        let config = crate::tests::resolve_test_config(HashMap::from([(
            "DEPLOY_PASSWORD".to_string(),
            Secret {
                description: Some("One-time deployment password".to_string()),
                required: Some(true),
                providers: Some(vec!["null".to_string()]),
                prompt: Some(true),
                ..Default::default()
            },
        )]));
        Secrets::new(config, None, None, None)
    }

    fn prompted_dotenv_spec(path: &std::path::Path) -> Secrets {
        let config = crate::tests::resolve_test_config(HashMap::from([(
            "DEPLOY_PASSWORD".to_string(),
            Secret {
                description: Some("Deployment password".to_string()),
                required: Some(true),
                providers: Some(vec![format!("dotenv://{}", path.display())]),
                prompt: Some(true),
                ..Default::default()
            },
        )]));
        Secrets::new(config, None, None, None)
    }

    #[test]
    fn run_prompts_again_for_each_resolution_without_storing() {
        let _env = crate::tests::scrub_resolution_env();
        let prompts = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&prompts);
        let mut spec = prompted_spec();
        spec.set_prompt_reader(move |name, profile, _| {
            assert_eq!(name, "DEPLOY_PASSWORD");
            assert_eq!(profile, "default");
            observed.fetch_add(1, Ordering::SeqCst);
            Ok(SecretBytes::from_utf8("entered-once"))
        });

        for expected_prompts in 1..=2 {
            let validated = spec
                .validate_audited(false, Materialize::Run)
                .unwrap()
                .unwrap();
            assert_eq!(
                validated.resolved.secrets["DEPLOY_PASSWORD"]
                    .try_as_utf8()
                    .unwrap(),
                "entered-once"
            );
            assert_eq!(prompts.load(Ordering::SeqCst), expected_prompts);
        }

        // Ordinary library/SDK resolution never opens an interactive prompt.
        assert!(
            spec.validate_audited(false, Materialize::Values)
                .unwrap()
                .is_err()
        );
    }

    #[test]
    fn writable_provider_persists_the_prompted_value() {
        let _env = crate::tests::scrub_resolution_env();
        let temp_dir = tempfile::TempDir::new().unwrap();
        let dotenv_path = temp_dir.path().join("prompt.env");
        let prompts = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&prompts);
        let mut spec = prompted_dotenv_spec(&dotenv_path);
        spec.set_prompt_reader(move |name, profile, _| {
            assert_eq!(name, "DEPLOY_PASSWORD");
            assert_eq!(profile, "default");
            observed.fetch_add(1, Ordering::SeqCst);
            Ok(SecretBytes::from_utf8("persisted-answer"))
        });

        for _ in 0..2 {
            let validated = spec
                .validate_audited(false, Materialize::Run)
                .unwrap()
                .unwrap();
            assert_eq!(
                validated.resolved.secrets["DEPLOY_PASSWORD"]
                    .try_as_utf8()
                    .unwrap(),
                "persisted-answer"
            );
        }

        assert_eq!(prompts.load(Ordering::SeqCst), 1);
        assert_eq!(
            std::fs::read_to_string(dotenv_path).unwrap(),
            "DEPLOY_PASSWORD=persisted-answer\n"
        );
    }

    #[test]
    fn run_surfaces_an_unavailable_controlling_terminal() {
        let _env = crate::tests::scrub_resolution_env();
        let mut spec = prompted_spec();
        spec.set_prompt_reader(|name, _, _| {
            Err(SecretSpecError::PromptUnavailable(name.to_string()))
        });

        let error = match spec.validate_audited(false, Materialize::Run) {
            Err(error) => error,
            Ok(_) => panic!("run resolution should fail without a controlling terminal"),
        };
        assert!(matches!(
            error,
            SecretSpecError::PromptUnavailable(name) if name == "DEPLOY_PASSWORD"
        ));
    }

    #[cfg(unix)]
    #[test]
    fn run_injects_the_prompted_value_into_the_child() {
        let _env = crate::tests::scrub_resolution_env();
        let mut spec = prompted_spec();
        spec.set_prompt_reader(|_, _, _| Ok(SecretBytes::from_utf8("entered-once")));

        let exit = spec
            .run_command(vec![
                "sh".to_string(),
                "-c".to_string(),
                "test \"$DEPLOY_PASSWORD\" = entered-once".to_string(),
            ])
            .unwrap();
        assert_eq!(exit, 0);
    }
}

#[cfg(test)]
mod reference_routing_tests {
    use super::*;
    use crate::config::Secret;

    fn spec_with_provider(provider: Option<&str>) -> Secrets {
        Secrets::new(
            Config {
                defaults: None,
                project: crate::config::Project {
                    name: "ref-test".to_string(),
                    ..Default::default()
                },
                profiles: HashMap::new(),
                providers: None,
                scopes: None,
            },
            None,
            provider.map(String::from),
            None,
        )
    }

    fn ref_secret(providers: Option<Vec<&str>>) -> Secret {
        Secret {
            description: Some("Sentry DSN".to_string()),
            reference: Some(crate::config::NativeAddress {
                item: "shared".to_string(),
                field: Some("SENTRY_DSN".to_string()),
                ..Default::default()
            }),
            providers: providers.map(|p| p.into_iter().map(String::from).collect()),
            ..Default::default()
        }
    }

    /// The read chain the shared router resolves for a secret, in the shape the
    /// read path consumes (`None` = default provider). Exercises the same
    /// `route_for` that the plan, `get`, and `set` route through.
    fn read_uris(
        spec: &Secrets,
        config: &Secret,
        override_arg: Option<&str>,
    ) -> Option<Vec<String>> {
        let override_spec = spec.explicit_provider_spec(override_arg);
        spec.route_for(config, &override_spec).unwrap().specs()
    }

    /// A `ref` supplies naming only: it never contributes to the read chain,
    /// which stays whatever routing (here: nothing, so the default provider)
    /// resolves.
    #[test]
    fn reference_does_not_affect_read_routing() {
        let _env = crate::tests::scrub_resolution_env();
        let spec = spec_with_provider(None);
        let uris = read_uris(&spec, &ref_secret(None), None);
        assert_eq!(uris, None, "no routing configured, default store applies");
    }

    /// Uniform precedence: an explicit `--provider` override redirects ref
    /// secrets exactly like convention secrets, e.g. at a fixtures store
    /// during tests.
    #[test]
    fn override_redirects_reference() {
        let _env = crate::tests::scrub_resolution_env();
        let spec = spec_with_provider(Some("keyring"));
        let uris = read_uris(&spec, &ref_secret(None), Some("dotenv://.env.mock"));
        assert_eq!(uris, Some(vec!["dotenv://.env.mock".to_string()]));
    }

    /// Routing for a ref secret follows its `providers` chain; inline
    /// `scheme://` entries pass through without an alias declaration.
    #[test]
    fn reference_routes_through_providers_chain() {
        let _env = crate::tests::scrub_resolution_env();
        let spec = spec_with_provider(None);
        let uris = read_uris(
            &spec,
            &ref_secret(Some(vec!["onepassword://Production", "keyring://"])),
            None,
        );
        assert_eq!(
            uris,
            Some(vec![
                "onepassword://Production".to_string(),
                "keyring://".to_string()
            ])
        );
    }

    /// The write path follows the same routing: first chain entry without an
    /// override, the override when present.
    #[test]
    fn write_provider_follows_routing() {
        let _env = crate::tests::scrub_resolution_env();
        let spec = spec_with_provider(None);
        let write_provider = |override_arg: Option<&str>| {
            let override_spec = spec.explicit_provider_spec(override_arg);
            let route = spec
                .route_for(
                    &ref_secret(Some(vec!["onepassword://Production"])),
                    &override_spec,
                )
                .unwrap();
            spec.write_provider_for_route(&route, None).unwrap()
        };

        assert_eq!(write_provider(None).name(), "onepassword");
        assert_eq!(write_provider(Some("dotenv://.env.mock")).name(), "dotenv");
    }

    /// Run the executor's pre-fetch coordinate check over a plan holding a
    /// single `default`-profile secret, exactly as `execute_plan` runs it: one
    /// built provider per primary-store group.
    fn check_ref_coords_of(secret: Secret) -> Result<()> {
        let mut secrets = HashMap::new();
        secrets.insert("SECRET".to_string(), secret);
        let spec = Secrets::new(crate::tests::resolve_test_config(secrets), None, None, None);
        let plan = spec.build_plan(None).unwrap();
        for (primary, group) in plan.groups() {
            let provider = spec.get_route_provider(primary, None).unwrap();
            spec.check_single_store_ref_coords(
                primary,
                &group,
                provider.as_ref(),
                &spec.config.project.name,
                "default",
            )?;
        }
        Ok(())
    }

    /// A `ref` routed at a single store that cannot honor its coordinates is
    /// rejected up front: dotenv keys have no `field`, so a `field` ref fails.
    #[test]
    fn single_store_ref_with_unsupported_coord_is_rejected() {
        let _env = crate::tests::scrub_resolution_env();
        assert!(
            check_ref_coords_of(ref_secret(Some(vec!["dotenv:///tmp/x"]))).is_err(),
            "a single-store ref with an unsupported coordinate must be rejected"
        );
    }

    /// The same unsupported `ref` on a multi-store chain is NOT rejected up
    /// front: coordinate checking defers to per-store read-time, so a later
    /// store that cannot express the coordinate never blocks a primary that can.
    #[test]
    fn multi_store_ref_defers_coord_validation() {
        let _env = crate::tests::scrub_resolution_env();
        assert!(
            check_ref_coords_of(ref_secret(Some(vec!["dotenv:///tmp/a", "dotenv:///tmp/b"])))
                .is_ok(),
            "a multi-store ref must defer coordinate checking to read time"
        );
    }
}

#[cfg(test)]
mod retry_policy_tests {
    use super::*;
    struct RecordingProvider(Option<crate::RetryPolicy>);
    impl ProviderTrait for RecordingProvider {
        fn set_retry_policy(&mut self, policy: crate::RetryPolicy) {
            self.0 = Some(policy);
        }
        fn convention_address(
            &self,
            _: &str,
            _: &str,
            key: &str,
        ) -> Result<crate::config::NativeAddress> {
            Ok(crate::config::NativeAddress {
                item: key.into(),
                ..Default::default()
            })
        }
        fn get(&self, _: crate::provider::Address<'_>) -> Result<Option<SecretBytes>> {
            Ok(None)
        }
        fn set(&self, _: crate::provider::Address<'_>, _: &SecretBytes) -> Result<()> {
            Ok(())
        }
        fn name(&self) -> &str {
            "recording"
        }
        fn uri(&self) -> String {
            "recording://".into()
        }
    }
    #[test]
    fn explicit_policy_overrides_user_default_and_absence_uses_builtin_default() {
        let config: Config = toml::from_str("[project]\nname = 'retry'\nrevision = '1.0'\n[profiles.default]\nKEY = { description = 'key' }").unwrap();
        let global: GlobalConfig = toml::from_str("[defaults.retry]\nmax_attempts = 1").unwrap();
        let manager = Secrets::new(config.clone(), Some(global), None, None);
        let mut provider = RecordingProvider(None);
        manager.apply_provider_context(&mut provider, None);
        assert_eq!(provider.0.unwrap().max_attempts(), 1);
        manager
            .with_retry_policy(crate::RetryPolicy::new(5).unwrap())
            .apply_provider_context(&mut provider, None);
        assert_eq!(provider.0.unwrap().max_attempts(), 5);
        Secrets::new(config, None, None, None).apply_provider_context(&mut provider, None);
        assert_eq!(provider.0.unwrap(), crate::RetryPolicy::default());
    }
}

#[cfg(test)]
mod resolution_deadline_tests {
    use super::*;

    #[test]
    fn typed_identity_and_projections_use_the_earliest_input_deadlines() {
        let _env = crate::tests::scrub_resolution_env();
        let config: Config = toml::from_str(
            r#"
[project]
name = "identity-deadlines"
revision = "1.0"
[profiles.default]
ID = { description = "identity", type = "x509_identity", credentials = { password = "PW" } }
PW = { description = "password" }
CERT = { description = "certificate", type = "x509_certificate", from = "ID" }
"#,
        )
        .unwrap();
        let secrets = Secrets::new(config, None, Some("null://".into()), None);
        let plan = secrets.build_plan(Some("default")).unwrap();

        // Cover missing deadlines, either input expiring first, and expiry
        // and refresh being governed by different inputs. The value-free
        // pass uses the same provider metadata and dependency graph as reads.
        for (identity_expiry, password_expiry, identity_refresh, password_refresh) in [
            (None, Some(200), None, Some(400)),
            (Some(100), Some(200), Some(300), Some(400)),
            (Some(200), Some(100), Some(400), Some(300)),
            (Some(100), Some(200), Some(400), Some(300)),
            (Some(100), None, Some(300), None),
            (None, None, None, None),
        ] {
            let mut execution =
                ResolutionExecution::new(&secrets, &plan, Materialize::None, None, None);
            execution.fetched_values = HashMap::from([
                (
                    "ID".into(),
                    ProviderValue::new(SecretBytes::from_utf8("unused"), identity_expiry),
                ),
                (
                    "PW".into(),
                    ProviderValue::new(SecretBytes::from_utf8("password"), password_expiry),
                ),
            ]);
            for (name, refresh) in [("ID", identity_refresh), ("PW", password_refresh)] {
                if let Some(refresh) = refresh {
                    execution.refreshes.insert(name.into(), refresh);
                }
            }
            execution.resolve_provider_backed_values().unwrap();
            execution.resolve_derived_values().unwrap();

            let expected_expiry = identity_expiry.into_iter().chain(password_expiry).min();
            let expected_refresh = identity_refresh.into_iter().chain(password_refresh).min();
            for name in ["ID", "CERT"] {
                assert_eq!(
                    execution.secret_expiries.get(name).copied(),
                    expected_expiry
                );
                assert_eq!(execution.refreshes.get(name).copied(), expected_refresh);
            }
        }
    }
}

#[cfg(test)]
mod output_redaction_tests {
    use super::*;
    use crate::config::{GenerateConfig, GenerateOptions, Secret};

    #[test]
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[cfg_attr(target_os = "macos", ignore = "mounts a RAM disk")]
    fn run_handoff_preserves_existing_owned_results() {
        let _env = crate::tests::scrub_resolution_env();
        let config: Config = toml::from_str("[project]\nname='run-owner'\nrevision='1.0'\nrequire_reason=false\n[profiles.default]\nKEY={description='key',default='fixture',as_path=true}\n").unwrap();
        let mut spec = Secrets::new(config, None, Some("null://".into()), None);
        spec.set_file_storage(crate::FileStorageMode::FileLease);
        let first = spec.validate().unwrap().unwrap();
        let path = first.resolved.secrets["KEY"].try_as_utf8().unwrap();
        assert_eq!(
            spec.run_command_with_config_env(vec!["true".into()], ConfigEnv::Inherit)
                .unwrap(),
            0
        );
        assert_eq!(std::fs::read(path).unwrap(), b"fixture");
    }

    #[test]
    fn sdk_redactor_captures_files_and_hidden_inputs_in_one_resolution() {
        let _env = crate::tests::scrub_resolution_env();
        let config: Config = toml::from_str(
            r#"
[project]
name = "redactor-sdk"
revision = "1.0"
require_reason = false
[profiles.default]
TOKEN = { description = "hidden input", default = "token-fixture" }
FILE = { description = "file", default = "file-fixture", as_path = true }
URL = { description = "derived", composed = "prefix:${TOKEN}:suffix" }
[scopes.shell]
secrets = ["URL", "FILE"]
"#,
        )
        .unwrap();
        let mut spec = Secrets::new(config, None, Some("null://".into()), None);
        spec.set_scope("shell");
        let validated = spec.validate().unwrap().unwrap();
        assert!(!validated.resolved.secrets.contains_key("TOKEN"));
        assert_eq!(
            validated.resolved.secrets["URL"].expose_secret(),
            b"prefix:token-fixture:suffix"
        );
        let path = validated.resolved.secrets["FILE"]
            .try_as_utf8()
            .unwrap()
            .to_owned();
        assert_eq!(std::fs::read(&path).unwrap(), b"file-fixture");
        // Patterns come from resolution, not a later read of a mutable file.
        // Materialized secrets are read-only; replace the file as its owner.
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, b"changed").unwrap();
        let redactor = validated.redactor().unwrap();
        assert_eq!(
            redactor.redact(b"file-fixture token-fixture prefix:token-fixture:suffix"),
            b"[REDACTED] [REDACTED] [REDACTED]"
        );
        drop(validated);
        assert!(!std::path::Path::new(&path).exists());
        assert_eq!(redactor.redact(b"file-fixture"), b"[REDACTED]");
    }

    #[test]
    fn sdk_redactor_limit_does_not_affect_validation() {
        let _env = crate::tests::scrub_resolution_env();
        let value = "x".repeat(64 * 1024 + 1);
        let config = crate::tests::resolve_test_config(HashMap::from([(
            "VALUE".into(),
            Secret {
                description: Some("large secret".into()),
                providers: Some(vec!["null".into()]),
                default: Some(value.clone()),
                ..Default::default()
            },
        )]));
        let spec = Secrets::new(config, None, None, None);
        let validated = spec.validate().unwrap().unwrap();
        assert_eq!(
            validated.resolved.secrets["VALUE"].expose_secret(),
            value.as_bytes()
        );
        assert!(validated.redactor().is_err());
        assert_eq!(
            validated.resolved.secrets["VALUE"].expose_secret(),
            value.as_bytes()
        );
    }

    #[test]
    fn sdk_redactor_preserves_validation_errors_without_prompting() {
        let _env = crate::tests::scrub_resolution_env();
        let config = crate::tests::resolve_test_config(HashMap::from([(
            "VALUE".into(),
            Secret {
                description: Some("missing value".into()),
                providers: Some(vec!["null".into()]),
                prompt: Some(true),
                ..Default::default()
            },
        )]));
        let mut config = config;
        for name in ["PASSWORD", "ACCESS_TOKEN"] {
            config.profiles.get_mut("default").unwrap().secrets.insert(
                name.into(),
                Secret {
                    description: Some("alternative credential".into()),
                    providers: Some(vec!["null".into()]),
                    at_least_one: Some(vec!["auth".into()]),
                    ..Default::default()
                },
            );
        }
        let mut spec = Secrets::new(config, None, None, None);
        spec.set_prompt_reader(|_, _, _| panic!("ordinary SDK resolution must not prompt"));
        let errors = match spec.validate().unwrap() {
            Ok(_) => panic!("missing required secret must fail validation"),
            Err(errors) => errors,
        };
        assert_eq!(errors.missing_required, vec!["VALUE"]);
        assert_eq!(errors.constraint_violations.len(), 1);
        assert_eq!(errors.constraint_violations[0].group, "auth");
        assert_eq!(
            errors.constraint_violations[0].secrets,
            vec!["ACCESS_TOKEN", "PASSWORD"]
        );
    }

    #[test]
    fn run_captures_generated_text_and_binary_delivery_before_materialization() {
        let _env = crate::tests::scrub_resolution_env();
        for binary in [false, true] {
            for as_path in [false, true] {
                let secret = Secret {
                    description: Some("generated value".into()),
                    providers: Some(vec!["null".into()]),
                    secret_type: Some(if binary { "x509_identity" } else { "password" }.into()),
                    generate: Some(if binary {
                        GenerateConfig::Options(GenerateOptions {
                            san: Some(vec!["dns:localhost".into()]),
                            ..Default::default()
                        })
                    } else {
                        GenerateConfig::Bool(true)
                    }),
                    as_path: Some(as_path),
                    ..Default::default()
                };
                let config =
                    crate::tests::resolve_test_config(HashMap::from([("VALUE".into(), secret)]));
                let spec = Secrets::new(config, None, None, None);
                let ordinary = spec
                    .validate_audited(false, Materialize::Values)
                    .unwrap()
                    .unwrap();
                let original = if as_path {
                    std::fs::read(ordinary.resolved.secrets["VALUE"].try_as_utf8().unwrap())
                        .unwrap()
                } else {
                    ordinary.resolved.secrets["VALUE"].expose_secret().to_vec()
                };
                assert_eq!(
                    ordinary.redactor().unwrap().redact(&original),
                    b"[REDACTED]"
                );
                let run = spec
                    .validate_audited(false, Materialize::Run)
                    .unwrap()
                    .unwrap();
                assert_eq!(run.redactions.len(), 1);
                let delivered = &run.resolved.secrets["VALUE"];
                let expected = if as_path {
                    std::fs::read(delivered.try_as_utf8().unwrap()).unwrap()
                } else {
                    delivered.expose_secret().to_vec()
                };
                assert_eq!(run.redactions[0].expose_secret(), expected);
            }
        }
    }

    #[test]
    fn run_captures_prompted_values() {
        let _env = crate::tests::scrub_resolution_env();
        let config = crate::tests::resolve_test_config(HashMap::from([(
            "VALUE".into(),
            Secret {
                description: Some("prompted value".into()),
                providers: Some(vec!["null".into()]),
                prompt: Some(true),
                ..Default::default()
            },
        )]));
        let mut spec = Secrets::new(config, None, None, None);
        spec.set_prompt_reader(|_, _, _| Ok(SecretBytes::from_utf8("synthetic-prompt-value")));
        let run = spec
            .validate_audited(false, Materialize::Run)
            .unwrap()
            .unwrap();
        assert_eq!(run.redactions[0].expose_secret(), b"synthetic-prompt-value");
    }
}
