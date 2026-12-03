//! Infisical provider
//!
//! This provider integrates with [Infisical](https://infisical.com) to store and
//! retrieve secrets over its REST API, against both Infisical Cloud and
//! self-hosted instances.
//!
//! # Authentication
//!
//! A machine identity's `client_id` and `client_secret` are exchanged for a
//! short-lived access token via Universal Auth, cached for the life of the
//! process. A `token` minted elsewhere is used directly instead, which is what
//! CI usually has to hand. Credentials come from the provider alias or from
//! `INFISICAL_CLIENT_ID` / `INFISICAL_CLIENT_SECRET` / `INFISICAL_TOKEN`.
//!
//! A machine identity configured for JWT or OIDC auth exchanges a JWT for the
//! same access token instead. That is the path for a workload that already
//! holds one -- a Kubernetes ServiceAccount token, a CI OIDC token, or a token
//! from an identity provider -- and it needs no long-lived client secret. Set
//! `?auth=jwt` (static keys or a JWKS in Infisical) or `?auth=oidc` (OIDC
//! discovery in Infisical) and name the machine identity with `?identity_id=`.
//! The JWT is read, in order, from the `jwt` provider credential or
//! `INFISICAL_JWT`, or from `?jwt_file=` or `INFISICAL_JWT_FILE`: the file is
//! named by the deployment, never guessed, so a pod projects a ServiceAccount
//! token for Infisical's audience and points `jwt_file=` at it. `auth=jwt` and
//! `auth=oidc` differ only in which Infisical login endpoint receives the JWT;
//! both rely on the identity's own validation settings. A ready-made token
//! applies to Universal Auth only: with JWT or OIDC auth selected, the JWT is
//! always exchanged, since an ambient access token may name a different
//! identity.
//!
//! Service tokens are not supported: Infisical deprecated them in favour of
//! machine identities.
//!
//! # URI Format
//!
//! `infisical://[host]/{project-id}[?env=slug&path=/prefix&tls=false]`
//!
//! The project is Infisical's own project UUID; its v4 API does not accept a
//! project slug. Query parameters:
//!
//! - `env` -- environment slug. When omitted, the SecretSpec profile names the
//!   environment, so a `production` profile reads Infisical's `production`
//!   environment. That holds for a `ref` too (0.20+), which names a folder and
//!   key but never an environment. Set it to read every profile from one
//!   environment, e.g. an instance whose environments do not correspond to
//!   profiles.
//! - `path` -- folder prefix holding SecretSpec's secrets (default:
//!   `/secretspec`).
//! - `tls` -- enable TLS: `true` (default) or `false`, for self-hosted
//!   instances served over plain HTTP.
//!
//! When no host is given, falls back to `INFISICAL_DOMAIN`, then to Infisical's
//! legacy `INFISICAL_API_URL`, then to `app.infisical.com`.
//!
//! # Examples
//!
//! - `infisical://app.infisical.com/7e2f...` -- Infisical Cloud (US)
//! - `infisical://eu.infisical.com/7e2f...` -- Infisical Cloud (EU)
//! - `infisical://vault.example.com/7e2f...?env=prod` -- pin one environment
//! - `infisical://localhost:8080/7e2f...?tls=false` -- self-hosted, plain HTTP
//!
//! # Secret Naming
//!
//! A secret lives at the folder `{path}/{project}/{profile}` in the
//! environment named by the profile, under the key itself:
//!
//! ```text
//! project "myapp", profile "prod", key "DATABASE_URL"
//!   -> environment prod
//!      secretPath  /secretspec/myapp/prod
//!      secretKey   DATABASE_URL
//! ```
//!
//! The profile names the folder as well as the environment, so that pinning
//! `?env=` moves every profile into one environment without two of them
//! landing on the same secret.
//!
//! Keys are stored verbatim: Infisical imposes no charset of its own, so no
//! rewriting is needed and distinct keys cannot collide. Folder names are
//! narrower, so a project or profile Infisical cannot spell is refused rather
//! than rewritten.
//!
//! A folder that imports another resolves the imported keys too, with
//! Infisical's own precedence: a secret defined directly in the folder wins
//! over an imported one, and a later import wins over an earlier one.
//!
//! Starting in 0.20, an all-missing read probes the environment root once to
//! distinguish an absent environment or project from ordinary absent secrets
//! and folders. The resulting error names the environment and whether the
//! profile or `?env=` selected it.

use super::ProviderBase as _;
use super::{Address, ProviderCredentials, ProviderUrl, credential_or_env, join_slash_path};
#[cfg(test)]
use super::{Provider, SyncProviderAdapter};
use crate::SecretBytes;
use crate::config::NativeAddress;
use crate::{Result, SecretSpecError};
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, OnceLock};

/// Default folder prefix holding SecretSpec's secrets.
const DEFAULT_PATH: &str = "/secretspec";
/// Infisical Cloud's US host, used when neither the URI nor the environment
/// names one.
const DEFAULT_HOST: &str = "app.infisical.com";

const CLIENT_ID: &str = "client_id";
const CLIENT_SECRET: &str = "client_secret";
const JWT: &str = "jwt";
const TOKEN: &str = "token";
const INFISICAL_CLIENT_ID_ENV: &str = "INFISICAL_CLIENT_ID";
const INFISICAL_CLIENT_SECRET_ENV: &str = "INFISICAL_CLIENT_SECRET";
const INFISICAL_JWT_ENV: &str = "INFISICAL_JWT";
const INFISICAL_JWT_FILE_ENV: &str = "INFISICAL_JWT_FILE";
const INFISICAL_IDENTITY_ID_ENV: &str = "INFISICAL_IDENTITY_ID";
const INFISICAL_TOKEN_ENV: &str = "INFISICAL_TOKEN";
/// The environment variables naming the instance, in the Infisical CLI's own
/// precedence order: `INFISICAL_DOMAIN` first, then the legacy
/// `INFISICAL_API_URL` it superseded but still honours (`util.GetEnvDomain`).
/// Reading only the current name would silently send an existing EU or
/// self-hosted setup, configured with the legacy one, to US Cloud.
const INFISICAL_DOMAIN_ENVS: [&str; 2] = ["INFISICAL_DOMAIN", "INFISICAL_API_URL"];

/// How the provider obtains an access token from a machine identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum InfisicalAuth {
    /// Exchange a machine identity's client ID and secret (the default).
    #[default]
    UniversalAuth,
    /// Exchange a JWT that the identity validates with static keys or a JWKS.
    Jwt,
    /// Exchange a JWT that the identity validates through OIDC discovery.
    Oidc,
}

impl InfisicalAuth {
    /// The login endpoint beneath `/api/v1/auth`, or `None` for Universal Auth,
    /// which has its own path.
    fn login_path(self) -> Option<&'static str> {
        match self {
            Self::UniversalAuth => None,
            Self::Jwt => Some("jwt-auth"),
            Self::Oidc => Some("oidc-auth"),
        }
    }

    /// The spelling used in the URI and in diagnostics.
    fn as_str(self) -> &'static str {
        match self {
            Self::UniversalAuth => "universal-auth",
            Self::Jwt => "jwt",
            Self::Oidc => "oidc",
        }
    }
}

/// Configuration for the Infisical provider.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InfisicalConfig {
    /// The Infisical API endpoint (e.g. `https://app.infisical.com`).
    pub endpoint: String,
    /// The Infisical project UUID.
    pub project_id: String,
    /// Environment slug. When `None`, the profile names the environment.
    pub environment: Option<String>,
    /// Folder prefix holding SecretSpec's secrets.
    pub path: String,
    /// How the machine identity authenticates.
    #[serde(default)]
    pub auth: InfisicalAuth,
    /// The machine identity ID, required by JWT and OIDC auth.
    #[serde(default)]
    pub identity_id: Option<String>,
    /// A file holding the JWT, for JWT and OIDC auth.
    #[serde(default)]
    pub jwt_file: Option<String>,
}

impl Default for InfisicalConfig {
    fn default() -> Self {
        Self {
            endpoint: format!("https://{DEFAULT_HOST}"),
            project_id: String::new(),
            environment: None,
            path: DEFAULT_PATH.to_string(),
            auth: InfisicalAuth::UniversalAuth,
            identity_id: None,
            jwt_file: None,
        }
    }
}

impl InfisicalConfig {
    /// Reads `INFISICAL_DOMAIN` into an endpoint.
    ///
    /// The URI names a host, so the endpoint is a host too: a domain carrying
    /// a path is refused rather than accepted into a config that
    /// [`uri`](super::Provider::uri) could not render back.
    ///
    /// A trailing `/api` is the exception, and is dropped rather than refused.
    /// Infisical's own CLI appends `/api` to the domain unless it is already
    /// there, so the suffix is common in a working configuration -- one that
    /// SecretSpec should read the same way, since it appends `/api` too.
    fn endpoint_from_domain(var: &str, domain: &str, http_scheme: &str) -> Result<String> {
        let domain = domain.trim_end_matches('/');
        let domain = domain.strip_suffix("/api").unwrap_or(domain);
        let absolute = if domain.starts_with("http://") || domain.starts_with("https://") {
            domain.to_string()
        } else {
            format!("{http_scheme}://{domain}")
        };

        let parsed = url::Url::parse(&absolute).map_err(|e| {
            SecretSpecError::ProviderOperationFailed(format!("Invalid {var} '{domain}': {e}"))
        })?;
        if !parsed.path().trim_matches('/').is_empty() {
            return Err(SecretSpecError::ProviderOperationFailed(format!(
                "Invalid {var} '{domain}': it names a path. Infisical's \
                 API is addressed at the host, e.g. https://vault.example.com."
            )));
        }
        Ok(absolute)
    }

    /// The instance named by the environment, with the variable that named it
    /// so an error can report the one the user actually set.
    fn env_domain() -> Option<(&'static str, String)> {
        Self::pick_domain(|var| std::env::var(var).ok())
    }

    /// The first variable in [`INFISICAL_DOMAIN_ENVS`] that names an instance.
    ///
    /// Trimmed and empty-filtered to match the CLI's `GetEnvDomain`, so a blank
    /// variable falls through to the next rather than being taken as a domain.
    /// Split from [`env_domain`](Self::env_domain) so the precedence is
    /// testable without mutating the process environment.
    fn pick_domain(lookup: impl Fn(&str) -> Option<String>) -> Option<(&'static str, String)> {
        INFISICAL_DOMAIN_ENVS.iter().find_map(|var| {
            let value = lookup(var)?;
            let value = value.trim().to_string();
            (!value.is_empty()).then_some((*var, value))
        })
    }
}

impl TryFrom<&ProviderUrl> for InfisicalConfig {
    type Error = SecretSpecError;

    fn try_from(url: &ProviderUrl) -> std::result::Result<Self, Self::Error> {
        let scheme = url.scheme();
        if scheme != "infisical" {
            return Err(SecretSpecError::ProviderOperationFailed(format!(
                "Invalid scheme '{scheme}' for infisical provider. Expected 'infisical'."
            )));
        }

        // An unreadable `tls` is refused rather than read as one of its two
        // meanings: the knob is explicit, so a typo in it should be too.
        let use_tls = url
            .query_pairs()
            .find(|(k, _)| k == "tls")
            .map(|(_, v)| match v.as_ref() {
                "true" | "1" => Ok(true),
                "false" | "0" => Ok(false),
                other => Err(SecretSpecError::ProviderOperationFailed(format!(
                    "Unknown tls value '{other}'. Expected 'true' or 'false'."
                ))),
            })
            .transpose()?
            .unwrap_or(true);
        let http_scheme = if use_tls { "https" } else { "http" };

        // Host from the URI, else the environment, else Infisical Cloud.
        let endpoint = match url.host().filter(|s| !s.is_empty()) {
            Some(host) => match url.port() {
                Some(port) => format!("{http_scheme}://{host}:{port}"),
                None => format!("{http_scheme}://{host}"),
            },
            // The domain is a full URL in Infisical's own CLI.
            None => match Self::env_domain() {
                Some((var, domain)) => Self::endpoint_from_domain(var, &domain, http_scheme)?,
                None => format!("{http_scheme}://{DEFAULT_HOST}"),
            },
        };

        // The project UUID is the URI path; Infisical's v4 API has no slug form.
        let project_id = url.path().trim_matches('/').to_string();
        if project_id.is_empty() {
            return Err(SecretSpecError::ProviderOperationFailed(
                "No Infisical project given. Name the project UUID in the URI, e.g. \
                 infisical://app.infisical.com/7e2f1a4c-....  Infisical's API takes the \
                 project's UUID (Project Settings -> Project ID), not its slug."
                    .to_string(),
            ));
        }
        if project_id.contains('/') {
            return Err(SecretSpecError::ProviderOperationFailed(format!(
                "Invalid Infisical project '{project_id}': expected a single project UUID. \
                 The folder holding the secrets is set with `?path=` instead."
            )));
        }

        let environment = url.query_value("env").filter(|s| !s.is_empty());

        let auth = match url.query_value("auth").as_deref() {
            None | Some("universal-auth") => InfisicalAuth::UniversalAuth,
            Some("jwt" | "jwt-auth") => InfisicalAuth::Jwt,
            Some("oidc" | "oidc-auth") => InfisicalAuth::Oidc,
            Some(other) => {
                return Err(SecretSpecError::ProviderOperationFailed(format!(
                    "Unknown Infisical auth '{other}'. Expected 'universal-auth', 'jwt', or 'oidc'."
                )));
            }
        };
        let identity_id = url.query_value("identity_id");
        let jwt_file = url.query_value("jwt_file");
        if auth == InfisicalAuth::UniversalAuth && (identity_id.is_some() || jwt_file.is_some()) {
            return Err(SecretSpecError::ProviderOperationFailed(
                "Infisical `identity_id` and `jwt_file` only apply to JWT or OIDC auth. Add \
                 `auth=jwt` or `auth=oidc` to the URI."
                    .to_string(),
            ));
        }

        let path = match url.query_value("path").filter(|s| !s.is_empty()) {
            Some(p) => {
                let trimmed = p.trim_end_matches('/');
                if trimmed.starts_with('/') {
                    trimmed.to_string()
                } else {
                    format!("/{trimmed}")
                }
            }
            None => DEFAULT_PATH.to_string(),
        };

        Ok(Self {
            endpoint,
            project_id,
            environment,
            path,
            auth,
            identity_id,
            jwt_file,
        })
    }
}

/// One secret's location in Infisical's own terms. Holds no secret value, so it
/// is safe to render in an error or a test failure.
#[derive(Debug)]
struct Location {
    environment: String,
    secret_path: String,
    key: String,
}

/// The distinction an environment diagnostic needs to retain after a secret
/// read. An HTTP 200 without a usable value is not Infisical's ambiguous 404.
enum SecretRead {
    Response(Option<SecretBytes>),
    NotFound,
}

/// Infisical provider.
pub struct InfisicalProvider {
    retry_policy: super::RetryPolicy,
    config: InfisicalConfig,
    /// Credentials supplied by the provider alias.
    credentials: ProviderCredentials,
    /// The Universal Auth access token, fetched once per process. Infisical's
    /// tokens are short-lived (7200s by default), which outlives any single
    /// SecretSpec invocation.
    ///
    /// Async, because the exchange itself must be serialized rather than merely
    /// its result: a batch read fetches distinct addresses concurrently, and a
    /// cell that only guards the completed token lets every caller log in and
    /// then discard all but one. Infisical supports client secrets with a
    /// one-use limit, for which the surplus exchanges are not just waste but a
    /// hard failure.
    token: tokio::sync::OnceCell<SecretBytes>,
    /// One HTTP client for every request, so a run of secrets reuses the
    /// connection rather than building a pool per call.
    http: OnceLock<reqwest::Client>,
    /// The session's profile, set by [`super::Provider::set_profile`] before any I/O.
    ///
    /// A convention address names the profile itself, so this only answers for a
    /// `ref`, whose coordinates name a folder and key but never an environment.
    /// It is deliberately not part of [`InfisicalConfig`]: the environment a
    /// profile implies must not reach [`uri`](super::Provider::uri) or
    /// [`storage_identity`](super::Provider::storage_identity), or the same store would
    /// take one identity per profile.
    profile: Mutex<Option<String>>,
}

crate::register_provider! {
    struct: InfisicalProvider,
    config: InfisicalConfig,
    metadata: &super::catalog::INFISICAL,
    native_async: true,
}

impl InfisicalProvider {
    /// Creates a new InfisicalProvider with the given configuration.
    pub fn new(config: InfisicalConfig) -> Self {
        Self {
            config,
            credentials: ProviderCredentials::new(),
            retry_policy: super::RetryPolicy::default(),
            token: tokio::sync::OnceCell::new(),
            http: OnceLock::new(),
            profile: Mutex::new(None),
        }
    }

    /// The shared HTTP client.
    fn http(&self) -> &reqwest::Client {
        self.http.get_or_init(super::http::default_client)
    }

    /// The profile this session resolves under, if [`super::Provider::set_profile`] has
    /// run.
    ///
    /// A blank profile is treated as absent: an empty environment slug would
    /// build a request Infisical answers with a 404 that reads as a missing
    /// secret, rather than as the missing configuration it is.
    fn session_profile(&self) -> Option<String> {
        self.profile
            .lock()
            .ok()?
            .as_deref()
            .map(str::trim)
            .filter(|profile| !profile.is_empty())
            .map(str::to_string)
    }

    /// Explains which SecretSpec setting selected an environment Infisical
    /// could not find.
    fn missing_environment_error(&self, environment: &str) -> SecretSpecError {
        let source = if self.config.environment.is_some() {
            "The provider URI selected it with `?env=`."
        } else {
            "The active SecretSpec profile selected it because the provider URI does not pin an \
             environment with `?env=`."
        };
        SecretSpecError::ProviderOperationFailed(format!(
            "Infisical could not find environment '{}' in project {} (or the project itself is \
             unavailable). {source}",
            environment, self.config.project_id
        ))
    }

    /// Renders the provider URI with the supplied entry-addressing defaults.
    ///
    /// The public URI passes the configured environment and path through, and
    /// names the auth settings too: they are attribution, not addressing, so
    /// `auth_settings` drops them from both storage identities, where two
    /// aliases that authenticate differently but address the same store must
    /// not take distinct identities. Entry comparison omits the environment
    /// and path from the underlying project container and resolves them
    /// alongside the address instead, so aliases with different defaults can
    /// still compare the physical entries they actually reach without changing
    /// either alias's cache identity.
    fn render_uri(
        &self,
        environment: Option<&str>,
        path: Option<&str>,
        auth_settings: bool,
    ) -> String {
        let plain_http = self.config.endpoint.starts_with("http://");
        let host = self
            .config
            .endpoint
            .trim_start_matches("https://")
            .trim_start_matches("http://");
        let mut uri = format!("infisical://{host}/{}", self.config.project_id);
        let mut query = Vec::new();
        if let Some(env) = environment {
            query.push(format!("env={}", ProviderUrl::encode_query(env)));
        }
        if let Some(path) = path.filter(|path| *path != DEFAULT_PATH) {
            query.push(format!("path={}", ProviderUrl::encode_query(path)));
        }
        if auth_settings {
            if self.config.auth != InfisicalAuth::UniversalAuth {
                query.push(format!("auth={}", self.config.auth.as_str()));
            }
            if let Some(identity_id) = &self.config.identity_id {
                query.push(format!(
                    "identity_id={}",
                    ProviderUrl::encode_query(identity_id)
                ));
            }
            if let Some(jwt_file) = &self.config.jwt_file {
                query.push(format!("jwt_file={}", ProviderUrl::encode_query(jwt_file)));
            }
        }
        if plain_http {
            query.push("tls=false".to_string());
        }
        if !query.is_empty() {
            uri.push('?');
            uri.push_str(&query.join("&"));
        }
        uri
    }

    /// Resolves an address to one secret's Infisical location.
    ///
    /// `item` carries the folder and the key together, so convention and `ref`
    /// addresses share one spelling of the layout. The environment comes from
    /// `?env=`, else the profile: a convention address names the profile, and a
    /// `ref` takes the one the session resolves under, so both spell the same
    /// environment for the same run.
    fn locate(&self, addr: Address<'_>) -> Result<Location> {
        let coords = self.resolve_coords(addr)?;

        let environment = match (&self.config.environment, addr) {
            (Some(env), _) => env.clone(),
            (None, Address::Convention { profile, .. }) => profile.to_string(),
            (None, Address::Native(_)) => self.session_profile().ok_or_else(|| {
                SecretSpecError::ProviderOperationFailed(
                    "No Infisical environment for this ref. Name one in the provider URI, \
                     e.g. infisical://app.infisical.com/{project-id}?env=prod. A provider \
                     credential is resolved without a profile, so its ref always needs one."
                        .to_string(),
                )
            })?,
        };

        // A leading slash distinguishes the two forms a ref can take: `/DB`
        // names the environment's root, while `DB` and `team/DB` alike are read
        // under the configured prefix. Trimming the slash first would move a
        // root secret under the prefix, where reading it finds nothing; reading
        // a relative folder from the root instead would put the prefix out of
        // reach of every ref that names a folder.
        let (secret_path, key) = match coords.item.rsplit_once('/') {
            Some((folder, key)) => {
                let folder = folder.trim_end_matches('/');
                let secret_path = match folder {
                    "" => "/".to_string(),
                    relative if !relative.starts_with('/') => {
                        join_slash_path(&self.config.path, relative)
                    }
                    absolute => absolute.to_string(),
                };
                (secret_path, key.to_string())
            }
            // A bare name sits at the folder prefix itself.
            None => (self.config.path.clone(), coords.item.clone()),
        };
        if key.is_empty() {
            return Err(SecretSpecError::ProviderOperationFailed(format!(
                "Invalid Infisical ref '{}': it names a folder, not a secret.",
                coords.item
            )));
        }

        Ok(Location {
            environment,
            secret_path,
            key,
        })
    }

    /// Resolves the access token, logging in at most once.
    ///
    /// An already-minted token is used directly in the default Universal Auth
    /// mode; otherwise a machine identity's credentials or JWT are exchanged
    /// for one. Infisical's tokens are short-lived (7200s by default), which
    /// outlives any single SecretSpec invocation, so the token is fetched once
    /// and never renewed.
    ///
    /// The login is awaited rather than blocked on: this runs inside the
    /// runtime that [`block_on`](super::block_on) already entered for the
    /// request, and blocking there would panic.
    async fn resolve_token(&self) -> Result<&SecretBytes> {
        // `get_or_try_init` runs one initializer at a time: a concurrent caller
        // waits for the in-flight exchange and takes its token rather than
        // starting a second one. On failure the cell stays empty, so a later
        // call retries instead of caching the error.
        self.token
            .get_or_try_init(|| async {
                // A ready-made token is honoured only in the default auth mode.
                // JWT and OIDC auth name the identity in the URI, so an ambient
                // access token there could belong to a different identity or be
                // stale; the JWT is always exchanged instead. An absent
                // credential permits login.
                let ready_made = (self.config.auth == InfisicalAuth::UniversalAuth)
                    .then(|| credential_or_env(&self.credentials, TOKEN, INFISICAL_TOKEN_ENV))
                    .flatten();
                match ready_made {
                    Some(token) => Ok(token),
                    None => self.login().await,
                }
            })
            .await
    }

    /// Exchanges the configured machine identity credentials or JWT for an
    /// access token.
    async fn login(&self) -> Result<SecretBytes> {
        match self.config.auth {
            InfisicalAuth::UniversalAuth => self.login_universal_auth().await,
            InfisicalAuth::Jwt | InfisicalAuth::Oidc => self.login_with_jwt().await,
        }
    }

    /// Exchanges a machine identity's client ID and secret for an access token.
    async fn login_universal_auth(&self) -> Result<SecretBytes> {
        let client_id = credential_or_env(&self.credentials, CLIENT_ID, INFISICAL_CLIENT_ID_ENV);
        let client_secret = credential_or_env(
            &self.credentials,
            CLIENT_SECRET,
            INFISICAL_CLIENT_SECRET_ENV,
        );

        // A half-specified identity is an error: falling back to an anonymous
        // request would fail later with an opaque 401 instead.
        let (client_id, client_secret) = match (client_id, client_secret) {
            (Some(id), Some(secret)) => (id, secret),
            (None, None) => {
                return Err(SecretSpecError::ProviderOperationFailed(format!(
                    "No Infisical credentials found. Configure the {CLIENT_ID} and \
                     {CLIENT_SECRET} provider credentials (or a ready-made {TOKEN}), or set \
                     {INFISICAL_CLIENT_ID_ENV} and {INFISICAL_CLIENT_SECRET_ENV} (or \
                     {INFISICAL_TOKEN_ENV}). For a workload that already holds a JWT, set \
                     `auth=jwt` or `auth=oidc` with `identity_id=` and `jwt_file=` in the \
                     provider URI instead."
                )));
            }
            (Some(_), None) => {
                return Err(SecretSpecError::ProviderOperationFailed(format!(
                    "Infisical {CLIENT_SECRET} is missing. Configure the {CLIENT_SECRET} \
                     provider credential, or set {INFISICAL_CLIENT_SECRET_ENV}."
                )));
            }
            (None, Some(_)) => {
                return Err(SecretSpecError::ProviderOperationFailed(format!(
                    "Infisical {CLIENT_ID} is missing. Configure the {CLIENT_ID} provider \
                     credential, or set {INFISICAL_CLIENT_ID_ENV}."
                )));
            }
        };

        let url = format!("{}/api/v1/auth/universal-auth/login", self.config.endpoint);
        let body = serde_json::json!({
            "clientId": client_id.try_as_utf8()?,
            "clientSecret": client_secret.try_as_utf8()?,
        });
        self.post_login(&url, body).await
    }

    /// Exchanges a JWT for an access token at the endpoint the selected auth
    /// method uses. The identity's own configuration decides how Infisical
    /// validates the JWT: static keys or a JWKS for `jwt-auth`, OIDC discovery
    /// for `oidc-auth`.
    async fn login_with_jwt(&self) -> Result<SecretBytes> {
        let identity_id = self.identity_id()?;
        let jwt = self.resolve_jwt()?;
        let path = self
            .config
            .auth
            .login_path()
            .expect("JWT auth selects a login path");
        let url = format!("{}/api/v1/auth/{path}/login", self.config.endpoint);
        let body = serde_json::json!({
            "identityId": identity_id,
            "jwt": jwt.try_as_utf8()?,
        });
        self.post_login(&url, body).await
    }

    /// Posts a login body and returns the access token it carries. Kept in one
    /// place so every auth method parses the same response shape.
    async fn post_login(&self, url: &str, body: serde_json::Value) -> Result<SecretBytes> {
        // Keep the authentication connection out of the pool used for secret reads.
        let auth_client = super::http::default_client();
        let response = super::http::send(
            self.retry_policy,
            "Infisical",
            auth_client.post(url).json(&body),
            false,
        )
        .await
        .map_err(super::retry::terminal)?;

        if !response.status().is_success() {
            let status = response.status();
            let body = Self::response_body(response).await?;
            return Err(SecretSpecError::ProviderOperationFailed(format!(
                "Infisical login returned HTTP {status}: {}",
                Self::error_message(&body)
            )));
        }

        let parsed: serde_json::Value = response
            .json()
            .await
            .map_err(|e| {
                super::http::body_error(
                    SecretSpecError::ProviderOperationFailed(format!(
                        "Failed to parse Infisical login response: {}",
                        crate::error::display_error_chain(&e)
                    )),
                    e,
                )
            })
            .map_err(super::retry::terminal)?;

        let token = parsed["accessToken"].as_str().ok_or_else(|| {
            SecretSpecError::ProviderOperationFailed(
                "Infisical login response missing accessToken".to_string(),
            )
        })?;

        Ok(SecretBytes::from_utf8(token.to_string()))
    }

    /// The machine identity ID a JWT or OIDC identity logs in as.
    ///
    /// The ID is an identifier, not a credential, so it may live in the URI or
    /// the environment without becoming a provider credential.
    fn identity_id(&self) -> Result<String> {
        self.config
            .identity_id
            .clone()
            .or_else(|| {
                std::env::var(INFISICAL_IDENTITY_ID_ENV)
                    .ok()
                    .map(|value| value.trim().to_string())
                    .filter(|value| !value.is_empty())
            })
            .ok_or_else(|| {
                SecretSpecError::ProviderOperationFailed(format!(
                    "No Infisical machine identity ID for {} auth. Set `identity_id=` in the \
                     provider URI or {INFISICAL_IDENTITY_ID_ENV}.",
                    self.config.auth.as_str()
                ))
            })
    }

    /// The JWT to exchange, from the most explicit source available.
    ///
    /// A credential or `INFISICAL_JWT` wins, then an explicit file. No token
    /// source is guessed: the deployment names the file, so a pod projects a
    /// ServiceAccount token for Infisical's audience and points `jwt_file=`
    /// at it rather than reusing a token minted for the Kubernetes API.
    fn resolve_jwt(&self) -> Result<SecretBytes> {
        if let Some(jwt) = credential_or_env(&self.credentials, JWT, INFISICAL_JWT_ENV) {
            let jwt = jwt.try_as_utf8()?.trim().to_string();
            if jwt.is_empty() {
                return Err(SecretSpecError::ProviderOperationFailed(
                    "The Infisical JWT credential is empty.".to_string(),
                ));
            }
            return Ok(SecretBytes::from_utf8(jwt));
        }

        let from_env = std::env::var(INFISICAL_JWT_FILE_ENV)
            .ok()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty());
        let Some(path) = self.config.jwt_file.clone().or(from_env) else {
            return Err(SecretSpecError::ProviderOperationFailed(format!(
                "No JWT available for Infisical {} auth. Configure the {JWT} provider \
                 credential or {INFISICAL_JWT_ENV}, or point `jwt_file=` (or \
                 {INFISICAL_JWT_FILE_ENV}) at a token file -- a Kubernetes pod projects a \
                 ServiceAccount token for Infisical's audience and names it with \
                 `jwt_file=`.",
                self.config.auth.as_str()
            )));
        };

        let jwt = std::fs::read_to_string(&path).map_err(|error| {
            SecretSpecError::ProviderOperationFailed(format!(
                "Failed to read the Infisical JWT from '{path}': {error}"
            ))
        })?;
        let jwt = jwt.trim();
        if jwt.is_empty() {
            return Err(SecretSpecError::ProviderOperationFailed(format!(
                "The Infisical JWT file '{path}' is empty."
            )));
        }
        Ok(SecretBytes::from_utf8(jwt.to_string()))
    }

    /// Infisical's error envelope carries a human-readable `message`; the
    /// status code, not this text, decides control flow.
    fn error_message(body: &str) -> String {
        serde_json::from_str::<serde_json::Value>(body)
            .ok()
            .and_then(|v| v["message"].as_str().map(str::to_string))
            .unwrap_or_else(|| body.to_string())
    }

    /// Reads a response body without hiding transport/decompression failures
    /// behind an empty string and a later, misleading JSON parse error.
    async fn response_body(response: reqwest::Response) -> Result<String> {
        let status = response.status();
        response.text().await.map_err(|e| {
            super::http::body_error(
                SecretSpecError::ProviderOperationFailed(format!(
                    "Failed to read Infisical HTTP {status} response body: {}",
                    crate::error::display_error_chain(&e)
                )),
                e,
            )
        })
    }

    /// The query shared by every read: which project, environment and folder.
    ///
    /// `expandSecretReferences` follows Infisical's own default and CLI: a
    /// `${...}` reference is a feature its users configure deliberately, so the
    /// value SecretSpec hands over is the resolved one.
    ///
    /// `viewSecretValue` is set explicitly rather than left to its default,
    /// since Infisical can withhold a value from an identity that may only see
    /// that a secret exists. Requesting the value does not guarantee it, so
    /// every read is checked with [`secret_value`](Self::secret_value).
    fn read_query<'q>(
        &'q self,
        environment: &'q str,
        secret_path: &'q str,
    ) -> Vec<(&'static str, &'q str)> {
        vec![
            ("projectId", self.config.project_id.as_str()),
            ("environment", environment),
            ("secretPath", secret_path),
            ("expandSecretReferences", "true"),
            ("viewSecretValue", "true"),
        ]
    }

    /// A metadata-only root listing used solely to check whether an
    /// environment exists.
    ///
    /// Unlike a secret read, this must not retrieve or expand values: every
    /// secret at the root is unrelated to the missing entry being diagnosed.
    fn environment_probe_query<'q>(&'q self, environment: &'q str) -> Vec<(&'static str, &'q str)> {
        vec![
            ("projectId", self.config.project_id.as_str()),
            ("environment", environment),
            ("secretPath", "/"),
            ("expandSecretReferences", "false"),
            ("viewSecretValue", "false"),
        ]
    }

    /// Reads one secret's value from its JSON, rejecting a value Infisical
    /// withheld.
    ///
    /// An identity allowed to see that a secret exists, but not to read it,
    /// still gets HTTP 200: the value is replaced with a placeholder and
    /// `secretValueHidden` is set. Passing that placeholder on would export a
    /// literal `<hidden-by-infisical>` to the process SecretSpec runs, so it is
    /// reported as the refusal it is.
    fn secret_value(secret: &serde_json::Value, key: &str) -> Result<Option<SecretBytes>> {
        if secret["secretValueHidden"].as_bool() == Some(true) {
            return Err(SecretSpecError::ProviderOperationFailed(format!(
                "Infisical withheld the value of '{key}': this identity may see that the \
                 secret exists but not read it. Grant it permission to read secret values."
            )));
        }
        Ok(secret["secretValue"]
            .as_str()
            .map(|v| SecretBytes::from_utf8(v.to_string())))
    }

    /// The URL naming one secret.
    ///
    /// Infisical accepts any non-empty key -- spaces and non-ASCII included --
    /// so the key is escaped as a path segment rather than interpolated.
    fn secret_url(&self, key: &str) -> Result<String> {
        let mut url = url::Url::parse(&self.config.endpoint).map_err(|e| {
            SecretSpecError::ProviderOperationFailed(format!(
                "Invalid Infisical endpoint '{}': {e}",
                self.config.endpoint
            ))
        })?;
        url.path_segments_mut()
            .map_err(|_| {
                SecretSpecError::ProviderOperationFailed(format!(
                    "Invalid Infisical endpoint '{}': not a base URL",
                    self.config.endpoint
                ))
            })?
            .extend(["api", "v4", "secrets", key]);
        Ok(url.into())
    }

    /// Reads one secret, by version when the ref pins one.
    async fn get_async(&self, loc: &Location, version: Option<&str>) -> Result<SecretRead> {
        let url = self.secret_url(&loc.key)?;
        let mut query = self.read_query(&loc.environment, &loc.secret_path);
        if let Some(version) = version {
            query.push(("version", version));
        }

        let response = self.send(reqwest::Method::GET, &url, &query, None).await?;
        let status = response.status();
        let body = Self::response_body(response).await?;

        match status {
            StatusCode::OK => {
                let parsed: serde_json::Value = serde_json::from_str(&body).map_err(|e| {
                    SecretSpecError::ProviderOperationFailed(format!(
                        "Failed to parse Infisical response: {e}"
                    ))
                })?;
                Self::secret_value(&parsed["secret"], &loc.key).map(SecretRead::Response)
            }
            // A 404 covers a missing secret, folder, environment and project
            // alike. The caller decides when an all-missing operation warrants
            // an environment probe, so a batch can share one probe across all
            // of its version-pinned reads.
            StatusCode::NOT_FOUND => Ok(SecretRead::NotFound),
            _ => Err(self.http_error(status, &body, "reading a secret")),
        }
    }

    /// Folds a list response's imported secrets into the keys read directly
    /// from the folder.
    ///
    /// A folder can import others, and the list endpoint answers with those in
    /// a separate `imports` array rather than merged into `secrets` (it sets
    /// `includeImports` by default, so they arrive whether or not they are
    /// asked for). Ignoring them would make a batch read disagree with a
    /// single read of the same key, which does resolve imports: `check` and
    /// `run` would call an imported secret missing while `get` returned it.
    ///
    /// The precedence mirrors the Infisical CLI's `InjectRawImportedSecret`, so
    /// a value resolves the same way here as it does through their own tool: a
    /// secret defined directly in the folder wins over any import, and among
    /// imports a later entry wins over an earlier one (the CLI walks the array
    /// in reverse, taking the first value it finds for a key).
    fn merge_imports(
        parsed: &serde_json::Value,
        listed: &mut HashMap<String, SecretBytes>,
    ) -> Result<()> {
        // Absent rather than empty on an instance that predates imports, or on
        // a folder that imports nothing.
        let Some(imports) = parsed["imports"].as_array() else {
            return Ok(());
        };

        for import in imports.iter().rev() {
            let Some(secrets) = import["secrets"].as_array() else {
                continue;
            };
            for secret in secrets {
                let Some(key) = secret["secretKey"].as_str() else {
                    continue;
                };
                // A direct secret, or a higher-precedence import, already
                // claimed this key.
                if listed.contains_key(key) {
                    continue;
                }
                // Withheld values are refused here exactly as for a direct
                // secret: an imported key the identity may not read must not
                // arrive as the literal placeholder.
                if let Some(value) = Self::secret_value(secret, key)? {
                    listed.insert(key.to_string(), value);
                }
            }
        }
        Ok(())
    }

    /// Lists every secret in one folder, indexed by key. Infisical has no
    /// fetch-these-N-names endpoint, so a batch read lists the folder once.
    async fn list_async(
        &self,
        environment: &str,
        secret_path: &str,
    ) -> Result<Option<HashMap<String, SecretBytes>>> {
        let url = format!("{}/api/v4/secrets", self.config.endpoint);
        let query = self.read_query(environment, secret_path);

        let response = self.send(reqwest::Method::GET, &url, &query, None).await?;
        let status = response.status();
        let body = Self::response_body(response).await?;

        match status {
            StatusCode::OK => {
                let parsed: serde_json::Value = serde_json::from_str(&body).map_err(|e| {
                    SecretSpecError::ProviderOperationFailed(format!(
                        "Failed to parse Infisical response: {e}"
                    ))
                })?;
                let secrets = parsed["secrets"].as_array().ok_or_else(|| {
                    SecretSpecError::ProviderOperationFailed(
                        "Infisical list response missing `secrets`".to_string(),
                    )
                })?;
                let mut listed = HashMap::new();
                for secret in secrets {
                    let Some(key) = secret["secretKey"].as_str() else {
                        continue;
                    };
                    // A withheld value is refused here rather than dropped:
                    // omitting it would read as a secret that is simply unset.
                    if let Some(value) = Self::secret_value(secret, key)? {
                        listed.insert(key.to_string(), value);
                    }
                }
                Self::merge_imports(&parsed, &mut listed)?;
                Ok(Some(listed))
            }
            // The caller decides whether this is an absent folder or an absent
            // environment. Infisical uses the same 404 for both.
            StatusCode::NOT_FOUND => Ok(None),
            _ => Err(self.http_error(status, &body, "listing secrets")),
        }
    }

    /// Checks the environment's root to distinguish an ordinary missing
    /// secret/folder from an environment (or project) Infisical cannot find.
    ///
    /// The root folder always exists in a real environment. Inspecting only the
    /// HTTP status avoids parsing or exposing any unrelated root-level secrets.
    async fn ensure_environment_exists_async(&self, environment: &str) -> Result<()> {
        let url = format!("{}/api/v4/secrets", self.config.endpoint);
        let query = self.environment_probe_query(environment);
        let response = self
            .send_response(reqwest::Method::GET, &url, &query, None, false)
            .await?;
        let status = response.status();

        match status {
            StatusCode::OK => Ok(()),
            StatusCode::NOT_FOUND => Err(self.missing_environment_error(environment)),
            _ => {
                let body = Self::response_body(response).await?;
                Err(self.http_error(status, &body, "checking an environment"))
            }
        }
    }

    /// Writes a secret, creating its folder when Infisical requires one.
    ///
    /// Infisical separates creating a secret from updating one, and does not
    /// create a folder implicitly: writing into a folder that does not exist
    /// fails and stores nothing, not even part of the path. Each request is
    /// chosen from the status of the one before it, so updating an existing
    /// secret costs a single call, and only a new secret costs more.
    async fn set_async(&self, loc: &Location, value: &SecretBytes) -> Result<()> {
        // A secret that is merely absent, and a folder that is absent, both
        // answer 404 here.
        if self
            .write_secret(reqwest::Method::PATCH, loc, value)
            .await?
        {
            return Ok(());
        }
        if self.write_secret(reqwest::Method::POST, loc, value).await? {
            return Ok(());
        }

        // The folder is what is missing, unless the secret lives at the root,
        // which always exists -- then the 404 is the environment's.
        if loc.secret_path == "/" {
            return Err(self.missing_environment_error(&loc.environment));
        }
        let refused = self.create_folder(loc).await?;

        if self.write_secret(reqwest::Method::POST, loc, value).await? {
            return Ok(());
        }
        Err(SecretSpecError::ProviderOperationFailed(format!(
            "Infisical could not find the folder '{}' in environment '{}' even after \
             creating it{}",
            loc.secret_path,
            loc.environment,
            match refused {
                Some(reason) => format!(", which reported: {reason}"),
                None => ".".to_string(),
            }
        )))
    }

    /// Creates or updates one secret. `Ok(false)` reports the 404 that means
    /// the secret, its folder or its environment is absent; the caller decides
    /// which, since Infisical answers all three alike.
    async fn write_secret(
        &self,
        method: reqwest::Method,
        loc: &Location,
        value: &SecretBytes,
    ) -> Result<bool> {
        let value = super::require_utf8("infisical", value)?;
        let url = self.secret_url(&loc.key)?;
        let body = serde_json::json!({
            "projectId": self.config.project_id,
            "environment": loc.environment,
            "secretPath": loc.secret_path,
            "secretValue": value,
        });

        let response = self.send(method, &url, &[], Some(body)).await?;
        let status = response.status();
        if status == StatusCode::NOT_FOUND {
            return Ok(false);
        }
        let body = Self::response_body(response).await?;
        if status.is_success() {
            Self::written(&body, &loc.key)?;
            return Ok(true);
        }
        Err(self.http_error(status, &body, "writing a secret"))
    }

    /// Confirms a write that answered 200 actually stored the value.
    ///
    /// A project can carry an approval policy, under which a write is not a
    /// write but a change request: Infisical still answers 200, with an
    /// `approval` in place of the `secret`, and the value lands only once a
    /// human merges it. Reading that as success would have `set` report a
    /// secret stored that nobody can read back.
    fn written(body: &str, key: &str) -> Result<()> {
        let parsed: serde_json::Value = match serde_json::from_str(body) {
            Ok(parsed) => parsed,
            // A 200 whose body will not parse is left alone: the write is the
            // server's word, and the shape is only consulted to catch the
            // approval case.
            Err(_) => return Ok(()),
        };
        let Some(approval) = parsed.get("approval") else {
            return Ok(());
        };
        let status = approval["status"].as_str().unwrap_or("open");
        Err(SecretSpecError::ProviderOperationFailed(format!(
            "Infisical did not store '{key}': this project has an approval policy, so the \
             write opened a change request ({status}) instead. The value lands once the \
             request is approved in Infisical."
        )))
    }

    /// Creates the folder holding a secret, and any parent it still needs:
    /// Infisical creates the intermediate levels of a nested path in the one
    /// call.
    /// Returns whatever a refused creation said, for the caller to quote if
    /// the write that follows still fails.
    async fn create_folder(&self, loc: &Location) -> Result<Option<String>> {
        let (parent, name) = loc
            .secret_path
            .rsplit_once('/')
            .map(|(parent, name)| {
                let parent = if parent.is_empty() { "/" } else { parent };
                (parent.to_string(), name.to_string())
            })
            .ok_or_else(|| {
                SecretSpecError::ProviderOperationFailed(format!(
                    "Invalid Infisical folder '{}': paths are absolute, e.g. /secretspec.",
                    loc.secret_path
                ))
            })?;

        let url = format!("{}/api/v2/folders", self.config.endpoint);
        let body = serde_json::json!({
            "projectId": self.config.project_id,
            "environment": loc.environment,
            "path": parent,
            "name": name,
        });

        let response = self
            .send(reqwest::Method::POST, &url, &[], Some(body))
            .await?;
        let status = response.status();
        if status.is_success() {
            return Ok(None);
        }
        let body = Self::response_body(response).await?;
        // A folder that already exists answers 400, and so does a folder a
        // concurrent SecretSpec run created. Telling those apart would mean
        // reading the message, so the write that follows decides instead: it
        // succeeds if the folder is present, whichever run created it. The
        // refusal's message is returned so a write that still fails can name
        // the reason rather than discard it.
        if status == StatusCode::BAD_REQUEST {
            return Ok(Some(Self::error_message(&body)));
        }
        Err(self.http_error(status, &body, "creating a folder"))
    }

    /// Sends an authenticated request.
    async fn send(
        &self,
        method: reqwest::Method,
        url: &str,
        query: &[(&str, &str)],
        body: Option<serde_json::Value>,
    ) -> Result<reqwest::Response> {
        self.send_response(method, url, query, body, true).await
    }

    async fn send_response(
        &self,
        method: reqwest::Method,
        url: &str,
        query: &[(&str, &str)],
        body: Option<serde_json::Value>,
        consume_success: bool,
    ) -> Result<reqwest::Response> {
        let token = self.resolve_token().await?;
        let mut request = self
            .http()
            .request(method, url)
            .header(
                reqwest::header::AUTHORIZATION,
                super::credentials::credential_bearer_header(token.expose_secret())?,
            )
            .query(query);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = super::http::send_checked(
            self.retry_policy,
            "Infisical",
            request,
            false,
            |response| async move {
                if consume_success {
                    super::http::checked_response("Infisical", response).await
                } else {
                    super::http::checked_status("Infisical", response).await
                }
            },
        )
        .await?;
        Ok(response)
    }

    /// Renders a failed response, naming the likely cause for the statuses a
    /// user actually hits.
    fn http_error(&self, status: StatusCode, body: &str, action: &str) -> SecretSpecError {
        let message = Self::error_message(body);
        match status {
            StatusCode::UNAUTHORIZED => SecretSpecError::ProviderOperationFailed(format!(
                "Infisical authentication failed (401) while {action}: {message}. Check the \
                 machine identity's credentials for the configured auth method: universal-auth \
                 uses {CLIENT_ID}/{CLIENT_SECRET}; jwt and oidc use the identity ID and the JWT \
                 they are given."
            )),
            StatusCode::FORBIDDEN => SecretSpecError::ProviderOperationFailed(format!(
                "Infisical denied access (403) while {action}: {message}. Check the machine \
                 identity's permissions on project {}.",
                self.config.project_id
            )),
            StatusCode::TOO_MANY_REQUESTS => SecretSpecError::ProviderOperationFailed(format!(
                "Infisical rate limit exceeded (429) while {action}: {message}."
            )),
            _ => SecretSpecError::ProviderOperationFailed(format!(
                "Infisical returned HTTP {status} while {action}: {message}"
            )),
        }
    }
}

impl super::ProviderBase for InfisicalProvider {
    fn retry_ownership(&self) -> super::RetryOwnership {
        super::RetryOwnership::Managed
    }

    fn set_retry_policy(&mut self, policy: super::RetryPolicy) {
        self.retry_policy = policy;
    }

    fn set_profile(&self, profile: &str) {
        if let Ok(mut held) = self.profile.lock() {
            *held = Some(profile.to_string());
        }
    }

    fn describe_write_target(&self, addr: Address<'_>) -> Result<String> {
        let loc = self.locate(addr)?;
        Ok(format!(
            "environment {}, {}/{}",
            loc.environment,
            loc.secret_path.trim_end_matches('/'),
            loc.key
        ))
    }

    fn convention_address(&self, project: &str, profile: &str, key: &str) -> Result<NativeAddress> {
        for (label, value) in [("project", project), ("profile", profile), ("key", key)] {
            if value.is_empty() {
                return Err(SecretSpecError::ProviderOperationFailed(format!(
                    "{label} cannot be empty"
                )));
            }
        }
        // Infisical addresses folders like a filesystem, so a key carrying a
        // separator would silently move the secret to another folder. The key
        // is otherwise unconstrained -- spaces and non-ASCII included -- so it
        // is stored exactly as written, and two distinct keys can never land
        // on one name.
        if key.contains('/') {
            return Err(SecretSpecError::ProviderOperationFailed(format!(
                "Invalid key '{key}': Infisical addresses folders by path, so a '/' would \
                 move the secret to another folder."
            )));
        }
        // The project and profile each name a folder, and Infisical spells
        // folder names in a narrower alphabet than keys. Rewriting a name to
        // fit would let two projects share a folder, so an unspellable one is
        // refused instead.
        for (label, value) in [("Project", project), ("Profile", profile)] {
            if !value
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            {
                return Err(SecretSpecError::ProviderOperationFailed(format!(
                    "{label} '{value}' cannot name an Infisical folder: only letters, digits, \
                     dashes and underscores are allowed. Rename it in secretspec.toml, or \
                     address these secrets by their own coordinates with \
                     ref = {{ item = \"/folder/KEY\" }}."
                )));
            }
        }

        Ok(NativeAddress {
            item: format!("{}/{project}/{profile}/{key}", self.config.path),
            ..Default::default()
        })
    }

    fn configured_entry_coordinates<'a>(
        &self,
        addr: Address<'a>,
    ) -> Result<std::borrow::Cow<'a, NativeAddress>> {
        let loc = self.locate(addr)?;
        let version = match addr {
            Address::Native(native) => native.version.clone(),
            Address::Convention { .. } => None,
        };

        // NativeAddress has no environment coordinate. Encode the resolved
        // Infisical tuple into its canonical item identity; query encoding
        // keeps the component boundaries unambiguous. This value is used only
        // for comparisons and is never sent to Infisical.
        let item = format!(
            "environment={}&path={}&key={}",
            ProviderUrl::encode_query(&loc.environment),
            ProviderUrl::encode_query(&loc.secret_path),
            ProviderUrl::encode_query(&loc.key),
        );
        Ok(std::borrow::Cow::Owned(NativeAddress {
            item,
            version,
            ..Default::default()
        }))
    }

    fn with_credentials(&mut self, credentials: ProviderCredentials) {
        self.credentials = credentials;
    }

    fn name(&self) -> &str {
        Self::PROVIDER_NAME
    }

    fn uri(&self) -> String {
        self.render_uri(
            self.config.environment.as_deref(),
            Some(self.config.path.as_str()),
            true,
        )
    }

    /// Auth settings select credentials, not storage: a cache keyed on them
    /// would let two aliases of one store shadow each other's entries.
    fn storage_identity(&self) -> String {
        self.render_uri(
            self.config.environment.as_deref(),
            Some(self.config.path.as_str()),
            false,
        )
    }

    fn entry_container_identity(&self) -> String {
        self.render_uri(None, None, false)
    }

    fn supported_coords(&self) -> &'static [&'static str] {
        &["version"]
    }
}

#[async_trait::async_trait]
impl super::AsyncProvider for InfisicalProvider {
    async fn get(&self, addr: Address<'_>) -> Result<Option<SecretBytes>> {
        let loc = self.locate(addr)?;
        let version = match addr {
            Address::Native(native) => native.version.as_deref(),
            Address::Convention { .. } => None,
        };
        (async {
            let read = self.get_async(&loc, version).await?;
            if matches!(&read, SecretRead::NotFound) {
                self.ensure_environment_exists_async(&loc.environment)
                    .await?;
            }
            Ok(match read {
                SecretRead::Response(value) => value,
                SecretRead::NotFound => None,
            })
        })
        .await
    }

    async fn get_many(
        &self,
        requests: &[(&str, Address<'_>)],
    ) -> Result<HashMap<String, SecretBytes>> {
        // A pinned version names one historical value, which the folder
        // listing (always latest) cannot answer.
        let (versioned, listable): (Vec<_>, Vec<_>) = requests.iter().partition(
            |(_, addr)| matches!(addr, Address::Native(native) if native.version.is_some()),
        );

        // Versioned reads still share the generic deduplicated, concurrent
        // fetch, but bypass `get`: its per-read diagnostic would issue one root
        // probe for every miss. Their environments are checked together below
        // only if the whole provider read is missing.
        let versioned: Vec<(&str, Address<'_>)> = versioned.into_iter().copied().collect();
        let versioned_misses = Mutex::new(HashSet::new());
        let mut resolved = if versioned.is_empty() {
            HashMap::new()
        } else {
            super::async_provider::get_each_with(&versioned, |addr| {
                let versioned_misses = &versioned_misses;
                async move {
                    let loc = self.locate(addr)?;
                    let version = match addr {
                        Address::Native(native) => native.version.as_deref(),
                        Address::Convention { .. } => None,
                    };
                    match self.get_async(&loc, version).await? {
                        SecretRead::Response(value) => Ok(value),
                        SecretRead::NotFound => {
                            versioned_misses
                                .lock()
                                .map_err(|_| {
                                    SecretSpecError::ProviderOperationFailed(
                                        "Infisical batch diagnostic state was poisoned".to_string(),
                                    )
                                })?
                                .insert(loc.environment);
                            Ok(None)
                        }
                    }
                }
            })
            .await?
        };
        let versioned_environments = versioned_misses.into_inner().map_err(|_| {
            SecretSpecError::ProviderOperationFailed(
                "Infisical batch diagnostic state was poisoned".to_string(),
            )
        })?;

        (async {
            // One list call per distinct folder and environment.
            let mut folders: HashMap<(String, String), Vec<(&str, String)>> = HashMap::new();
            for (name, addr) in &listable {
                let loc = self.locate(*addr)?;
                folders
                    .entry((loc.environment, loc.secret_path))
                    .or_default()
                    .push((name, loc.key));
            }

            // A successful listing proves the environment exists. A 404 on a
            // non-root folder is ambiguous, so defer its root probe until we
            // know the entire provider read missed; successful reads should not
            // pay for diagnostics on an unrelated optional secret.
            let mut known_environments = HashSet::new();
            let mut uncertain_environments = versioned_environments;

            for ((environment, secret_path), wanted) in folders {
                match self.list_async(&environment, &secret_path).await? {
                    Some(listed) => {
                        known_environments.insert(environment);
                        for (name, key) in wanted {
                            if let Some(value) = listed.get(&key) {
                                resolved.insert(name.to_string(), value.clone());
                            }
                        }
                    }
                    None if secret_path == "/" => {
                        // Listing the root itself removes the folder/secret
                        // ambiguity without another request.
                        return Err(self.missing_environment_error(&environment));
                    }
                    None => {
                        uncertain_environments.insert(environment);
                    }
                }
            }

            if resolved.is_empty() {
                let to_probe: Vec<String> = uncertain_environments
                    .difference(&known_environments)
                    .cloned()
                    .collect();
                for environment in to_probe {
                    self.ensure_environment_exists_async(&environment).await?;
                }
            }

            Ok(resolved)
        })
        .await
    }

    async fn set(&self, addr: Address<'_>, value: &SecretBytes) -> Result<()> {
        super::AsyncProvider::check_writable(self, addr).await?;
        let loc = self.locate(addr)?;
        self.set_async(&loc, value).await
    }

    async fn check_writable(&self, addr: Address<'_>) -> Result<()> {
        match addr {
            Address::Native(native) if native.version.is_some() => {
                Err(SecretSpecError::ProviderOperationFailed(
                    "infisical refs pinning a `version` are read-only: a past version cannot \
                     be rewritten. Drop `version` to write the secret's latest value."
                        .to_string(),
                ))
            }
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc,
    };
    use std::thread;
    use std::time::Duration;
    use url::Url;

    const PROJECT: &str = "7e2f1a4c-0000-0000-0000-000000000000";

    fn config(s: &str) -> InfisicalConfig {
        InfisicalConfig::try_from(&ProviderUrl::new(Url::parse(s).unwrap())).unwrap()
    }

    fn provider(s: &str) -> SyncProviderAdapter<InfisicalProvider> {
        SyncProviderAdapter::from_async(InfisicalProvider::new(config(s)))
    }

    fn read_request(reader: &mut BufReader<TcpStream>) -> Option<String> {
        let mut request_line = String::new();
        if reader.read_line(&mut request_line).ok()? == 0 {
            return None;
        }

        let mut content_length = 0;
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).ok()?;
            if line == "\r\n" || line.is_empty() {
                break;
            }
            if let Some((name, value)) = line.split_once(':') {
                if name.eq_ignore_ascii_case("content-length") {
                    content_length = value.trim().parse().ok()?;
                }
            }
        }

        if content_length > 0 {
            let mut body = vec![0; content_length];
            reader.read_exact(&mut body).ok()?;
        }

        Some(request_line.trim_end().to_string())
    }

    struct RecordingServer {
        endpoint: SocketAddr,
        stop: Arc<AtomicBool>,
        server: thread::JoinHandle<Vec<(usize, String)>>,
    }

    impl RecordingServer {
        /// Stops accepting, waits for the connection workers, and returns each
        /// recorded request with the connection that carried it.
        fn finish(self) -> Vec<(usize, String)> {
            self.stop.store(true, Ordering::Release);
            // The accept loop blocks; one more connection wakes it to see the flag.
            TcpStream::connect(self.endpoint).unwrap();
            self.server.join().unwrap()
        }
    }

    /// Keeps responses alive and records the accepted connection for each request.
    ///
    /// The accept loop blocks until `RecordingServer::finish`, so a missing
    /// request fails the caller's assertions instead of hanging the test.
    fn connection_recording_server() -> RecordingServer {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = listener.local_addr().unwrap();
        let (sender, receiver) = mpsc::channel();
        let request_count = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = Arc::clone(&stop);
        let server = thread::spawn(move || {
            let mut workers = Vec::new();

            for (connection_id, stream) in listener.incoming().enumerate() {
                if stopped.load(Ordering::Acquire) {
                    break;
                }
                let stream = stream.unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let sender = sender.clone();
                let request_count = Arc::clone(&request_count);
                workers.push(thread::spawn(move || {
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut writer = stream;
                    while let Some(request) = read_request(&mut reader) {
                        let seen = request_count.fetch_add(1, Ordering::AcqRel) + 1;
                        sender.send((connection_id, request.clone())).unwrap();

                        let body = if request
                            .starts_with("POST /api/v1/auth/universal-auth/login ")
                        {
                            r#"{"accessToken":"test-token"}"#
                        } else if request.starts_with("GET /api/v4/secrets/DATABASE_HOST?") {
                            r#"{"secret":{"secretKey":"DATABASE_HOST","secretValue":"db.internal","secretValueHidden":false}}"#
                        } else {
                            r#"{"message":"unexpected request"}"#
                        };
                        write!(
                            writer,
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
                            body.len()
                        )
                        .unwrap();
                        writer.flush().unwrap();
                        if seen >= 2 {
                            break;
                        }
                    }
                }));
            }

            for worker in workers {
                worker.join().unwrap();
            }
            drop(sender);
            receiver.into_iter().collect()
        });
        RecordingServer {
            endpoint,
            stop,
            server,
        }
    }

    #[test]
    fn universal_auth_and_secret_read_use_distinct_tcp_connections() {
        let server = connection_recording_server();
        let mut provider = provider(&format!(
            "infisical://{}/{PROJECT}?tls=false&env=development",
            server.endpoint
        ));
        provider.with_credentials(ProviderCredentials::from([
            (
                CLIENT_ID.to_string(),
                SecretBytes::from_utf8("test-client-id"),
            ),
            (
                CLIENT_SECRET.to_string(),
                SecretBytes::from_utf8("test-client-secret"),
            ),
        ]));
        let address = NativeAddress {
            item: "/DATABASE_HOST".into(),
            ..Default::default()
        };

        let value = provider
            .get(Address::Native(&address))
            .expect("the secret read must succeed")
            .expect("the fixture must return DATABASE_HOST");
        assert_eq!(value.expose_secret(), b"db.internal");

        let requests = server.finish();
        assert_eq!(requests.len(), 2, "{requests:#?}");
        assert!(
            requests[0]
                .1
                .starts_with("POST /api/v1/auth/universal-auth/login ")
        );
        assert!(
            requests[1]
                .1
                .starts_with("GET /api/v4/secrets/DATABASE_HOST?")
        );
        assert_ne!(
            requests[0].0, requests[1].0,
            "Universal Auth and secret reads must use different TCP connections"
        );
    }

    /// Serves one JWT/OIDC login and one secret read, and records the request
    /// line and body. The login response is only sent after the body names the
    /// expected identity and JWT, so a test fails when the wrong source wins.
    fn jwt_auth_server(
        login_path: &'static str,
        expected_identity: &'static str,
        expected_jwt: &'static str,
    ) -> (SocketAddr, std::thread::JoinHandle<Vec<(String, String)>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let mut requests = Vec::new();
            for response in [
                r#"{"accessToken":"test-token"}"#,
                r#"{"secret":{"secretKey":"DATABASE_HOST","secretValue":"db.internal","secretValueHidden":false}}"#,
            ] {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut request_line = String::new();
                reader.read_line(&mut request_line).unwrap();
                let mut content_length = 0;
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line == "\r\n" || line.is_empty() {
                        break;
                    }
                    if let Some((name, value)) = line.split_once(':')
                        && name.eq_ignore_ascii_case("content-length")
                    {
                        content_length = value.trim().parse().unwrap();
                    }
                }
                let mut body = vec![0; content_length];
                reader.read_exact(&mut body).unwrap();
                let body = String::from_utf8(body).unwrap();
                let request_line = request_line.trim_end().to_string();
                if request_line.starts_with(&format!("POST /api/v1/auth/{login_path}/login")) {
                    assert!(body.contains(expected_identity), "{body}");
                    assert!(body.contains(expected_jwt), "{body}");
                }
                requests.push((request_line, body));
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: \
                     {}\r\nConnection: close\r\n\r\n{response}",
                    response.len()
                )
                .unwrap();
            }
            requests
        });
        (endpoint, server)
    }

    fn fetch_database_host(provider: SyncProviderAdapter<InfisicalProvider>) -> SecretBytes {
        let address = NativeAddress {
            item: "/DATABASE_HOST".into(),
            ..Default::default()
        };
        provider
            .get(Address::Native(&address))
            .expect("the secret read must succeed")
            .expect("the fixture must return DATABASE_HOST")
    }

    #[test]
    fn jwt_auth_reads_the_token_from_a_file() {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), "file-token\n").unwrap();
        let (endpoint, server) = jwt_auth_server("jwt-auth", "identity-123", "file-token");
        let jwt_file = ProviderUrl::encode_query(&file.path().display().to_string());
        let provider = provider(&format!(
            "infisical://{endpoint}/{PROJECT}?tls=false&env=development&auth=jwt&identity_id=identity-123&jwt_file={jwt_file}"
        ));

        let value = fetch_database_host(provider);
        assert_eq!(value.expose_secret(), b"db.internal");

        let requests = server.join().unwrap();
        assert!(
            requests[0]
                .0
                .starts_with("POST /api/v1/auth/jwt-auth/login "),
            "{requests:#?}"
        );
        assert!(
            requests[1]
                .0
                .starts_with("GET /api/v4/secrets/DATABASE_HOST?"),
            "{requests:#?}"
        );
    }

    #[test]
    fn oidc_auth_uses_the_oidc_login_endpoint() {
        let (endpoint, server) = jwt_auth_server("oidc-auth", "identity-456", "oidc-token");
        let mut provider = provider(&format!(
            "infisical://{endpoint}/{PROJECT}?tls=false&env=development&auth=oidc&identity_id=identity-456"
        ));
        provider.with_credentials(ProviderCredentials::from([(
            JWT.to_string(),
            SecretBytes::from_utf8("oidc-token"),
        )]));

        let value = fetch_database_host(provider);
        assert_eq!(value.expose_secret(), b"db.internal");

        let requests = server.join().unwrap();
        assert!(
            requests[0]
                .0
                .starts_with("POST /api/v1/auth/oidc-auth/login "),
            "{requests:#?}"
        );
    }

    /// A ready-made access token is honoured only in the default auth mode:
    /// with JWT or OIDC auth selected it would name a different identity, so
    /// the JWT is exchanged even when one is ambient.
    #[test]
    fn an_ambient_access_token_does_not_bypass_jwt_login() {
        let (endpoint, server) = jwt_auth_server("jwt-auth", "identity-123", "jwt-token");
        let mut provider = provider(&format!(
            "infisical://{endpoint}/{PROJECT}?tls=false&env=development&auth=jwt&identity_id=identity-123"
        ));
        provider.with_credentials(ProviderCredentials::from([
            (TOKEN.to_string(), SecretBytes::from_utf8("ambient-token")),
            (JWT.to_string(), SecretBytes::from_utf8("jwt-token")),
        ]));

        let value = fetch_database_host(provider);
        assert_eq!(value.expose_secret(), b"db.internal");

        let requests = server.join().unwrap();
        assert!(
            requests[0]
                .0
                .starts_with("POST /api/v1/auth/jwt-auth/login "),
            "{requests:#?}"
        );
    }

    #[test]
    fn jwt_auth_options_round_trip_through_the_uri() {
        let c = config(&format!(
            "infisical://app.infisical.com/{PROJECT}?env=dev&auth=jwt&identity_id=identity-123&jwt_file=/run/token"
        ));
        assert_eq!(c.auth, InfisicalAuth::Jwt);
        assert_eq!(c.identity_id.as_deref(), Some("identity-123"));
        assert_eq!(c.jwt_file.as_deref(), Some("/run/token"));

        let uri = InfisicalProvider::new(c).uri();
        assert!(uri.contains("auth=jwt"), "{uri}");
        assert!(uri.contains("identity_id=identity-123"), "{uri}");
        assert!(uri.contains("jwt_file=/run/token"), "{uri}");
    }

    #[test]
    fn jwt_auth_explains_missing_identity_and_token() {
        let _env = crate::tests::scrub_resolution_env();
        let _jwt = crate::tests::EnvVarGuard::remove(INFISICAL_JWT_ENV);
        let _jwt_file = crate::tests::EnvVarGuard::remove(INFISICAL_JWT_FILE_ENV);
        let _identity = crate::tests::EnvVarGuard::remove(INFISICAL_IDENTITY_ID_ENV);
        let address = NativeAddress {
            item: "/DATABASE_HOST".into(),
            ..Default::default()
        };

        let p = provider(&format!(
            "infisical://app.infisical.com/{PROJECT}?env=dev&auth=jwt"
        ));
        let err = match p.get(Address::Native(&address)) {
            Err(error) => error,
            Ok(_) => panic!("JWT auth without an identity must fail"),
        };
        assert!(err.to_string().contains("machine identity ID"), "{err}");

        let p = provider(&format!(
            "infisical://app.infisical.com/{PROJECT}?env=dev&auth=jwt&identity_id=identity-123&jwt_file=/nonexistent/secretspec-jwt"
        ));
        let err = match p.get(Address::Native(&address)) {
            Err(error) => error,
            Ok(_) => panic!("JWT auth with an unreadable token file must fail"),
        };
        assert!(err.to_string().contains("Failed to read"), "{err}");
    }

    /// Without a JWT source the error names the settings that supply one: no
    /// token file is guessed, not even a pod's ServiceAccount token, which
    /// would be sent to a host the token was never minted for.
    #[test]
    fn jwt_auth_without_a_token_source_names_the_file_setting() {
        let _env = crate::tests::scrub_resolution_env();
        let _jwt = crate::tests::EnvVarGuard::remove(INFISICAL_JWT_ENV);
        let _jwt_file = crate::tests::EnvVarGuard::remove(INFISICAL_JWT_FILE_ENV);
        let address = NativeAddress {
            item: "/DATABASE_HOST".into(),
            ..Default::default()
        };

        let p = provider(&format!(
            "infisical://app.infisical.com/{PROJECT}?env=dev&auth=jwt&identity_id=identity-123"
        ));
        let err = match p.get(Address::Native(&address)) {
            Err(error) => error,
            Ok(_) => panic!("JWT auth without a token source must fail"),
        };
        assert!(err.to_string().contains("`jwt_file=`"), "{err}");
        assert!(
            !err.to_string().contains("/var/run/secrets"),
            "the pod's default token path must not be offered: {err}"
        );
    }

    #[test]
    fn jwt_options_without_jwt_auth_are_refused() {
        let err = InfisicalConfig::try_from(&ProviderUrl::new(
            Url::parse(&format!(
                "infisical://app.infisical.com/{PROJECT}?identity_id=identity-123"
            ))
            .unwrap(),
        ))
        .unwrap_err();
        assert!(err.to_string().contains("auth=jwt"), "{err}");

        let err = InfisicalConfig::try_from(&ProviderUrl::new(
            Url::parse(&format!(
                "infisical://app.infisical.com/{PROJECT}?auth=bogus"
            ))
            .unwrap(),
        ))
        .unwrap_err();
        assert!(err.to_string().contains("universal-auth"), "{err}");
    }

    fn provider_with_token(
        endpoint: SocketAddr,
        environment: Option<&str>,
    ) -> SyncProviderAdapter<InfisicalProvider> {
        let environment =
            environment.map_or_else(String::new, |environment| format!("&env={environment}"));
        let mut provider = provider(&format!(
            "infisical://{endpoint}/{PROJECT}?tls=false{environment}"
        ));
        provider.with_credentials(ProviderCredentials::from([(
            TOKEN.to_string(),
            SecretBytes::from_utf8("test-token"),
        )]));
        provider
    }

    /// Serves a fixed sequence of Infisical-shaped responses and records the
    /// request lines. Closing every response keeps the tiny fixture independent
    /// of reqwest's connection-pool behavior.
    fn response_server(
        responses: Vec<(&'static str, &'static str)>,
    ) -> (SocketAddr, std::thread::JoinHandle<Vec<String>>) {
        response_server_with_lengths(
            responses
                .into_iter()
                .map(|(status, body)| (status, body, body.len()))
                .collect(),
        )
    }

    /// As [`response_server`], with an independently declared content length.
    /// A deliberately truncated body proves code only inspected the response
    /// status instead of buffering data it did not need.
    fn response_server_with_lengths(
        responses: Vec<(&'static str, &'static str, usize)>,
    ) -> (SocketAddr, std::thread::JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let mut requests = Vec::new();
            for (status, body, content_length) in responses {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(&mut stream);
                let mut request_line = String::new();
                reader.read_line(&mut request_line).unwrap();
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line == "\r\n" || line.is_empty() {
                        break;
                    }
                }
                requests.push(request_line.trim_end().to_string());
                write!(
                    stream,
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: \
                     {}\r\nConnection: close\r\n\r\n{body}",
                    content_length
                )
                .unwrap();
            }
            requests
        });
        (endpoint, server)
    }

    fn one_convention_request() -> [(&'static str, Address<'static>); 1] {
        [(
            "API_KEY",
            Address::convention("myapp", "development", "API_KEY"),
        )]
    }

    #[test]
    fn uri_defaults_to_infisical_cloud() {
        let c = config(&format!("infisical:///{PROJECT}"));
        assert_eq!(c.endpoint, "https://app.infisical.com");
        assert_eq!(c.project_id, PROJECT);
        assert_eq!(c.path, DEFAULT_PATH);
        assert_eq!(c.environment, None);
    }

    /// When the requested folder and the environment root both return 404,
    /// the provider names the missing environment instead of reducing the
    /// whole profile to a list of unset secrets.
    #[test]
    fn an_all_missing_batch_diagnoses_a_missing_profile_environment() {
        let (endpoint, server) = response_server(vec![
            ("404 Not Found", r#"{"message":"not found"}"#),
            ("404 Not Found", r#"{"message":"not found"}"#),
        ]);
        let provider = provider_with_token(endpoint, None);
        let error = provider
            .get_many(&one_convention_request())
            .expect_err("the absent environment must be reported")
            .to_string();

        assert!(error.contains("environment 'development'"), "{error}");
        assert!(error.contains(PROJECT), "{error}");
        assert!(error.contains("active SecretSpec profile"), "{error}");
        let requests = server.join().unwrap();
        assert_eq!(requests.len(), 2);
        assert!(requests[0].contains("environment=development"));
        assert!(requests[1].contains("secretPath=%2F"));
    }

    /// A missing non-root folder remains an ordinary miss when the root probe
    /// proves the environment exists, preserving provider fallback behavior.
    #[test]
    fn a_missing_folder_in_an_existing_environment_stays_unset() {
        let (endpoint, server) = response_server(vec![
            ("404 Not Found", r#"{"message":"not found"}"#),
            ("200 OK", r#"{"secrets":[]}"#),
        ]);
        let provider = provider_with_token(endpoint, None);

        assert!(
            provider
                .get_many(&one_convention_request())
                .expect("the environment exists")
                .is_empty()
        );
        assert_eq!(server.join().unwrap().len(), 2);
    }

    /// Distinct historical reads share one status-only, metadata-only root
    /// probe when the whole batch is missing.
    #[test]
    fn versioned_batch_misses_probe_the_environment_once_without_values() {
        let first_body = r#"{"message":"first version not found"}"#;
        let second_body = r#"{"message":"second version not found"}"#;
        let root_body = r#"{"secrets":[{"secretValue":"unrelated plaintext"}]}"#;
        let (endpoint, server) = response_server_with_lengths(vec![
            ("404 Not Found", first_body, first_body.len()),
            ("404 Not Found", second_body, second_body.len()),
            // Closing before the declared length makes consuming this body
            // fail. A status-only probe succeeds without touching it.
            ("200 OK", root_body, root_body.len() + 1024),
        ]);
        let provider = provider_with_token(endpoint, Some("development"));
        let first = NativeAddress {
            item: "/infra/FIRST".into(),
            version: Some("1".into()),
            ..Default::default()
        };
        let second = NativeAddress {
            item: "/infra/SECOND".into(),
            version: Some("2".into()),
            ..Default::default()
        };

        assert!(
            provider
                .get_many(&[
                    ("FIRST", Address::Native(&first)),
                    ("SECOND", Address::Native(&second)),
                ])
                .expect("the environment exists")
                .is_empty()
        );

        let requests = server.join().unwrap();
        assert_eq!(requests.len(), 3);
        let probes: Vec<_> = requests
            .iter()
            .filter(|request| request.starts_with("GET /api/v4/secrets?"))
            .collect();
        assert_eq!(probes.len(), 1, "{requests:#?}");
        assert!(probes[0].contains("secretPath=%2F"), "{}", probes[0]);
        assert!(
            probes[0].contains("expandSecretReferences=false"),
            "{}",
            probes[0]
        );
        assert!(probes[0].contains("viewSecretValue=false"), "{}", probes[0]);
        assert!(!probes[0].contains("viewSecretValue=true"), "{}", probes[0]);
    }

    /// The diagnostic tells users whether to rename a profile or change the
    /// provider's explicit environment pin.
    #[test]
    fn a_missing_environment_names_how_it_was_selected() {
        let implicit = provider(&format!("infisical://app.infisical.com/{PROJECT}"));
        let implicit_error = implicit
            .missing_environment_error("development")
            .to_string();
        assert!(implicit_error.contains("active SecretSpec profile"));

        let pinned = provider(&format!(
            "infisical://app.infisical.com/{PROJECT}?env=shared"
        ));
        let pinned_error = pinned.missing_environment_error("shared").to_string();
        assert!(pinned_error.contains("provider URI selected it with `?env=`"));
    }

    #[test]
    fn uri_carries_host_environment_and_path() {
        let c = config(&format!(
            "infisical://localhost:8080/{PROJECT}?env=prod&path=/team&tls=false"
        ));
        assert_eq!(c.endpoint, "http://localhost:8080");
        assert_eq!(c.environment.as_deref(), Some("prod"));
        assert_eq!(c.path, "/team");
    }

    /// A project is required, and its absence names the UUID that v4 wants:
    /// the slug the Infisical UI shows is not addressable.
    #[test]
    fn uri_without_a_project_is_rejected() {
        let err = InfisicalConfig::try_from(&ProviderUrl::new(
            Url::parse("infisical://app.infisical.com").unwrap(),
        ))
        .unwrap_err();
        assert!(err.to_string().contains("UUID"), "{err}");
    }

    /// The profile names the folder as well as the environment, so pinning
    /// `?env=` cannot make two profiles share one secret.
    #[test]
    fn every_profile_gets_its_own_folder() {
        let p = provider(&format!("infisical://app.infisical.com/{PROJECT}?env=dev"));
        let dev = p.convention_address("myapp", "dev", "API_KEY").unwrap();
        let prod = p.convention_address("myapp", "prod", "API_KEY").unwrap();
        assert_eq!(dev.item, "/secretspec/myapp/dev/API_KEY");
        assert_ne!(dev.item, prod.item);
    }

    /// The profile names the environment when the URI pins none.
    #[test]
    fn profile_names_the_environment() {
        let p = provider(&format!("infisical://app.infisical.com/{PROJECT}"));
        let loc = p
            .locate(Address::convention("myapp", "prod", "API_KEY"))
            .unwrap();
        assert_eq!(loc.environment, "prod");
        assert_eq!(loc.secret_path, "/secretspec/myapp/prod");
        assert_eq!(loc.key, "API_KEY");

        let pinned = provider(&format!("infisical://app.infisical.com/{PROJECT}?env=dev"));
        let loc = pinned
            .locate(Address::convention("myapp", "prod", "API_KEY"))
            .unwrap();
        assert_eq!(loc.environment, "dev");
        // The folder still keeps the profile apart.
        assert_eq!(loc.secret_path, "/secretspec/myapp/prod");
    }

    /// Keys are stored exactly as written: Infisical constrains them no
    /// further than being non-empty, so nothing needs rewriting.
    #[test]
    fn keys_are_stored_verbatim() {
        let p = provider(&format!("infisical://app.infisical.com/{PROJECT}"));
        for key in ["lower_case", "SECTION__KEY", "with.dot", "with-dash"] {
            let addr = p.convention_address("myapp", "dev", key).unwrap();
            assert_eq!(addr.item, format!("/secretspec/myapp/dev/{key}"));
        }
    }

    /// A folder name Infisical cannot spell is refused, not rewritten: a
    /// rewrite could land two projects on one folder.
    #[test]
    fn unspellable_folder_names_are_refused() {
        let p = provider(&format!("infisical://app.infisical.com/{PROJECT}"));
        let err = p.convention_address("my.app", "dev", "KEY").unwrap_err();
        assert!(
            err.to_string().contains("cannot name an Infisical folder"),
            "{err}"
        );
        let err = p
            .convention_address("myapp", "my.profile", "KEY")
            .unwrap_err();
        assert!(
            err.to_string().contains("cannot name an Infisical folder"),
            "{err}"
        );
    }

    /// A ref names a folder and key; Infisical values have no components, so
    /// `field` has no meaning and is rejected rather than ignored.
    #[test]
    fn native_address_rejects_field() {
        let p = provider(&format!("infisical://app.infisical.com/{PROJECT}?env=dev"));
        let addr = NativeAddress {
            item: "/infra/DB_PASSWORD".into(),
            field: Some("password".into()),
            ..Default::default()
        };
        let err = p.get(Address::Native(&addr)).unwrap_err();
        assert!(err.to_string().contains("`field`"), "{err}");
    }

    /// A ref names no environment, so one must come from `?env=` or the profile.
    /// With neither — a library caller that never set one — the error says so.
    #[test]
    fn native_address_needs_an_environment() {
        let p = provider(&format!("infisical://app.infisical.com/{PROJECT}"));
        let addr = NativeAddress {
            item: "/infra/DB_PASSWORD".into(),
            ..Default::default()
        };
        let err = p.get(Address::Native(&addr)).unwrap_err();
        assert!(err.to_string().contains("?env="), "{err}");
    }

    /// A ref splits into the folder holding it and the key itself.
    #[test]
    fn native_address_splits_folder_from_key() {
        let p = provider(&format!("infisical://app.infisical.com/{PROJECT}?env=dev"));
        let addr = NativeAddress {
            item: "/infra/shared/DB_PASSWORD".into(),
            ..Default::default()
        };
        let loc = p.locate(Address::Native(&addr)).unwrap();
        assert_eq!(loc.secret_path, "/infra/shared");
        assert_eq!(loc.key, "DB_PASSWORD");
    }

    /// A past version cannot be rewritten, so those refs refuse writes with
    /// the same reason the pre-check gives.
    #[test]
    fn versioned_refs_are_read_only() {
        let p = provider(&format!("infisical://app.infisical.com/{PROJECT}?env=dev"));
        let addr = NativeAddress {
            item: "/infra/DB_PASSWORD".into(),
            version: Some("3".into()),
            ..Default::default()
        };
        let refusal = p.check_writable(Address::Native(&addr)).unwrap_err();
        assert!(refusal.to_string().contains("read-only"), "{refusal}");
        let err = p
            .set(Address::Native(&addr), &SecretBytes::from_utf8("v"))
            .unwrap_err();
        assert_eq!(err.to_string(), refusal.to_string());
    }

    /// A value Infisical withheld is refused, not handed on.
    ///
    /// An identity that may see a secret exists but not read it still gets
    /// HTTP 200, with a placeholder where the value should be. Passing that on
    /// would export a literal `<hidden-by-infisical>` to the process
    /// SecretSpec runs, and reporting it as absent would read as an unset
    /// secret; both are worse than saying what happened.
    #[test]
    fn a_withheld_value_is_refused() {
        let hidden = serde_json::json!({
            "secretKey": "API_KEY",
            "secretValue": "<hidden-by-infisical>",
            "secretValueHidden": true,
        });
        let err = InfisicalProvider::secret_value(&hidden, "API_KEY").unwrap_err();
        assert!(err.to_string().contains("withheld"), "{err}");
        assert!(err.to_string().contains("API_KEY"), "{err}");
    }

    /// A readable value is returned unchanged.
    #[test]
    fn a_readable_value_is_returned() {
        let visible = serde_json::json!({
            "secretKey": "API_KEY",
            "secretValue": "s3cret",
            "secretValueHidden": false,
        });
        let value = InfisicalProvider::secret_value(&visible, "API_KEY")
            .unwrap()
            .expect("a readable value");
        assert_eq!(value.expose_secret(), b"s3cret");
    }

    /// Builds a list-response import entry holding one key.
    fn import(path: &str, key: &str, value: &str) -> serde_json::Value {
        serde_json::json!({
            "secretPath": path,
            "environment": "prod",
            "secrets": [{
                "secretKey": key,
                "secretValue": value,
                "secretValueHidden": false,
            }],
        })
    }

    fn merged(parsed: &serde_json::Value, direct: &[(&str, &str)]) -> HashMap<String, String> {
        let mut listed: HashMap<String, SecretBytes> = direct
            .iter()
            .map(|(k, v)| (k.to_string(), SecretBytes::from_utf8(*v)))
            .collect();
        InfisicalProvider::merge_imports(parsed, &mut listed).expect("merge");
        listed
            .into_iter()
            .map(|(k, v)| (k, v.try_as_utf8().unwrap().to_string()))
            .collect()
    }

    /// An imported secret is readable in a batch read.
    ///
    /// Infisical answers a folder's imports separately from its own secrets. A
    /// batch read that ignored them would call an imported secret missing while
    /// a single read of the same key returned it.
    #[test]
    fn imported_secrets_are_merged_into_a_listing() {
        let parsed = serde_json::json!({
            "secrets": [],
            "imports": [import("/shared", "DB_HOST", "db.internal")],
        });
        let merged = merged(&parsed, &[]);
        assert_eq!(
            merged.get("DB_HOST").map(String::as_str),
            Some("db.internal")
        );
    }

    /// A folder's own secret wins over an imported one, as in Infisical's CLI.
    #[test]
    fn a_direct_secret_beats_an_import() {
        let parsed = serde_json::json!({
            "secrets": [],
            "imports": [import("/shared", "DB_HOST", "imported")],
        });
        let merged = merged(&parsed, &[("DB_HOST", "direct")]);
        assert_eq!(merged.get("DB_HOST").map(String::as_str), Some("direct"));
    }

    /// Among imports the later entry wins: the CLI walks `imports` in reverse
    /// and keeps the first value it finds for a key.
    #[test]
    fn a_later_import_beats_an_earlier_one() {
        let parsed = serde_json::json!({
            "secrets": [],
            "imports": [
                import("/base", "DB_HOST", "from-base"),
                import("/override", "DB_HOST", "from-override"),
            ],
        });
        let merged = merged(&parsed, &[]);
        assert_eq!(
            merged.get("DB_HOST").map(String::as_str),
            Some("from-override"),
        );
    }

    /// A withheld imported value is refused, exactly as a direct one is.
    #[test]
    fn a_withheld_imported_value_is_refused() {
        let parsed = serde_json::json!({
            "secrets": [],
            "imports": [serde_json::json!({
                "secretPath": "/shared",
                "environment": "prod",
                "secrets": [{
                    "secretKey": "DB_HOST",
                    "secretValue": "<hidden-by-infisical>",
                    "secretValueHidden": true,
                }],
            })],
        });
        let mut listed = HashMap::new();
        let err = InfisicalProvider::merge_imports(&parsed, &mut listed)
            .expect_err("a withheld import must not pass through");
        assert!(err.to_string().contains("DB_HOST"), "{err}");
    }

    /// A response without `imports` is not an error: an instance predating
    /// imports, or a folder importing nothing, simply has none.
    #[test]
    fn a_listing_without_imports_is_unchanged() {
        let parsed = serde_json::json!({ "secrets": [] });
        let merged = merged(&parsed, &[("API_KEY", "kept")]);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged.get("API_KEY").map(String::as_str), Some("kept"));
    }

    /// A write held for approval does not report success.
    ///
    /// A project under an approval policy answers a write with 200 and an
    /// `approval` where the `secret` would be, storing nothing until a human
    /// merges it. Reporting that as success would claim a secret was stored
    /// that cannot be read back.
    #[test]
    fn a_write_held_for_approval_is_not_a_write() {
        let held = serde_json::json!({
            "approval": { "id": "8f2c", "status": "open", "hasMerged": false },
        });
        let err = InfisicalProvider::written(&held.to_string(), "API_KEY").unwrap_err();
        assert!(err.to_string().contains("approval policy"), "{err}");
        assert!(err.to_string().contains("API_KEY"), "{err}");
    }

    /// An ordinary write answers with the secret it stored, and reports success.
    #[test]
    fn an_ordinary_write_reports_success() {
        let stored = serde_json::json!({
            "secret": { "id": "1a2b", "secretKey": "API_KEY", "version": 1 },
        });
        InfisicalProvider::written(&stored.to_string(), "API_KEY")
            .expect("a stored secret is not an approval");
        // A body that will not parse is the server's word, taken as given.
        InfisicalProvider::written("", "API_KEY").expect("an unparseable 200 stays a success");
    }

    /// The rendered URI round-trips through parsing.
    ///
    /// `uri()` names this store in audit records and warnings, so it has to
    /// read back as the same store -- including a self-hosted instance on
    /// plain HTTP, which without `tls` would come back as HTTPS.
    #[test]
    fn uri_round_trips() {
        for spec in [
            format!("infisical://app.infisical.com/{PROJECT}"),
            format!("infisical://app.infisical.com/{PROJECT}?env=prod"),
            format!("infisical://app.infisical.com/{PROJECT}?env=prod&path=/team"),
            format!("infisical://localhost:8080/{PROJECT}?tls=false"),
            format!("infisical://localhost:8080/{PROJECT}?env=dev&tls=false"),
        ] {
            let rendered = provider(&spec).uri();
            assert_eq!(rendered, spec, "uri() must render what parsing read");
            // ... and the rendering must parse back to the same endpoint.
            assert_eq!(
                config(&rendered).endpoint,
                config(&spec).endpoint,
                "re-reading uri() must reach the same instance"
            );
        }
    }

    /// An unreadable `tls` is refused rather than silently meaning one of its
    /// two values.
    #[test]
    fn unreadable_tls_is_rejected() {
        let err = InfisicalConfig::try_from(&ProviderUrl::new(
            Url::parse(&format!("infisical://host/{PROJECT}?tls=banana")).unwrap(),
        ))
        .unwrap_err();
        assert!(err.to_string().contains("tls value 'banana'"), "{err}");
    }

    /// Without `?env=`, a ref reads the environment the session's profile names
    /// — the same one a convention address would reach in that run.
    #[test]
    fn a_ref_without_env_reads_the_profile_environment() {
        let p = provider(&format!("infisical://app.infisical.com/{PROJECT}"));
        p.set_profile("prod");

        let addr = NativeAddress {
            item: "/DB_PASSWORD".into(),
            ..Default::default()
        };
        let loc = p.locate(Address::Native(&addr)).unwrap();
        assert_eq!(loc.environment, "prod");
        assert_eq!(loc.secret_path, "/");
        assert_eq!(loc.key, "DB_PASSWORD");

        // A convention address in the same run names the same environment.
        let conv = p
            .locate(Address::convention("myapp", "prod", "DB_PASSWORD"))
            .unwrap();
        assert_eq!(conv.environment, loc.environment);
    }

    /// `?env=` is an explicit pin, so it outranks the profile for refs exactly as
    /// it already does for convention addresses.
    #[test]
    fn an_explicit_env_outranks_the_profile() {
        let p = provider(&format!(
            "infisical://app.infisical.com/{PROJECT}?env=shared"
        ));
        p.set_profile("prod");

        let addr = NativeAddress {
            item: "/DB_PASSWORD".into(),
            ..Default::default()
        };
        assert_eq!(
            p.locate(Address::Native(&addr)).unwrap().environment,
            "shared"
        );
        assert_eq!(
            p.locate(Address::convention("myapp", "prod", "DB_PASSWORD"))
                .unwrap()
                .environment,
            "shared"
        );
    }

    /// With neither `?env=` nor a profile, a ref still fails with the error that
    /// names the fix, rather than requesting an empty environment slug.
    #[test]
    fn a_ref_without_env_or_profile_still_explains_itself() {
        let addr = NativeAddress {
            item: "/DB_PASSWORD".into(),
            ..Default::default()
        };

        for profile in [None, Some(""), Some("   ")] {
            let p = provider(&format!("infisical://app.infisical.com/{PROJECT}"));
            if let Some(profile) = profile {
                p.set_profile(profile);
            }
            let err = p.locate(Address::Native(&addr)).unwrap_err().to_string();
            assert!(
                err.contains("No Infisical environment for this ref"),
                "{err}"
            );
        }
    }

    /// The profile is session context, not naming: an instance's URI must not
    /// change with it, or one store would take a different cache identity under
    /// every profile.
    #[test]
    fn the_profile_does_not_change_the_uri() {
        let p = provider(&format!("infisical://app.infisical.com/{PROJECT}"));
        let before = p.uri();
        p.set_profile("prod");
        assert_eq!(p.uri(), before);
        assert_eq!(p.storage_identity(), before);
    }

    /// Entry collision checks must see the environment that operations resolve,
    /// even when one alias derives it from the profile and another pins it in
    /// the URI. The profile remains absent from the cache storage identity.
    #[test]
    fn entry_identity_resolves_the_profile_environment() {
        let implicit = provider(&format!("infisical://app.infisical.com/{PROJECT}"));
        implicit.set_profile("prod");
        let pinned_prod = provider(&format!("infisical://app.infisical.com/{PROJECT}?env=prod"));
        let pinned_dev = provider(&format!("infisical://app.infisical.com/{PROJECT}?env=dev"));
        let addr = NativeAddress {
            item: "/DB_PASSWORD".into(),
            ..Default::default()
        };

        assert_ne!(implicit.storage_identity(), pinned_prod.storage_identity());
        assert!(
            implicit
                .same_entries(Address::Native(&addr), &pinned_prod, Address::Native(&addr),)
                .unwrap(),
            "profile prod and ?env=prod reach the same Infisical secret"
        );
        assert!(
            !implicit
                .same_entries(Address::Native(&addr), &pinned_dev, Address::Native(&addr),)
                .unwrap(),
            "different Infisical environments must remain distinct"
        );
    }

    /// Auth settings select credentials, not storage. Two aliases that
    /// authenticate differently but address the same entry must be seen as
    /// one destination, or `import` would miss the collision and let the
    /// second value overwrite the first.
    #[test]
    fn auth_settings_do_not_distinguish_the_same_entry() {
        let universal = provider(&format!("infisical://app.infisical.com/{PROJECT}?env=prod"));
        let jwt = provider(&format!(
            "infisical://app.infisical.com/{PROJECT}?env=prod&auth=jwt&identity_id=identity-123&jwt_file=/run/token"
        ));
        let addr = NativeAddress {
            item: "/DB_PASSWORD".into(),
            ..Default::default()
        };

        // Public attribution keeps the auth settings...
        assert_ne!(universal.uri(), jwt.uri());
        // ...while both storage identities drop them.
        assert_eq!(universal.storage_identity(), jwt.storage_identity());
        assert_eq!(
            universal.entry_container_identity(),
            jwt.entry_container_identity()
        );
        assert!(
            universal
                .same_entries(Address::Native(&addr), &jwt, Address::Native(&addr))
                .unwrap(),
            "a JWT alias and a Universal Auth alias reach the same Infisical secret"
        );
    }

    /// An absolute ref supplies the complete Infisical folder, so configured
    /// path defaults do not distinguish two aliases that reach that same folder.
    #[test]
    fn entry_identity_uses_the_resolved_absolute_path() {
        let left = provider(&format!(
            "infisical://app.infisical.com/{PROJECT}?env=prod&path=/left"
        ));
        let right = provider(&format!(
            "infisical://app.infisical.com/{PROJECT}?env=prod&path=/right"
        ));
        let addr = NativeAddress {
            item: "/shared/DB_PASSWORD".into(),
            ..Default::default()
        };

        assert!(
            left.same_entries(Address::Native(&addr), &right, Address::Native(&addr),)
                .unwrap(),
            "absolute refs that resolve to the same API path are one entry"
        );
    }

    /// A relative ref is resolved under the configured path, so different path
    /// defaults still keep the resulting Infisical entries distinct.
    #[test]
    fn entry_identity_resolves_relative_refs_under_the_configured_path() {
        let left = provider(&format!(
            "infisical://app.infisical.com/{PROJECT}?env=prod&path=/left"
        ));
        let right = provider(&format!(
            "infisical://app.infisical.com/{PROJECT}?env=prod&path=/right"
        ));
        let addr = NativeAddress {
            item: "shared/DB_PASSWORD".into(),
            ..Default::default()
        };

        assert!(
            !left
                .same_entries(Address::Native(&addr), &right, Address::Native(&addr),)
                .unwrap(),
            "relative refs under different configured paths are distinct entries"
        );
    }

    /// `set_profile` is shared by every provider, and a preflight-enabled one is
    /// wrapped as `Box<Arc<P>>`, which a `&mut self` hook cannot reach through.
    /// Infisical registers no preflight today, so this guards the trait's
    /// contract rather than its own wrapping: it must stay a `&self` hook.
    #[test]
    fn set_profile_reaches_the_provider_through_arc() {
        let p = std::sync::Arc::new(provider(&format!(
            "infisical://app.infisical.com/{PROJECT}"
        )));
        Provider::set_profile(&p, "prod");

        let addr = NativeAddress {
            item: "/DB_PASSWORD".into(),
            ..Default::default()
        };
        assert_eq!(
            p.locate(Address::Native(&addr)).unwrap().environment,
            "prod"
        );
    }

    /// A ref names the environment's root with a leading slash, and the
    /// configured prefix without one. Trimming the slash away would move a
    /// root secret under the prefix, where it reads as unset.
    #[test]
    fn a_root_ref_stays_at_the_root() {
        let p = provider(&format!("infisical://app.infisical.com/{PROJECT}?env=dev"));

        let root = NativeAddress {
            item: "/DB_PASSWORD".into(),
            ..Default::default()
        };
        let loc = p.locate(Address::Native(&root)).unwrap();
        assert_eq!(loc.secret_path, "/");
        assert_eq!(loc.key, "DB_PASSWORD");

        // A bare name still means "in the configured prefix".
        let bare = NativeAddress {
            item: "DB_PASSWORD".into(),
            ..Default::default()
        };
        let loc = p.locate(Address::Native(&bare)).unwrap();
        assert_eq!(loc.secret_path, DEFAULT_PATH);
        assert_eq!(loc.key, "DB_PASSWORD");
    }

    /// A ref that names a folder without a leading slash is read under the
    /// prefix, exactly as a bare name is. Reading it from the root instead
    /// would put the prefix out of reach of every ref naming a folder, and
    /// make `team/DB` mean what `/team/DB` already means.
    #[test]
    fn a_relative_ref_is_read_under_the_prefix() {
        let p = provider(&format!(
            "infisical://app.infisical.com/{PROJECT}?env=dev&path=/myapp"
        ));
        let relative = NativeAddress {
            item: "team/DB_PASSWORD".into(),
            ..Default::default()
        };
        let loc = p.locate(Address::Native(&relative)).unwrap();
        assert_eq!(loc.secret_path, "/myapp/team");

        // ... while the absolute form still names the root, unprefixed.
        let absolute = NativeAddress {
            item: "/team/DB_PASSWORD".into(),
            ..Default::default()
        };
        let loc = p.locate(Address::Native(&absolute)).unwrap();
        assert_eq!(loc.secret_path, "/team");

        // A prefix of `/` joins without doubling the separator.
        let rooted = provider(&format!(
            "infisical://app.infisical.com/{PROJECT}?env=dev&path=/"
        ));
        let loc = rooted.locate(Address::Native(&relative)).unwrap();
        assert_eq!(loc.secret_path, "/team");
    }

    /// Infisical's own CLI appends `/api` to the domain unless it is already
    /// there, so a domain carrying it is a working configuration, not a
    /// mistake. A domain naming any other path still is one.
    #[test]
    fn a_domain_may_carry_the_api_suffix() {
        let var = INFISICAL_DOMAIN_ENVS[0];
        assert_eq!(
            InfisicalConfig::endpoint_from_domain(var, "https://vault.example.com/api", "https")
                .unwrap(),
            "https://vault.example.com"
        );
        assert_eq!(
            InfisicalConfig::endpoint_from_domain(var, "vault.example.com:8080", "https").unwrap(),
            "https://vault.example.com:8080"
        );
        let err =
            InfisicalConfig::endpoint_from_domain(var, "https://example.com/infisical", "https")
                .unwrap_err();
        assert!(err.to_string().contains("names a path"), "{err}");
    }

    /// An invalid domain is reported against the variable that actually set it,
    /// not against whichever name the provider happens to prefer.
    #[test]
    fn an_invalid_domain_names_the_variable_that_set_it() {
        let err =
            InfisicalConfig::endpoint_from_domain("INFISICAL_API_URL", "https://e.com/x", "https")
                .unwrap_err();
        assert!(err.to_string().contains("INFISICAL_API_URL"), "{err}");
    }

    /// The legacy variable still names an instance.
    ///
    /// Infisical superseded `INFISICAL_API_URL` with `INFISICAL_DOMAIN` but
    /// still honours it, so an existing EU or self-hosted setup configured with
    /// the old name must not be silently redirected to US Cloud.
    #[test]
    fn the_legacy_domain_variable_is_honoured() {
        let picked = InfisicalConfig::pick_domain(|var| {
            (var == "INFISICAL_API_URL").then(|| "https://eu.infisical.com".to_string())
        });
        assert_eq!(
            picked,
            Some(("INFISICAL_API_URL", "https://eu.infisical.com".to_string()))
        );
    }

    /// `INFISICAL_DOMAIN` wins when both are set, matching the CLI's
    /// `GetEnvDomain` precedence.
    #[test]
    fn the_current_domain_variable_supersedes_the_legacy_one() {
        let picked = InfisicalConfig::pick_domain(|var| {
            Some(
                match var {
                    "INFISICAL_DOMAIN" => "https://current.example.com",
                    _ => "https://legacy.example.com",
                }
                .to_string(),
            )
        });
        assert_eq!(
            picked,
            Some((
                "INFISICAL_DOMAIN",
                "https://current.example.com".to_string()
            ))
        );
    }

    /// A blank variable falls through rather than being taken as a domain, so
    /// `INFISICAL_DOMAIN=""` still lets the legacy name apply.
    #[test]
    fn a_blank_domain_variable_falls_through() {
        let picked = InfisicalConfig::pick_domain(|var| {
            Some(
                match var {
                    "INFISICAL_DOMAIN" => "   ",
                    _ => "https://legacy.example.com",
                }
                .to_string(),
            )
        });
        assert_eq!(
            picked,
            Some((
                "INFISICAL_API_URL",
                "https://legacy.example.com".to_string()
            ))
        );
    }

    /// Neither set means Infisical Cloud, not an error.
    #[test]
    fn no_domain_variable_is_not_an_error() {
        assert_eq!(InfisicalConfig::pick_domain(|_| None), None);
    }
}
