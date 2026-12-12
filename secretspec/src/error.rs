//! Error types for secretspec operations

use miette::Diagnostic;
use std::io;
use thiserror::Error;

// Internal use only
use crate::config::ParseError;
use crate::validation::ValidationErrors;

/// Renders an error and each distinct source in its cause chain.
///
/// Most error types intentionally keep [`std::fmt::Display`] short. That is
/// useful while the error remains structured, but providers and the JSON SDK
/// boundary ultimately have to turn errors into strings. Walking `source()`
/// here preserves transport, TLS, DNS, parsing, and other underlying causes
/// without dumping verbose `Debug` representations or repeating a cause an
/// outer error already included in its own display.
pub(crate) fn display_error_chain(error: &(dyn std::error::Error + 'static)) -> String {
    let mut message = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        let cause_message = cause.to_string();
        if !cause_message.is_empty() && !message.ends_with(&cause_message) {
            message.push_str(": ");
            message.push_str(&cause_message);
        }
        source = cause.source();
    }
    message
}

/// The main error type for secretspec operations
///
/// This enum represents all possible errors that can occur when working with
/// the secretspec library.
#[derive(Error, Debug, Diagnostic)]
#[non_exhaustive]
pub enum SecretSpecError {
    /// A cancellation request won and supervised cleanup completed (0.22+).
    #[error("Secret resolution was cancelled")]
    Cancelled,
    /// Cancellation handles belong to exactly one resolution (0.22+).
    #[error("Cancellation handle has already been used")]
    CancellationHandleUsed,
    /// This execution path has not opted into managed cancellation (0.22+).
    #[error("Cancellable resolution does not support {operation}")]
    CancellationUnsupported { operation: String },
    /// Some owned resources could not be confirmed stopped (0.22+).
    #[error("Could not finish resolution cleanup ({phase})")]
    CleanupFailed {
        phase: &'static str,
        cancelled: bool,
    },
    /// A provider panicked; cleanup still completed before returning (0.22+).
    #[error("Secret resolution panicked")]
    ResolutionPanicked,
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("TOML parsing error: {0}")]
    Toml(#[from] toml::de::Error),
    #[error(
        "Unsupported secretspec revision '{0}'. This version of secretspec only supports revision '1.0'"
    )]
    UnsupportedRevision(String),
    #[error("TOML serialization error: {0}")]
    TomlSer(#[from] toml::ser::Error),
    #[cfg(feature = "keyring")]
    #[error("Keyring error: {0}")]
    Keyring(#[from] keyring::Error),
    /// A sanitized dotenv failure, without source text or a raw parser cause.
    #[error("Dotenv error: {0}")]
    Dotenv(String),
    #[error("Dotenv rendering error: {0}")]
    DotenvRender(#[from] dotenv::RenderError),
    #[error(
        "No provider backend configured.\n\nTo fix this, either:\n  1. Run 'secretspec config global init' to set up your default provider\n  2. Use --provider flag (e.g., 'secretspec check --provider keyring')"
    )]
    NoProviderConfigured,
    #[error("Provider backend '{0}' not found")]
    ProviderNotFound(String),
    #[error(
        "Provider backend '{provider}' is not available because the '{feature}' feature was not enabled when SecretSpec was built"
    )]
    ProviderFeatureDisabled {
        provider: String,
        feature: &'static str,
    },
    #[error("Secret '{0}' not found")]
    SecretNotFound(String),
    /// A mutation or cache clear named a secret absent from the profile (0.22+).
    #[error(
        "Secret '{name}' is not defined in profile '{profile}'. Available secrets: {}",
        .available.join(", ")
    )]
    SecretNotDefined {
        name: String,
        profile: String,
        available: Vec<String>,
    },
    #[error("Secret '{0}' is required but not set")]
    RequiredSecretMissing(String),
    #[error(
        "Secret '{0}' requires an interactive prompt, but terminal input or output is unavailable; ensure stderr is a terminal"
    )]
    PromptUnavailable(String),
    #[error("Prompted value for secret '{0}' cannot be empty")]
    PromptValueEmpty(String),
    #[error(
        "Secret '{0}' would be produced and stored, and this session may not write to a provider"
    )]
    ProducedValueWriteRefused(String),
    #[error("Secret '{0}' uses as_path, but this session may not create secret files")]
    FileValueRefused(String),
    #[error(
        "Composed secret '{0}' is derived from other secrets and has no stored value to change"
    )]
    ComposedSecretReadOnly(String),
    #[error(
        "Secret '{0}' uses `extract` and is read-only; update its containing document in the source provider instead"
    )]
    ExtractedSecretReadOnly(String),
    #[error("Secret '{name}' is derived from '{from}' and is read-only; change '{from}' instead")]
    DerivedSecretReadOnly { name: String, from: String },
    #[error("Secret '{name}': credential `{role}` {reason}")]
    CredentialInvalid {
        name: String,
        role: String,
        reason: String,
    },
    #[error("Failed to compose secret: {0}")]
    CompositionFailed(String),
    #[error("No secretspec.toml found in current or any parent directory")]
    NoManifest,
    #[error("Extended config file not found: {0}")]
    ExtendedConfigNotFound(String),
    #[error("Project name not found in secretspec.toml")]
    NoProjectName,
    /// A provider diagnostic retaining its typed backend cause (0.22+).
    #[error("{message}")]
    ProviderBackend {
        message: String,
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    /// Structured retry advice supplied by a provider (0.22+).
    #[error("{source}")]
    ProviderTransient {
        #[source]
        source: Box<SecretSpecError>,
        retry_after: Option<std::time::Duration>,
        exhausted: bool,
    },
    /// A shared initialization failure, retaining its classification (0.22+).
    #[error("{0}")]
    SharedProvider(#[source] std::sync::Arc<SecretSpecError>),
    #[error("Provider operation failed: {0}")]
    ProviderOperationFailed(String),
    #[error("Provider protocol error: {kind}")]
    ProviderProtocol {
        kind: secretspec_ipc::ErrorKind,
        interaction: Option<secretspec_ipc::InteractionReference>,
    },
    #[error("User interaction error: {0}")]
    InquireError(#[from] inquire::InquireError),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Invalid profile: {0}")]
    InvalidProfile(String),
    #[error("Invalid scope: {0}")]
    InvalidScope(String),
    /// A parsed or Rust-built declaration failed semantic validation (0.20+).
    #[error("Invalid SecretSpec declaration: {0}")]
    InvalidSpec(String),
    #[error("Validation failed: {0}")]
    ValidationFailed(Box<ValidationErrors>),
    #[error("Secret generation failed: {0}")]
    GenerationFailed(String),
    #[error("Failed to decode secret '{name}' using {encoding}: {reason}")]
    DecodeFailed {
        name: String,
        encoding: &'static str,
        reason: String,
    },
    /// A secret's bytes cannot be used where text is required, such as an
    /// inline `String` value or a process environment (0.21+).
    #[error("Secret '{name}' is not usable as text: {reason}")]
    SecretNotText { name: String, reason: String },
    #[error(
        "Accessing secrets requires a reason. Provide one with --reason \"<why you are accessing \
         these secrets>\", the SECRETSPEC_REASON environment variable, or Secrets::with_reason() in \
         the SDK. (Policy: require_reason in [project] of secretspec.toml — defaults to \"agents\"; \
         set it to false to disable.)"
    )]
    ReasonRequired,
}

impl SecretSpecError {
    pub(crate) fn is_resolution_terminal(&self) -> bool {
        match self {
            Self::Cancelled
            | Self::CancellationHandleUsed
            | Self::CancellationUnsupported { .. }
            | Self::CleanupFailed { .. }
            | Self::ResolutionPanicked => true,
            Self::SharedProvider(error) => error.is_resolution_terminal(),
            Self::ProviderTransient { source, .. } => source.is_resolution_terminal(),
            _ => false,
        }
    }

    /// Whether this error reports an accepted cancellation, including cleanup failure (0.22+).
    pub fn is_cancelled(&self) -> bool {
        match self {
            Self::Cancelled
            | Self::CleanupFailed {
                cancelled: true, ..
            } => true,
            Self::SharedProvider(error) => error.is_cancelled(),
            Self::ProviderTransient { source, .. } => source.is_cancelled(),
            _ => false,
        }
    }
    /// A stable, non-sensitive token identifying the error category, for audit
    /// logs and typed handling by other-language SDKs over the FFI boundary.
    ///
    /// Returns only a category token, never the error message: messages can embed
    /// secret names, provider URIs, or backend detail that must not reach the log.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Cancelled => "cancelled",
            Self::CancellationHandleUsed => "cancellation_handle_used",
            Self::CancellationUnsupported { .. } => "cancellation_unsupported",
            Self::CleanupFailed { .. } => "cleanup_failed",
            Self::ResolutionPanicked => "resolution_panicked",
            Self::ProviderTransient { source, .. } => source.kind(),
            Self::SharedProvider(source) => source.kind(),
            Self::ProviderBackend { .. } => "provider_operation_failed",
            SecretSpecError::Io(_) => "io",
            SecretSpecError::Toml(_) => "toml",
            SecretSpecError::UnsupportedRevision(_) => "unsupported_revision",
            SecretSpecError::TomlSer(_) => "toml_ser",
            #[cfg(feature = "keyring")]
            SecretSpecError::Keyring(_) => "keyring",
            SecretSpecError::Dotenv(_) | SecretSpecError::DotenvRender(_) => "dotenv",
            SecretSpecError::NoProviderConfigured => "no_provider_configured",
            SecretSpecError::ProviderNotFound(_) => "provider_not_found",
            SecretSpecError::ProviderFeatureDisabled { .. } => "provider_feature_disabled",
            SecretSpecError::SecretNotFound(_) | SecretSpecError::SecretNotDefined { .. } => {
                "secret_not_found"
            }
            SecretSpecError::RequiredSecretMissing(_) => "required_secret_missing",
            SecretSpecError::PromptUnavailable(_) => "prompt_unavailable",
            SecretSpecError::PromptValueEmpty(_) => "prompt_value_empty",
            SecretSpecError::ProducedValueWriteRefused(_) => "produced_value_write_refused",
            SecretSpecError::FileValueRefused(_) => "file_value_refused",
            SecretSpecError::ComposedSecretReadOnly(_) => "composed_secret_read_only",
            SecretSpecError::ExtractedSecretReadOnly(_) => "extracted_secret_read_only",
            SecretSpecError::DerivedSecretReadOnly { .. } => "derived_secret_read_only",
            SecretSpecError::CredentialInvalid { .. } => "credential_invalid",
            SecretSpecError::CompositionFailed(_) => "composition_failed",
            SecretSpecError::NoManifest => "no_manifest",
            SecretSpecError::ExtendedConfigNotFound(_) => "extended_config_not_found",
            SecretSpecError::NoProjectName => "no_project_name",
            SecretSpecError::ProviderOperationFailed(_) => "provider_operation_failed",
            SecretSpecError::ProviderProtocol { kind, .. } => kind.as_str(),
            SecretSpecError::InquireError(_) => "inquire",
            SecretSpecError::Json(_) => "json",
            SecretSpecError::InvalidProfile(_) => "invalid_profile",
            SecretSpecError::InvalidScope(_) => "invalid_scope",
            SecretSpecError::InvalidSpec(_) => "invalid_spec",
            SecretSpecError::ValidationFailed(_) => "validation_failed",
            SecretSpecError::GenerationFailed(_) => "generation_failed",
            SecretSpecError::DecodeFailed { .. } => "decode_failed",
            SecretSpecError::SecretNotText { .. } => "secret_not_text",
            SecretSpecError::ReasonRequired => "reason_required",
        }
    }

    /// Protocol error kind, including through shared/retry failures (0.22+).
    pub fn protocol_kind(&self) -> Option<secretspec_ipc::ErrorKind> {
        match self {
            Self::ProviderProtocol { kind, .. } => Some(*kind),
            Self::ProviderTransient { source, .. } => source.protocol_kind(),
            Self::SharedProvider(source) => source.protocol_kind(),
            _ => None,
        }
    }

    /// Opaque pending interaction associated with a provider failure, when
    /// the provider supplied one (SecretSpec 0.21+).
    pub fn interaction(&self) -> Option<&secretspec_ipc::InteractionReference> {
        match self {
            Self::ProviderProtocol { interaction, .. } => interaction.as_ref(),
            Self::ProviderTransient { source, .. } => source.interaction(),
            Self::SharedProvider(source) => source.interaction(),
            _ => None,
        }
    }
}

/// A type alias for `Result<T, SecretSpecError>`
///
/// This provides a convenient shorthand for functions that return
/// a result with a `SecretSpecError` as the error type.
pub type Result<T> = std::result::Result<T, SecretSpecError>;

// Drop the source-aware parser error at this boundary. Retaining it as a source
// would expose secret input through error chains or Debug even with a safe Display.
impl From<dotenv::Error> for SecretSpecError {
    fn from(error: dotenv::Error) -> Self {
        let message = match error {
            dotenv::Error::Parse(error, _) => {
                use dotenv::ParseErrorKind;
                let reason = match error.kind() {
                    ParseErrorKind::MissingKey => "expected an environment variable name",
                    ParseErrorKind::MissingEquals => {
                        "expected `=` after the environment variable name"
                    }
                    ParseErrorKind::InvalidKeyCharacter(_) => {
                        "invalid character in environment variable name"
                    }
                    ParseErrorKind::InvalidValueCharacter(_) => {
                        "invalid character in environment variable value"
                    }
                    ParseErrorKind::TrailingCharacters => {
                        "expected a comment or end of line after the quoted value"
                    }
                    ParseErrorKind::UnterminatedQuote(_) => "unterminated quoted value",
                    ParseErrorKind::UnterminatedSubstitution => {
                        "unterminated variable substitution"
                    }
                    ParseErrorKind::InvalidSubstitution => "invalid variable substitution",
                    ParseErrorKind::RequiredVariable { .. } => "required variable is not set",
                    ParseErrorKind::MultilineDisabled => "multiline quoted values are disabled",
                    _ => "invalid dotenv syntax",
                };
                format!(
                    "dotenv syntax error at line {}, column {}: {reason}",
                    error.line(),
                    error.column()
                )
            }
            dotenv::Error::Io(error, _) => format!("failed to read dotenv input: {error}"),
            dotenv::Error::NotPresent(_) => "environment variable is not set".into(),
            dotenv::Error::NotUnicode(_, _) => {
                "environment variable value is not valid Unicode".into()
            }
            dotenv::Error::NotUnicodeName(_) => {
                "environment variable name is not valid Unicode".into()
            }
            dotenv::Error::InvalidOp => "invalid dotenv operation".into(),
            dotenv::Error::NoInput => "no dotenv input provided".into(),
            _ => "failed to load dotenv input".into(),
        };
        Self::Dotenv(message)
    }
}

impl From<ParseError> for SecretSpecError {
    fn from(err: ParseError) -> Self {
        match err {
            ParseError::Io(io_err) => {
                // Managed manifest reads preserve their terminal category
                // through the syntax loader's existing I/O error boundary.
                if io_err
                    .get_ref()
                    .is_some_and(|source| source.is::<SecretSpecError>())
                {
                    return *io_err
                        .into_inner()
                        .unwrap()
                        .downcast::<SecretSpecError>()
                        .unwrap();
                }
                if io_err.kind() == io::ErrorKind::NotFound {
                    SecretSpecError::NoManifest
                } else {
                    SecretSpecError::Io(io_err)
                }
            }
            ParseError::Toml(toml_err) => SecretSpecError::Toml(toml_err),
            ParseError::UnsupportedRevision(rev) => SecretSpecError::UnsupportedRevision(rev),
            ParseError::CircularDependency(msg) => {
                SecretSpecError::Io(io::Error::new(io::ErrorKind::InvalidData, msg))
            }
            ParseError::Validation(msg) => SecretSpecError::InvalidSpec(msg),
            ParseError::ExtendedConfigNotFound(path) => {
                SecretSpecError::ExtendedConfigNotFound(path)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dotenv_errors_do_not_retain_secret_input() {
        use std::error::Error as _;

        for input in [
            "TOKEN=\"dummy-secret-do-not-log\n",
            "dummy-secret-do-not-log\n",
            "TOKEN=\"valid\"dummy-secret-do-not-log\n",
            "TOKEN=${SECRETSPEC_MISSING_DIAGNOSTIC_TEST_VAR:?dummy-secret-do-not-log}\n",
        ] {
            let raw = dotenv::EnvLoader::with_reader(input.as_bytes())
                .sequence(dotenv::EnvSequence::InputOnly)
                .substitution(true)
                .load()
                .unwrap_err();
            let error = SecretSpecError::from(raw);
            assert_eq!(error.kind(), "dotenv");
            assert!(error.to_string().contains("line 1, column"));
            assert!(!error.to_string().contains("dummy-secret-do-not-log"));
            assert!(!format!("{error:?}").contains("dummy-secret-do-not-log"));
            assert!(error.source().is_none());
        }
    }

    #[test]
    fn dotenv_unicode_errors_do_not_retain_values() {
        use std::error::Error as _;

        let error = SecretSpecError::from(dotenv::Error::NotUnicode(
            "dummy-secret-do-not-log".into(),
            "TOKEN".into(),
        ));
        assert_eq!(error.kind(), "dotenv");
        assert!(error.to_string().contains("not valid Unicode"));
        assert!(!format!("{error:?}").contains("dummy-secret-do-not-log"));
        assert!(error.source().is_none());
    }

    #[test]
    fn display_error_chain_includes_distinct_causes_without_repeating_them() {
        #[derive(Debug, Error)]
        #[error("request failed")]
        struct RequestError {
            #[source]
            source: io::Error,
        }

        let error = RequestError {
            source: io::Error::other("DNS lookup failed"),
        };
        assert_eq!(
            display_error_chain(&error),
            "request failed: DNS lookup failed"
        );

        let error: SecretSpecError = io::Error::other("disk failed").into();
        assert_eq!(display_error_chain(&error), "IO error: disk failed");
    }

    #[test]
    fn secret_not_found_still_accepts_a_bare_name() {
        let error = SecretSpecError::SecretNotFound("TOKEN".into());
        assert_eq!(error.to_string(), "Secret 'TOKEN' not found");
        assert_eq!(error.kind(), "secret_not_found");
    }

    /// `kind()` returns a stable token per variant and never the (possibly
    /// secret-bearing) error message.
    #[test]
    fn kind_returns_stable_non_sensitive_tokens() {
        let cases: Vec<(SecretSpecError, &str)> = vec![
            (io::Error::other("boom").into(), "io"),
            (
                SecretSpecError::UnsupportedRevision("9.9".into()),
                "unsupported_revision",
            ),
            (
                SecretSpecError::NoProviderConfigured,
                "no_provider_configured",
            ),
            (
                SecretSpecError::ProviderNotFound("vault".into()),
                "provider_not_found",
            ),
            (
                SecretSpecError::ProviderFeatureDisabled {
                    provider: "vault".into(),
                    feature: "vault",
                },
                "provider_feature_disabled",
            ),
            (
                SecretSpecError::SecretNotFound("X".into()),
                "secret_not_found",
            ),
            (
                SecretSpecError::SecretNotDefined {
                    name: "X".into(),
                    profile: "default".into(),
                    available: vec!["Y".into()],
                },
                "secret_not_found",
            ),
            (
                SecretSpecError::RequiredSecretMissing("X".into()),
                "required_secret_missing",
            ),
            (
                SecretSpecError::PromptUnavailable("X".into()),
                "prompt_unavailable",
            ),
            (
                SecretSpecError::PromptValueEmpty("X".into()),
                "prompt_value_empty",
            ),
            (
                SecretSpecError::ComposedSecretReadOnly("X".into()),
                "composed_secret_read_only",
            ),
            (
                SecretSpecError::ExtractedSecretReadOnly("X".into()),
                "extracted_secret_read_only",
            ),
            (
                SecretSpecError::DerivedSecretReadOnly {
                    name: "X".into(),
                    from: "Y".into(),
                },
                "derived_secret_read_only",
            ),
            (
                SecretSpecError::CompositionFailed("too large".into()),
                "composition_failed",
            ),
            (SecretSpecError::NoManifest, "no_manifest"),
            (
                SecretSpecError::ExtendedConfigNotFound("../x".into()),
                "extended_config_not_found",
            ),
            (SecretSpecError::NoProjectName, "no_project_name"),
            (
                SecretSpecError::ProviderOperationFailed("nope".into()),
                "provider_operation_failed",
            ),
            (
                SecretSpecError::ProviderProtocol {
                    kind: secretspec_ipc::ErrorKind::InteractionRequired,
                    interaction: None,
                },
                "interaction_required",
            ),
            (
                SecretSpecError::InvalidProfile("ghost".into()),
                "invalid_profile",
            ),
            (
                SecretSpecError::InvalidSpec("bad declaration".into()),
                "invalid_spec",
            ),
            (
                SecretSpecError::GenerationFailed("rng".into()),
                "generation_failed",
            ),
            (
                SecretSpecError::DecodeFailed {
                    name: "VALUE".into(),
                    encoding: "base64",
                    reason: "invalid length".into(),
                },
                "decode_failed",
            ),
            (
                SecretSpecError::SecretNotText {
                    name: "VALUE".into(),
                    reason: "it contains a NUL byte".into(),
                },
                "secret_not_text",
            ),
            (SecretSpecError::ReasonRequired, "reason_required"),
        ];

        for (err, expected) in cases {
            assert_eq!(err.kind(), expected);
        }
    }

    #[test]
    fn kind_tags_wrapped_parse_errors() {
        let json: SecretSpecError = serde_json::from_str::<serde_json::Value>("nope")
            .unwrap_err()
            .into();
        assert_eq!(json.kind(), "json");

        let toml: SecretSpecError = "= bad".parse::<toml::Table>().unwrap_err().into();
        assert_eq!(toml.kind(), "toml");
    }
}
