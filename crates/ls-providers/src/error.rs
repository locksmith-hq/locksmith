//! Errors. Every error is a fixed kind with no text from the provider, the request or a value, so nothing the other
//! side sends back (which may echo a value) can reach a log line.

use std::time::Duration;

/// What went wrong talking to a provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderError {
    /// The connection's credential was refused (401/403).
    Auth,
    /// The scope or key does not exist there (404).
    NotFound,
    /// The provider asked us to slow down (429). `retry_after` comes from its `Retry-After` header when present.
    RateLimited { retry_after: Option<Duration> },
    /// The write clashes with the provider's state (409).
    Conflict,
    /// The provider refused the request as invalid (400/422), or its answer did not have the shape the manifest says.
    Invalid,
    /// There are more entries at the scope than a listing reads. Never answered with the part that was read: an entry
    /// left out would look new, and a sync would write over it.
    TooManyEntries,
    /// A network failure, timeout or 5xx: worth retrying.
    Transient,
    /// The entry is ours now, but does not have its value yet: a write that first makes or recovers the entry stopped
    /// halfway. Worth retrying; if that fails too, the runtime keeps the entry as managed, so the next run writes it
    /// instead of taking it for someone else's.
    Unfinished,
    /// The provider cannot do this (capability not in its manifest).
    Unsupported,
    /// The request would leave the hosts the manifest allows.
    EgressDenied,
}

impl ProviderError {
    /// Whether the runtime may retry the same call.
    pub fn is_retryable(self) -> bool {
        matches!(
            self,
            Self::Transient | Self::Unfinished | Self::RateLimited { .. }
        )
    }

    /// A stable slug for status rows and audit events.
    pub fn slug(self) -> &'static str {
        match self {
            Self::Auth => "auth",
            Self::NotFound => "not_found",
            Self::RateLimited { .. } => "rate_limited",
            Self::Conflict => "conflict",
            Self::Invalid => "invalid",
            Self::TooManyEntries => "too_many_entries",
            Self::Transient | Self::Unfinished => "transient",
            Self::Unsupported => "unsupported",
            Self::EgressDenied => "egress_denied",
        }
    }

    /// Map an HTTP status that is not a success.
    pub fn from_status(status: u16, retry_after: Option<Duration>) -> Self {
        match status {
            401 | 403 => Self::Auth,
            404 => Self::NotFound,
            409 | 412 => Self::Conflict,
            429 => Self::RateLimited { retry_after },
            400..=499 => Self::Invalid,
            _ => Self::Transient,
        }
    }
}

impl std::fmt::Display for ProviderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.slug())
    }
}

impl std::error::Error for ProviderError {}

/// A manifest that cannot be used. The message names the field, never a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestError(pub String);

impl std::fmt::Display for ManifestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "invalid provider manifest: {}", self.0)
    }
}

impl std::error::Error for ManifestError {}

pub(crate) fn bad(msg: impl Into<String>) -> ManifestError {
    ManifestError(msg.into())
}
