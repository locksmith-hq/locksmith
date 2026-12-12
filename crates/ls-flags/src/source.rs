//! Where flags come from.

use std::fmt;
use std::future::Future;

use crate::flag::FlagSet;

/// A store of flags. Implementations live where the store does: the open build has [`CodeDefaults`];
/// a hosted build reads its own store.
///
/// `version` must be cheap (one small read): [`crate::Flags`] calls it on every refresh and calls
/// `load` only when the version changed.
pub trait FlagSource: Send + Sync {
    fn version(&self) -> impl Future<Output = Result<u64, SourceError>> + Send;
    fn load(&self) -> impl Future<Output = Result<FlagSet, SourceError>> + Send;
}

/// A source could not answer. Carries a message for logs; never a secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceError(pub String);

impl fmt::Display for SourceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "flag source: {}", self.0)
    }
}

impl std::error::Error for SourceError {}

/// No store: every flag answers with the default written at the call site. Used on-premise.
#[derive(Clone, Copy, Debug, Default)]
pub struct CodeDefaults;

impl FlagSource for CodeDefaults {
    async fn version(&self) -> Result<u64, SourceError> {
        Ok(0)
    }

    async fn load(&self) -> Result<FlagSet, SourceError> {
        Ok(FlagSet {
            defaults_only: true,
            ..FlagSet::default()
        })
    }
}

/// A fixed set of flags held in memory. For tests and local runs.
#[derive(Clone, Debug, Default)]
pub struct StaticSource(pub FlagSet);

impl FlagSource for StaticSource {
    async fn version(&self) -> Result<u64, SourceError> {
        Ok(self.0.version)
    }

    async fn load(&self) -> Result<FlagSet, SourceError> {
        Ok(self.0.clone())
    }
}
