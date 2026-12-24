//! Secrets-provider integrations (design: locksmith-roadmap `docs/design/secrets-provider-integrations.md`).
//!
//! Every integration is the same four operations on a flat map of key to value inside a scope on the provider's
//! side, plus capability flags that say which of them the provider supports:
//!
//! - [`Manifest`]: one TOML file per provider (identity, auth methods, capabilities, naming rules, scope fields and,
//!   for REST providers, the HTTP calls). A REST provider is a manifest and nothing else.
//! - [`Provider`]: the four-method trait. [`HttpProvider`] implements it from a manifest; a provider that needs
//!   request signing or an SDK implements it in a small native adapter.
//! - [`runtime`]: everything else, written once: the plan (create, update, unchanged, delete, skip), naming,
//!   granularity, the policies for keys Locksmith does not manage and for deletions, retries and the report.
//!
//! Where it runs: on the user's machine (`smith`) or in the gateway, which already opens values at use. Never in the
//! API. Values travel only in [`SecretBytes`] / zeroized strings; errors are fixed kinds with no provider text; no
//! type that holds a value or a credential implements `Debug`, `Display` or `Clone`.

/// The most entries a picker offers; past it the console still takes a typed value.
pub const MAX_CHOICES: usize = 500;

/// The `provider` of a connection check that tries the AWS role behind a cloud role. It is no provider with a manifest:
/// the API writes the check and the gateway assumes the role once.
pub const AGENT_AWS_ROLE: &str = "aws-agent-role";
/// The same for a cloud role's Google Cloud access: the gateway signs in once.
pub const AGENT_GCP_ACCESS: &str = "gcp-agent-access";

pub mod aws;
pub mod azure;
pub mod error;
pub mod gcp;
pub mod github;
pub mod http;
pub mod manifest;
pub mod model;
pub mod registry;
mod rest;
pub mod runtime;
pub mod sealed_box;
pub mod template;
#[cfg(feature = "testing")]
pub mod testing;

use async_trait::async_trait;

pub use aws::AwsProvider;
pub use azure::AzureKeyVaultProvider;
pub use error::{ManifestError, ProviderError};
pub use gcp::GcpSecretManagerProvider;
pub use github::GithubProvider;
pub use http::HttpProvider;
pub use manifest::Manifest;
pub use model::{AuthContext, Choice, Item, PutResult, RemoteKey, Scope, SecretBytes};

/// One provider, bound to one connection's credential.
#[async_trait]
pub trait Provider: Send + Sync {
    /// The manifest this provider was built from (capabilities, naming, limits).
    fn manifest(&self) -> &Manifest;

    /// Proves the credential and settings work, with one cheap call and nothing written. `scope` carries the
    /// connection's settings, and the target of one of its syncs when it has any. A provider that cannot tell answers
    /// [`ProviderError::Unsupported`], and a connection to it is never saved (owner decision CV-1).
    async fn check(&self, scope: &Scope) -> Result<(), ProviderError> {
        let _ = scope;
        Err(ProviderError::Unsupported)
    }

    /// The choices for scope field `field` (its manifest's `ops.options`), at most [`MAX_CHOICES`], sorted by name.
    /// `scope` carries the connection's settings only.
    async fn options(&self, field: &str, scope: &Scope) -> Result<Vec<Choice>, ProviderError> {
        let _ = (field, scope);
        Err(ProviderError::Unsupported)
    }

    /// Keys in the scope, with their remote ids and metadata. No values. All of them, or
    /// [`ProviderError::TooManyEntries`]: a sync takes a key that is not listed for one that does not exist.
    async fn list(&self, scope: &Scope) -> Result<Vec<RemoteKey>, ProviderError>;

    /// Values of the given keys. Keys the provider no longer has are left out of the answer.
    async fn get(&self, scope: &Scope, keys: &[RemoteKey]) -> Result<Vec<Item>, ProviderError>;

    /// Create or update each item. The runtime has already applied naming, granularity and the plan.
    async fn put(&self, scope: &Scope, items: Vec<Item>) -> Result<Vec<PutResult>, ProviderError>;

    /// Create entries the listing did not show. An entry that is there after all (made since, by someone else) is
    /// [`ProviderError::Conflict`] and keeps its value. The default is [`Provider::put`], for a provider whose API
    /// cannot refuse to replace: there the listing is the only guard.
    ///
    /// An entry scheduled for deletion, where the provider keeps those for a while, is restored and written: nothing
    /// can read it any more, its old value stays as an earlier version, and refusing would keep a key that was removed
    /// and added back from syncing until the provider forgets it.
    async fn put_new(
        &self,
        scope: &Scope,
        items: Vec<Item>,
    ) -> Result<Vec<PutResult>, ProviderError> {
        self.put(scope, items).await
    }

    /// Remove keys. Only called when the manifest's `capabilities.delete` is set.
    async fn delete(&self, scope: &Scope, keys: &[RemoteKey]) -> Result<(), ProviderError>;
}

/// The native adapters this build has, by manifest id.
const NATIVE: &[&str] = &[
    "aws-parameter-store",
    "aws-secrets-manager",
    "azure-key-vault",
    "gcp-secret-manager",
    "github",
];

/// Whether this build can run the provider: every HTTP manifest, and the native ones it has an adapter for.
pub fn runs(m: &Manifest) -> bool {
    match m.adapter {
        manifest::Adapter::Http => true,
        manifest::Adapter::Native => NATIVE.contains(&m.id.as_str()),
    }
}

/// The provider for a connection: the native adapter a manifest names, or the HTTP adapter. `allow_http` lets it
/// call plain `http` (local tests against a mock server only).
pub fn build(
    manifest: std::sync::Arc<Manifest>,
    client: reqwest::Client,
    auth: AuthContext,
    allow_http: bool,
) -> Result<Box<dyn Provider>, ProviderError> {
    match (manifest.adapter, manifest.id.as_str()) {
        (manifest::Adapter::Native, "github") => {
            let p = GithubProvider::new(manifest, client, auth)?;
            Ok(Box::new(if allow_http {
                p.allow_http_for_tests()
            } else {
                p
            }))
        }
        (manifest::Adapter::Native, "aws-secrets-manager" | "aws-parameter-store") => {
            let p = AwsProvider::new(manifest, client, auth)?;
            Ok(Box::new(if allow_http {
                p.allow_http_for_tests()
            } else {
                p
            }))
        }
        (manifest::Adapter::Native, "azure-key-vault") => {
            let p = AzureKeyVaultProvider::new(manifest, client, auth)?;
            Ok(Box::new(if allow_http {
                p.allow_http_for_tests()
            } else {
                p
            }))
        }
        (manifest::Adapter::Native, "gcp-secret-manager") => {
            let p = GcpSecretManagerProvider::new(manifest, client, auth)?;
            Ok(Box::new(if allow_http {
                p.allow_http_for_tests()
            } else {
                p
            }))
        }
        (manifest::Adapter::Native, _) => Err(ProviderError::Unsupported),
        (manifest::Adapter::Http, _) => {
            let p = HttpProvider::new(manifest, client, auth)?;
            Ok(Box::new(if allow_http {
                p.allow_http_for_tests()
            } else {
                p
            }))
        }
    }
}
