//! Building and serving the core from its configuration.
//!
//! `locksmith-core` (this crate's binary) and `locksmith-server` (the single process that holds
//! the API and the core) both start the core through here, so the wiring is written once.
//! [`state`] turns a [`Config`] into the [`AppState`]; [`serve`] answers the internal routes on
//! a listener. Every key the configuration names ends up inside the state, which gives none of
//! them back.

use std::sync::Arc;

use secrecy::ExposeSecret as _;

use crate::app::{self, AppState};
use crate::auth::ServiceToken;
use crate::config::Config;

/// Why the core could not be built. A static label per case, never a configured value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartError {
    DatabaseUrl,
    CheckpointSigning,
    DekKms,
    AgentSigningKey,
    SealSigningKey,
    /// The workload issuer client could not be built; the label says which part.
    WorkloadIssuers(&'static str),
}

impl std::fmt::Display for StartError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::DatabaseUrl => "invalid database url",
            Self::CheckpointSigning => "invalid checkpoint signing configuration",
            Self::DekKms => "invalid DEK key management configuration",
            Self::AgentSigningKey => "invalid agent signing key",
            Self::SealSigningKey => "invalid seal signing key",
            Self::WorkloadIssuers(_) => "could not build the workload issuer client",
        })
    }
}

impl std::error::Error for StartError {}

impl StartError {
    /// The static log reason, when there is more to say than the message.
    pub fn reason(self) -> Option<&'static str> {
        match self {
            Self::WorkloadIssuers(label) => Some(label),
            _ => None,
        }
    }
}

/// The core's state from its configuration. Connects to nothing: the pool is lazy and the KMS
/// is first called by a request.
pub fn state(config: Config) -> Result<AppState, StartError> {
    let mut state = AppState::new(ServiceToken::new(config.service_token));
    if let Some(url) = &config.database_url {
        let options = url
            .expose_secret()
            .parse::<sqlx_postgres::PgConnectOptions>()
            .map_err(|_| StartError::DatabaseUrl)?;
        state = state.with_pool(
            sqlx_postgres::PgPoolOptions::new()
                .max_connections(8)
                .connect_lazy_with(options),
        );
    }
    if let Some(kms) = &config.checkpoint_kms {
        let signer =
            crate::checkpoint_api::openbao(kms).map_err(|_| StartError::CheckpointSigning)?;
        state = state.with_signer(signer);
    }
    let dek_kms = match (&config.dek_kms, &config.aws_kms, &config.local_kek) {
        (Some(kms), _, _) => Some(crate::kms::openbao(kms)),
        (None, Some(kms), _) => Some(crate::kms::aws(kms)),
        (None, None, Some(kek)) => Some(crate::kms::local(kek)),
        (None, None, None) => None,
    };
    if let Some(kms) = dek_kms {
        state = state.with_dek_kms(kms.map_err(|_| StartError::DekKms)?);
    }
    if let Some(seed) = &config.agent_signing_key {
        let signer = ls_agent_token::AgentTokenSigner::from_base64_seed(seed.expose_secret())
            .map_err(|_| StartError::AgentSigningKey)?;
        state = state.with_agent_signer(Arc::new(signer));
    }
    if let Some(seed) = &config.seal_signing_key {
        let signer = crate::seal_key_api::SealSigner::from_base64_seed(seed.expose_secret())
            .map_err(|_| StartError::SealSigningKey)?;
        state = state.with_seal_signer(Arc::new(signer));
    }
    let registry =
        ls_oidc_verify::issuers::IssuerRegistry::new(ls_oidc_verify::issuers::IssuerAccess {
            allow_private_hosts: config.workload_allow_private_issuers,
        })
        .map_err(|e| StartError::WorkloadIssuers(e.label()))?;
    Ok(
        state.with_workload_verifier(ls_oidc_verify::external::ExternalVerifier::new(
            registry,
            ls_oidc_verify::external::DEFAULT_MAX_LIFETIME,
        )),
    )
}

/// Serve the core's routes (probes open, the rest behind the service token) until the
/// listener fails.
pub async fn serve(listener: tokio::net::TcpListener, state: AppState) -> std::io::Result<()> {
    axum::serve(listener, app::router(state)).await
}
