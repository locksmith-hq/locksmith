//! `locksmith-server`: the public API and the core in one process.
//!
//! The API (`ls-control-plane`) and the core (`ls-core-service`) stay two crates, and neither
//! depends on the other. This crate is the only place that sees both, and it joins them at
//! one point: the API's [`SealKeySource`](ls_control_plane::seal_keys::SealKeySource) is
//! answered by the core's seal key operation in this process ([`seal_keys::InProcessSealKeys`])
//! instead of over HTTP. The core's keys (seal signing key, agent signing key, KMS access) stay
//! inside the core's state; API handlers get a trait object that can ask for a new seal key
//! and nothing else.
//!
//! The process is the API's ([`ls_control_plane::server::run_with`]): same configuration,
//! migrations at start, probes, jobs and shutdown as `locksmith-api`. The core's settings are
//! read by [`config`]. The core's own HTTP routes are served only when `LOCKSMITH_CORE_BIND`
//! is set, on a loopback address, behind the same service token as `locksmith-core`.

pub mod app_role;
pub mod ca_keys;
pub mod cli;
pub mod config;
pub mod console;
pub mod keys;
pub mod kubernetes_operator;
pub mod seal_keys;
pub mod self_hosted;

use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;

use ls_control_plane::app::AppState;
use ls_control_plane::server::{Embedded, StartFailed};
use ls_core_service::config::ConfigError;

use crate::config::CoreSettings;

/// Run the API with the core inside until the process is told to stop. `build` turns the
/// API's state into its router ([`ls_control_plane::app::build`] in the open build).
pub async fn run(build: impl FnOnce(AppState) -> axum::Router) -> ExitCode {
    ls_control_plane::server::run_with(
        || async {
            let settings = CoreSettings::from_env().map_err(|e| invalid(&e))?;
            Ok(start_core(settings).await?.embedded)
        },
        build,
    )
    .await
}

/// As [`run`], with every setting (the API's and the core's) answered by `lookup` instead of
/// the process environment. A hosting layer that reads its secrets from a store passes them
/// here, so they never enter the process environment.
pub async fn run_with_lookup<L>(lookup: L, build: impl FnOnce(AppState) -> axum::Router) -> ExitCode
where
    L: Fn(&str) -> Option<String> + Send + Sync + 'static,
{
    run_with_publisher(lookup, None, build).await
}

/// As [`run_with_lookup`], with what tells others of each committed change
/// ([`ls_control_plane::live::Publisher`]): for a process that sleeps between requests, which can hold no live stream
/// open and runs no background job on time.
pub async fn run_with_publisher<L>(
    lookup: L,
    publisher: Option<Arc<dyn ls_control_plane::live::Publisher>>,
    build: impl FnOnce(AppState) -> axum::Router,
) -> ExitCode
where
    L: Fn(&str) -> Option<String> + Send + Sync + 'static,
{
    let lookup = Arc::new(lookup);
    let api = ls_control_plane::config::Config::from_lookup(|k| lookup(k));
    ls_control_plane::server::run_configured(
        api,
        move || async move {
            let settings = CoreSettings::from_lookup(|k| lookup(k)).map_err(|e| invalid(&e))?;
            Ok(Embedded {
                publisher,
                ..start_core(settings).await?.embedded
            })
        },
        build,
    )
    .await
}

fn invalid(e: &ConfigError) -> StartFailed {
    tracing::error!(error = %e, "invalid core configuration");
    StartFailed
}

/// The core, started inside this process.
pub struct StartedCore {
    /// What the API process takes: the in-process seal key source and the core's listener.
    pub embedded: Embedded,
    /// Where the core's routes are served, when they are.
    pub listening: Option<SocketAddr>,
    /// The core's public seal verifying keys, the signing one first; none when this process makes no seal keys.
    pub seal_verifying_keys: Vec<Vec<u8>>,
}

/// Build the core from its settings and, when asked, bind its loopback listener. Logs why it
/// could not; no log line holds a configured value.
pub async fn start_core(settings: CoreSettings) -> Result<StartedCore, StartFailed> {
    let state = ls_core_service::server::state(settings.config).map_err(|e| {
        match e.reason() {
            Some(reason) => tracing::error!(reason, "{e}"),
            None => tracing::error!("{e}"),
        }
        StartFailed
    })?;
    let ca_keys = state
        .ca_keys()
        .map(|keys| Arc::new(ca_keys::InProcessCaKeys::new(keys)) as Arc<_>);
    let provisioner = state.seal_keys();
    let seal_verifying_keys = provisioner
        .as_ref()
        .map(|p| p.verifying_keys())
        .unwrap_or_default();
    let seal_keys = match provisioner {
        Some(keys) => Some(Arc::new(seal_keys::InProcessSealKeys::new(keys)) as Arc<_>),
        None => {
            tracing::warn!(
                "{} or the core's key management is not set: the core in this process makes no seal keys",
                ls_core_service::config::ENV_SEAL_SIGNING_KEY
            );
            None
        }
    };
    let Some(bind) = settings.listen else {
        tracing::info!(
            "{} is not set: the core's routes are not served",
            ls_core_service::config::ENV_BIND
        );
        return Ok(StartedCore {
            embedded: Embedded {
                seal_keys,
                ca_keys,
                companion: None,
                publisher: None,
            },
            listening: None,
            seal_verifying_keys,
        });
    };
    let bound = match tokio::net::TcpListener::bind(bind).await {
        Ok(listener) => listener.local_addr().map(|addr| (listener, addr)),
        Err(e) => Err(e),
    };
    let (listener, addr) = bound.map_err(|e| {
        tracing::error!(error = %e, "cannot bind the core's address ({})", ls_core_service::config::ENV_BIND);
        StartFailed
    })?;
    tracing::info!(bind = %addr, "core routes listening");
    Ok(StartedCore {
        embedded: Embedded {
            seal_keys,
            ca_keys,
            companion: Some(Box::pin(ls_core_service::server::serve(listener, state))),
            publisher: None,
        },
        listening: Some(addr),
        seal_verifying_keys,
    })
}
