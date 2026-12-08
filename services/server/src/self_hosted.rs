//! `locksmith serve api` and `locksmith serve all`: the open build of the API, with the core in this process and
//! the web console served from the same origin ([`crate::console`]). `serve all` also runs the gateway in this
//! process, for trying Locksmith on one machine; a real install runs the gateway as its own process
//! (`locksmith serve gateway`, decision SH-3), because it is the only part that decrypts.

use std::process::ExitCode;
use std::sync::{Arc, OnceLock};

use ls_control_plane::app::AppState;
use ls_control_plane::server::{Companion, StartFailed};

use crate::config::CoreSettings;
use crate::console::{self, Console, PublicSettings};

/// What `serve` runs in this process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// The API, the core and the console.
    Api,
    /// The same, plus the gateway on its own listener.
    All,
}

/// Every setting, by variable name: the environment, then the keys made on first start ([`crate::keys`]).
pub type Lookup = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

/// Run the API (and in [`Mode::All`] the gateway) until the process is told to stop. `build` turns the API's
/// state into its router ([`ls_control_plane::app::build`] in the open build); the console is put in front of it.
pub async fn serve(
    mode: Mode,
    lookup: Lookup,
    build: impl FnOnce(AppState) -> axum::Router,
) -> ExitCode {
    let loaded: Arc<OnceLock<Console>> = Arc::new(OnceLock::new());
    let for_embed = loaded.clone();
    let api = ls_control_plane::config::Config::from_lookup(|k| lookup(k));
    ls_control_plane::server::run_configured(
        api,
        move || async move {
            let env = |k: &str| lookup(k);
            let settings = CoreSettings::from_lookup(env).map_err(|e| {
                tracing::error!(error = %e, "invalid core configuration");
                StartFailed
            })?;
            let started = crate::start_core(settings).await?;
            if let Some(dir) = console::console_dir(env) {
                let public =
                    PublicSettings::from_lookup(env, started.seal_verifying_key.as_deref());
                if public.seal_verifying_key.is_none() {
                    tracing::warn!(
                        "this process makes no seal keys, so the console cannot save a secret value"
                    );
                }
                let c = Console::load(&dir, &public).map_err(|e| {
                    tracing::error!("{e}");
                    StartFailed
                })?;
                let _ = for_embed.set(c);
                tracing::info!("serving the web console");
            } else {
                tracing::info!(
                    "{} is not set and the image has no console: only the API is served",
                    console::ENV_CONSOLE_DIR
                );
            }
            let mut embedded = started.embedded;
            if mode == Mode::All {
                let config =
                    ls_gateway::server::config_from_lookup(env).map_err(|_| StartFailed)?;
                let gateway = ls_gateway::server::prepare(config)
                    .await
                    .map_err(|_| StartFailed)?;
                embedded.companion =
                    Some(join(embedded.companion.take(), gateway.into_companion()));
            }
            Ok(embedded)
        },
        move |state| {
            let router = build(state);
            match loaded.get() {
                Some(c) => router.layer(axum::middleware::from_fn_with_state(
                    c.clone(),
                    console::serve,
                )),
                None => router,
            }
        },
    )
    .await
}

/// One companion that ends when either ends.
fn join(a: Option<Companion>, b: Companion) -> Companion {
    match a {
        None => b,
        Some(a) => Box::pin(async move {
            tokio::select! {
                r = a => r,
                r = b => r,
            }
        }),
    }
}
