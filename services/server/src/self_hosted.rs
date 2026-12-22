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
/// `gateway` is what a private build adds to the gateway.
pub async fn serve(
    mode: Mode,
    lookup: Lookup,
    build: impl FnOnce(AppState) -> axum::Router,
    gateway: ls_gateway::server::Extensions,
) -> ExitCode {
    let lookup = with_defaults(lookup);
    let Ok(lookup) = crate::app_role::prepare(lookup).await else {
        return ExitCode::FAILURE;
    };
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
                let hsts = ls_control_plane::config::hsts_from(env).map_err(|_| StartFailed)?;
                let c = Console::load(&dir, &public)
                    .map_err(|e| {
                        tracing::error!("{e}");
                        StartFailed
                    })?
                    .with_hsts(hsts);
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
                let gateway = ls_gateway::server::prepare_with(config, gateway)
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

/// The install's Valkey, on the server's own loopback (the compose bundle and the Helm chart run it next to the API and
/// the gateway, sharing their network). Short-lived state (console sessions, sign-in state, 2FA codes, agents'
/// short-lived credentials) lives there, never in a process's memory, so a restart or an upgrade keeps every session
/// and agent credential. Set `LOCKSMITH_REDIS_URL` / `LOCKSMITH_GATEWAY_SHORT_LIVED_STORE_URL` to use another store.
/// Each URL gets this default only when its sealing key resolves (made on first start in the data dir, or set): with
/// no data dir and no key, as in local development, the process keeps them in memory as before.
pub const VALKEY_URL: &str = "redis://127.0.0.1:6379";

/// The defaults of a self-hosted install, under whatever the environment sets: one workspace (decision SH-5).
/// `serve all` also points its gateway at the API next to it, serving every workspace by the agent's token.
fn with_defaults(lookup: Lookup) -> Lookup {
    Arc::new(move |k: &str| {
        lookup(k).or_else(|| match k {
            ls_control_plane::install::ENV_INSTALL => Some("single".to_owned()),
            ls_gateway::config::ENV_ORG_MODE => Some("token".to_owned()),
            ls_gateway::github_app_setup::ENV_FILE => github_app_file(&lookup),
            ls_control_plane::config::ENV_REDIS_URL => {
                valkey_if(lookup(ls_control_plane::config::ENV_REDIS_KEY))
            }
            ls_gateway::short_lived_redis::ENV_URL => {
                valkey_if(lookup(ls_gateway::short_lived_redis::ENV_KEY))
            }
            ls_gateway::config::ENV_CONTROL_PLANE_URL => {
                let bind = lookup(ls_control_plane::config::ENV_BIND)
                    .unwrap_or_else(|| "127.0.0.1:8080".to_owned());
                let port = bind.trim().rsplit(':').next()?.parse::<u16>().ok()?;
                Some(format!("http://127.0.0.1:{port}"))
            }
            _ => None,
        })
    })
}

/// The defaults of `locksmith serve gateway`: the gateway of a single-workspace install, so it accepts the install's
/// internal hosts (`LOCKSMITH_GATEWAY_INTERNAL_HOSTS`). The hosted service runs its own gateway binary, which never
/// gets this default.
pub fn gateway_defaults(lookup: Lookup) -> Lookup {
    Arc::new(move |k: &str| {
        lookup(k).or_else(|| match k {
            ls_gateway::config::ENV_INSTALL => Some("single".to_owned()),
            ls_gateway::short_lived_redis::ENV_URL => {
                valkey_if(lookup(ls_gateway::short_lived_redis::ENV_KEY))
            }
            ls_gateway::github_app_setup::ENV_FILE => github_app_file(&lookup),
            _ => None,
        })
    })
}

/// The GitHub App the console's "Create GitHub App" makes is kept on the data volume, next to the keys.
fn github_app_file(lookup: &Lookup) -> Option<String> {
    let dir = lookup(crate::keys::ENV_DATA_DIR).filter(|d| !d.trim().is_empty())?;
    Some(
        std::path::Path::new(dir.trim())
            .join("github-app.json")
            .display()
            .to_string(),
    )
}

/// [`VALKEY_URL`] when the store's sealing key is there, so a URL is never defaulted without the key it needs.
fn valkey_if(key: Option<String>) -> Option<String> {
    key.filter(|k| !k.trim().is_empty())
        .map(|_| VALKEY_URL.to_owned())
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_github_app_file_is_on_the_data_volume_when_there_is_one() {
        let none: Lookup = Arc::new(|_: &str| None);
        let key = ls_gateway::github_app_setup::ENV_FILE;
        assert_eq!(gateway_defaults(none.clone())(key), None);
        assert_eq!(with_defaults(none)(key), None);
        let data: Lookup =
            Arc::new(|k: &str| (k == crate::keys::ENV_DATA_DIR).then(|| "/data".to_owned()));
        assert_eq!(
            gateway_defaults(data.clone())(key).as_deref(),
            Some("/data/github-app.json")
        );
        assert_eq!(
            with_defaults(data)(key).as_deref(),
            Some("/data/github-app.json")
        );
    }

    #[test]
    fn a_self_hosted_install_has_one_workspace_unless_told_otherwise() {
        let none: Lookup = Arc::new(|_: &str| None);
        assert_eq!(
            with_defaults(none)(ls_control_plane::install::ENV_INSTALL).as_deref(),
            Some("single")
        );
        let shared: Lookup = Arc::new(|k: &str| {
            (k == ls_control_plane::install::ENV_INSTALL).then(|| "shared".to_owned())
        });
        assert_eq!(
            with_defaults(shared)(ls_control_plane::install::ENV_INSTALL).as_deref(),
            Some("shared")
        );
        let bound: Lookup = Arc::new(|k: &str| {
            (k == ls_control_plane::config::ENV_BIND).then(|| "0.0.0.0:9000".to_owned())
        });
        assert_eq!(
            with_defaults(bound)(ls_gateway::config::ENV_CONTROL_PLANE_URL).as_deref(),
            Some("http://127.0.0.1:9000")
        );
    }

    #[test]
    fn short_lived_state_goes_to_the_install_valkey_unless_told_otherwise() {
        let keys: Lookup = Arc::new(|k: &str| {
            [
                ls_control_plane::config::ENV_REDIS_KEY,
                ls_gateway::short_lived_redis::ENV_KEY,
            ]
            .contains(&k)
            .then(|| "a-key-made-on-first-start".to_owned())
        });
        let api = with_defaults(keys.clone());
        assert_eq!(
            api(ls_control_plane::config::ENV_REDIS_URL).as_deref(),
            Some(VALKEY_URL)
        );
        assert_eq!(
            api(ls_gateway::short_lived_redis::ENV_URL).as_deref(),
            Some(VALKEY_URL)
        );
        assert_eq!(
            gateway_defaults(keys)(ls_gateway::short_lived_redis::ENV_URL).as_deref(),
            Some(VALKEY_URL)
        );
        // No data dir and no key (local development): no URL, so the start does not fail asking for a key.
        let none: Lookup = Arc::new(|_: &str| None);
        assert_eq!(
            with_defaults(none.clone())(ls_control_plane::config::ENV_REDIS_URL),
            None
        );
        assert_eq!(
            gateway_defaults(none)(ls_gateway::short_lived_redis::ENV_URL),
            None
        );
        let own: Lookup = Arc::new(|k: &str| {
            (k == ls_control_plane::config::ENV_REDIS_URL)
                .then(|| "rediss://store.example:6379".to_owned())
        });
        assert_eq!(
            with_defaults(own)(ls_control_plane::config::ENV_REDIS_URL).as_deref(),
            Some("rediss://store.example:6379")
        );
    }

    #[test]
    fn the_gateway_of_this_command_is_a_single_workspace_install() {
        let none: Lookup = Arc::new(|_: &str| None);
        assert_eq!(
            gateway_defaults(none)(ls_gateway::config::ENV_INSTALL).as_deref(),
            Some("single")
        );
        // The same name the API reads.
        assert_eq!(
            ls_gateway::config::ENV_INSTALL,
            ls_control_plane::install::ENV_INSTALL
        );
    }
}
