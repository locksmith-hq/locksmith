//! The server process: configuration, telemetry, migrations at start, the readiness probe, the
//! audit checkpoint job, the notification pass, the listener and a graceful shutdown.
//!
//! [`run`] is the whole of `locksmith-api`'s `main`. It takes the function that turns the
//! wired [`AppState`] into the router, so a private build serves its own routes on the same
//! state by passing its own `build` (the open one is [`crate::app::build`]).
//!
//! [`run_configured`] is [`run_with`] with the configuration passed in rather than read from the
//! process environment, for a hosting layer that reads its settings from a secret store.
//!
//! [`run_with`] is the second hook, for a binary that holds more than this API in one process
//! (`locksmith-server` holds the core too). Its `embed` function runs once, after configuration
//! and telemetry are up and before the listener is bound, and answers with an [`Embedded`]:
//!
//! - a [`SealKeySource`] used instead of the HTTP client to the core (`LOCKSMITH_CORE_URL`);
//! - a companion future (another listener's server) that lives as long as this server. When
//!   it ends, for any reason, this server shuts down and the process exits with a failure,
//!   so whatever runs the process restarts both together.
//!
//! Both are trait objects or plain futures: no key type crosses into this crate.

use std::future::Future;
use std::pin::Pin;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::agent_token::AgentTokenSigner;
use crate::app::AppState;
use crate::auth::ServiceToken;
use crate::auth::external::{DEFAULT_MAX_LIFETIME, ExternalVerifier};
use crate::auth::human::HumanAuth;
use crate::auth::issuers::IssuerRegistry;
use crate::checkpoint::{self, CheckpointJob, Schedule};
use crate::config::{self, Config};
use crate::db::{self, Database, DbReadiness, PROBE_INTERVAL, PoolSettings};
use crate::kms;
use crate::live::{self, LiveBus, Publisher};
use crate::migrate;
use crate::notify::mailer::Mailer;
use crate::seal_keys::SealKeySource;
use crate::telemetry;
use secrecy::ExposeSecret;
use tracing_subscriber::EnvFilter;

/// How often a running server fans out and sends notification email.
const NOTIFY_EVERY: std::time::Duration = std::time::Duration::from_secs(60);
/// The stdout filter: `LOCKSMITH_LOG`, else `RUST_LOG`, else `info` ([`telemetry::stdout_filter`]).
fn env_filter() -> EnvFilter {
    telemetry::stdout_filter()
}

/// Another server that lives in this process next to the API (see [`Embedded::companion`]).
pub type Companion = Pin<Box<dyn Future<Output = std::io::Result<()>> + Send>>;

/// What an embedding binary adds to the API process. The default adds nothing.
#[derive(Default)]
pub struct Embedded {
    /// Makes environment seal keys in this process. Used instead of the HTTP client to the
    /// core; `LOCKSMITH_CORE_URL` is then not read.
    pub seal_keys: Option<Arc<dyn SealKeySource>>,
    /// Makes certificate authority keys in this process. Used instead of the HTTP client to the core.
    pub ca_keys: Option<Arc<dyn crate::pki::CaKeySource>>,
    /// Polled for as long as the API serves. It is dropped at shutdown; if it ends first, the
    /// API shuts down and [`run_with`] answers with a failure.
    pub companion: Option<Companion>,
    /// Sends what each transaction changed ([`crate::live`]) and has the work it makes done ([`crate::work`]), instead of
    /// the live stream and the loops of a server that runs all the time.
    pub publisher: Option<Arc<dyn Publisher>>,
}

/// The embedding binary could not start its part. It has already logged why.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StartFailed;

/// Run the API server until it is told to stop. `build` turns the wired state into the router.
pub async fn run(build: impl FnOnce(AppState) -> axum::Router) -> ExitCode {
    run_with(|| std::future::ready(Ok(Embedded::default())), build).await
}

/// As [`run`], with what `embed` adds to the process (see the module documentation). `embed`
/// runs after telemetry is up, so it may log.
pub async fn run_with<E, F>(embed: E, build: impl FnOnce(AppState) -> axum::Router) -> ExitCode
where
    E: FnOnce() -> F,
    F: Future<Output = Result<Embedded, StartFailed>>,
{
    run_configured(Config::from_env(), embed, build).await
}

/// As [`run_with`], with the configuration already loaded (for example by
/// [`Config::from_lookup`] over settings a hosting layer read from its secret store) instead of
/// read from the process environment. An `Err` is logged and the process fails, as a bad
/// environment does.
pub async fn run_configured<E, F>(
    config: Result<Config, config::ConfigError>,
    embed: E,
    build: impl FnOnce(AppState) -> axum::Router,
) -> ExitCode
where
    E: FnOnce() -> F,
    F: Future<Output = Result<Embedded, StartFailed>>,
{
    let mut config = match config {
        Ok(c) => c,
        Err(e) => {
            tracing_subscriber::fmt()
                .with_env_filter(env_filter())
                .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stdout()))
                .init();
            tracing::error!(error = %e, "invalid configuration");
            return ExitCode::FAILURE;
        }
    };

    let telemetry = match telemetry::init(
        config.otlp_endpoint.as_deref(),
        env_filter(),
        std::io::stdout,
        &telemetry::Options::default(),
    ) {
        Ok(t) => t,
        Err(_) => return ExitCode::FAILURE,
    };
    if telemetry.exporting() {
        tracing::info!("OTLP telemetry export enabled");
    }

    if config.dev_auth {
        tracing::warn!(
            bind = %config.bind,
            "LOCKSMITH_DEV_AUTH=1: dev org header authentication is ENABLED; never use outside local development"
        );
    }

    let Ok(app_options) = db::connect_options(&config.database_url) else {
        tracing::error!(
            "environment variable {} has an invalid value",
            config::ENV_DATABASE_URL
        );
        return ExitCode::FAILURE;
    };
    // The owner role's URL, only when this process migrates at start (the default).
    let owner_options = match config.database_owner_url.as_ref().map(db::connect_options) {
        None => None,
        Some(Ok(o)) => Some(o),
        Some(Err(_)) => {
            tracing::error!(
                "environment variable {} has an invalid value",
                config::ENV_DATABASE_OWNER_URL
            );
            return ExitCode::FAILURE;
        }
    };

    // Requests use only the app-role pool. Migrations run through a separate owner pool in the
    // background (retrying until Postgres is up), which is closed once they are applied;
    // /readyz stays 503 until then and whenever Postgres stops answering.
    // With LOCKSMITH_MIGRATE_ON_START=0 nothing here migrates or takes the migration lock: the
    // deployment ran `locksmith-migrate` before starting this version.
    let pool = if config.db_on_demand {
        PoolSettings::on_demand()
    } else {
        PoolSettings::default()
    };
    let mut database = Database::connect_lazy(app_options, pool);
    let Ok(mut embedded) = embed().await else {
        return ExitCode::FAILURE;
    };
    // Live updates over a stream need a process that stays: one that sleeps between requests (a serverless one, with an
    // on-demand database) cannot hold a stream open. Its build may send changes another way; without one its consoles
    // read by themselves.
    let publisher = embedded.publisher.take();
    // Such a build also starts the work a change makes ([`crate::work`]): a loop here would be stopped halfway through a
    // run whenever the process goes to sleep.
    let loops = publisher.is_none();
    let live = (loops && !config.db_on_demand).then(LiveBus::default);
    if let Some(publisher) = publisher {
        database = database.with_publisher(publisher);
    } else if let Some(bus) = &live {
        database = database.with_live(bus.clone());
    }
    let readiness = Arc::new(DbReadiness::new());
    // An on-demand database (LOCKSMITH_DB_ON_DEMAND=1, a serverless database that pauses when idle) is reached only
    // because of a request: the probe and the background jobs below wait for one. Only a process that stays awake
    // (`loops`) also probes once at start.
    let on_demand = config.db_on_demand;
    let probe = database.spawn_readiness_probe(readiness.clone(), PROBE_INTERVAL, on_demand, loops);
    let migrations = match owner_options {
        Some(owner) => Some(tokio::spawn(migrate::run_until_done(
            owner,
            readiness.clone(),
        ))),
        None => {
            readiness.set_migrated();
            tracing::info!(
                "{}=0: no migrations at start; the deployment applies them",
                config::ENV_MIGRATE_ON_START
            );
            None
        }
    };

    let mut state = AppState::new(config.dev_auth, readiness.clone(), database.clone());
    // A customer's AWS role trusts the gateway's AWS identity (S5b); the console shows it and the template.
    state = state.with_aws_trust(crate::api::aws_role::AwsTrustSetup {
        principal: config.aws_trust_principal.clone(),
        template_url: config.aws_template_url.clone(),
    });
    state = state.with_gcp_trust_principal(config.gcp_trust_principal.clone());
    if let Some(terms) = &config.terms {
        state = state.with_terms(terms.clone());
    }
    let wrapper = match (&config.kms, &config.aws_kms, &config.local_kek) {
        (Some(k), _, _) => Some(("OpenBao transit", kms::openbao(k))),
        (None, Some(k), _) => Some(("AWS KMS", kms::aws(k))),
        (None, None, Some(k)) => Some(("the local key (containment)", kms::local(k))),
        (None, None, None) => None,
    };
    match wrapper {
        Some((name, Ok(wrapper))) => {
            tracing::info!("{name} configured for secret version DEK wrapping");
            state = state.with_kms(wrapper);
        }
        Some((name, Err(e))) => {
            tracing::error!(error = %e, "invalid {name} configuration");
            return ExitCode::FAILURE;
        }
        None => tracing::warn!(
            "neither {} nor {} is set: secret version writes are disabled (503)",
            config::ENV_OPENBAO_ADDR,
            config::ENV_AWS_KMS_KEY_ARN
        ),
    }
    // S5: the audit checkpoint job signs through OpenBao transit with a sign-only token.
    let checkpoint_signer = match (&config.audit_checkpoint, &config.local_checkpoint) {
        (Some(c), _) => Some(checkpoint::openbao(c)),
        (None, Some(c)) => {
            tracing::info!("audit checkpoints are signed with the local key");
            Some(checkpoint::local(c))
        }
        (None, None) => None,
    };
    let post_quantum = config
        .audit_checkpoint
        .as_ref()
        .is_some_and(|c| c.ml_dsa_seed.is_some())
        || config
            .local_checkpoint
            .as_ref()
            .is_some_and(|c| c.ml_dsa_seed.is_some());
    let checkpoints = match checkpoint_signer {
        Some(Ok(signer)) => {
            if post_quantum {
                tracing::info!(
                    "audit checkpoints are signed with Ed25519 and ML-DSA-65 (post-quantum)"
                );
            } else {
                tracing::warn!(
                    "{} is not set: audit checkpoints are signed with Ed25519 only (not post-quantum)",
                    config::ENV_AUDIT_CHECKPOINT_ML_DSA_SEED
                );
            }
            if let Some(key) = signer.public_key() {
                state = state.with_checkpoint_key(key);
            }
            Some(
                CheckpointJob::new(database.for_background(), signer, Schedule::default())
                    .on_demand(on_demand)
                    .spawn(readiness.clone()),
            )
        }
        Some(Err(e)) => {
            tracing::error!(error = %e, "invalid audit checkpoint key configuration");
            return ExitCode::FAILURE;
        }
        None => {
            tracing::warn!(
                "{} is not set: audit checkpoints are not signed",
                config::ENV_AUDIT_CHECKPOINT_TOKEN
            );
            None
        }
    };
    // Sharing a saved secret by link: the gateway seals the version's data key to the link. The API calls it at its
    // internal address when it has one (a container network), otherwise at its public one.
    let gateway_for_api = config
        .gateway_internal_url
        .as_ref()
        .or(config.gateway_url.as_ref());
    // Smith MCP's directory reads the MCP Registry itself, a page at a time; the daily mirror below answers when the
    // registry can't be reached.
    if config.mcp_registry {
        match crate::mcp_registry_live::Live::new(
            crate::mcp_registry::REGISTRY_URL,
            gateway_for_api
                .map(String::as_str)
                .zip(config.gateway_service_token.as_ref()),
        ) {
            Ok(live) => state = state.with_mcp_registry(Arc::new(live)),
            Err(_) => tracing::warn!("mcp registry: no HTTP client, so no live directory"),
        }
    }
    if let (Some(url), Some(token)) = (gateway_for_api, &config.gateway_service_token) {
        match crate::share_rewrap::GatewayRewrap::new(url, token) {
            Ok(g) => state = state.with_share_rewrap(Arc::new(g)),
            Err(e) => {
                tracing::error!(reason = e.reason(), "invalid gateway configuration");
                return ExitCode::FAILURE;
            }
        }
        // Secret scanning: the gateway tells which stored secret a found key is.
        match crate::scan_marks::GatewayScanMarks::new(url, token) {
            Ok(g) => state = state.with_scan_marks(Arc::new(g)),
            Err(e) => {
                tracing::error!(reason = e.reason(), "invalid gateway configuration");
                return ExitCode::FAILURE;
            }
        }
        // Kubernetes clusters: the gateway seals the data keys of an environment's secrets to a cluster.
        match crate::cluster_rewrap::GatewayClusterRewrap::new(url, token) {
            Ok(g) => state = state.with_cluster_rewrap(Arc::new(g)),
            Err(e) => {
                tracing::error!(reason = e.reason(), "invalid gateway configuration");
                return ExitCode::FAILURE;
            }
        }
        // Service accounts: the gateway seals the secrets a CI job reads to that job.
        match crate::read_rewrap::GatewayReadRewrap::new(url, token) {
            Ok(g) => state = state.with_read_rewrap(Arc::new(g)),
            Err(e) => {
                tracing::error!(reason = e.reason(), "invalid gateway configuration");
                return ExitCode::FAILURE;
            }
        }
        // Restore this version: the gateway re-seals an older value as the secret's next version.
        match crate::version_restore::GatewayVersionReseal::new(url, token) {
            Ok(g) => state = state.with_version_reseal(Arc::new(g)),
            Err(e) => {
                tracing::error!(reason = e.reason(), "invalid gateway configuration");
                return ExitCode::FAILURE;
            }
        }
        // Connect means verified: the gateway reaches an MCP server and lists its tools before it is saved.
        match crate::mcp_check::GatewayMcpCheck::new(url, token) {
            Ok(g) => state = state.with_mcp_check(Arc::new(g)),
            Err(e) => {
                tracing::error!(reason = e.reason(), "invalid gateway configuration");
                return ExitCode::FAILURE;
            }
        }
        // What a saved database's user can do: the gateway signs in and asks the database.
        match crate::database_check::GatewayDatabaseCheck::new(url, token) {
            Ok(g) => state = state.with_database_check(Arc::new(g)),
            Err(e) => {
                tracing::error!(reason = e.reason(), "invalid gateway configuration");
                return ExitCode::FAILURE;
            }
        }
        // Connect means verified for integrations too: the gateway signs in to the other system before it is saved.
        match crate::integration_check::GatewayIntegrationCheck::new(url, token) {
            Ok(g) => state = state.with_integration_check(Arc::new(g)),
            Err(e) => {
                tracing::error!(reason = e.reason(), "invalid gateway configuration");
                return ExitCode::FAILURE;
            }
        }
        // Signing in to another system with OAuth: the gateway holds the apps and the browser opens its public URL.
        if let Some(public) = &config.gateway_url {
            match crate::oauth_apps::GatewayOAuthApps::new(url, public, token) {
                Ok(g) => state = state.with_oauth_apps(Arc::new(g)),
                Err(e) => {
                    tracing::error!(reason = e.reason(), "invalid gateway configuration");
                    return ExitCode::FAILURE;
                }
            }
        }
        // Certificate authorities sign after the root at the gateway, the only service that unwraps their keys.
        match crate::pki::GatewayCaSigner::new(url, token) {
            Ok(g) => state = state.with_ca_signer(Arc::new(g)),
            Err(e) => {
                tracing::error!(reason = e.reason(), "invalid gateway configuration");
                return ExitCode::FAILURE;
            }
        }
        match crate::sync_run::GatewaySyncRunner::new(url, token) {
            Ok(g) => state = state.with_sync_runner(Arc::new(g)),
            Err(e) => {
                tracing::error!(reason = e.reason(), "invalid gateway configuration");
                return ExitCode::FAILURE;
            }
        }
        match crate::delivery::GatewayDeliverer::new(url, token) {
            Ok(g) => state = state.with_deliverer(Arc::new(g)),
            Err(e) => {
                tracing::error!(reason = e.reason(), "invalid gateway configuration");
                return ExitCode::FAILURE;
            }
        }
    }
    state = state
        .with_http_guard(crate::http_guard::HttpGuard::from_config(&config))
        .with_client_ip_header(config.client_ip_header.clone());
    match config.gateway_service_token {
        Some(token) => {
            state = state.with_service_token(
                ServiceToken::new(token).accepting(config.gateway_service_tokens_also_accepted),
            );
        }
        None => tracing::warn!(
            "{} is not set: the internal gateway routes refuse every request (401)",
            config::ENV_GATEWAY_SERVICE_TOKEN
        ),
    }
    match config.agent_signing_key.as_ref() {
        Some(seed) => match AgentTokenSigner::from_base64_seed(seed.expose_secret()) {
            Ok(signer) => {
                tracing::info!(kid = %signer.jwk().kid, "agent token signing key configured");
                state = state.with_agent_signer(signer);
            }
            Err(e) => {
                tracing::error!(error = %e, "invalid {}", config::ENV_AGENT_SIGNING_KEY);
                return ExitCode::FAILURE;
            }
        },
        None if config.dev_auth => match AgentTokenSigner::generate() {
            Ok(signer) => {
                tracing::warn!(
                    kid = %signer.jwk().kid,
                    "{} is not set: using an ephemeral dev signing key; agent tokens stop verifying on restart",
                    config::ENV_AGENT_SIGNING_KEY
                );
                state = state.with_agent_signer(signer);
            }
            Err(e) => {
                tracing::error!(error = %e, "could not generate an agent signing key");
                return ExitCode::FAILURE;
            }
        },
        None => tracing::warn!(
            "{} is not set: agent token requests are refused (503) and the JWKS is empty",
            config::ENV_AGENT_SIGNING_KEY
        ),
    }
    match config.human_auth.as_ref().map(HumanAuth::new) {
        Some(Ok(auth)) => {
            tracing::info!("human token verification configured (OIDC issuer JWKS)");
            state = state.with_human_auth(auth);
        }
        Some(Err(e)) => {
            tracing::error!(error = %e, "invalid human token verification configuration");
            return ExitCode::FAILURE;
        }
        None => tracing::warn!(
            "{} is not set: bearer tokens are refused on the control-plane API",
            config::ENV_OIDC_ISSUER
        ),
    }
    match IssuerRegistry::new(config.workload_issuers) {
        Ok(registry) => {
            if config.workload_issuers.allow_private_hosts {
                tracing::warn!(
                    "{} is set: workload issuers may be on private addresses (local development only)",
                    config::ENV_WORKLOAD_ALLOW_PRIVATE_ISSUERS
                );
            }
            state =
                state.with_workload_verifier(ExternalVerifier::new(registry, DEFAULT_MAX_LIFETIME));
        }
        Err(e) => {
            tracing::error!(
                reason = e.label(),
                "could not build the workload issuer client"
            );
            return ExitCode::FAILURE;
        }
    }
    let mut state = state
        .with_workload_limits(config.workload_limits)
        .with_web_origins(&config.web_origins);
    if let (Some(human), Some(resource)) = (&config.human_auth, &config.mcp_resource_url) {
        match crate::mcp_endpoint::McpEndpoint::new(human, resource) {
            Ok(endpoint) => {
                tracing::info!("hub MCP endpoint configured at /mcp");
                state = state.with_mcp(endpoint);
            }
            Err(e) => {
                tracing::error!(error = %e, "invalid hub MCP configuration ({})", config::ENV_MCP_RESOURCE_URL);
                return ExitCode::FAILURE;
            }
        }
    }
    match (&config.issuer_admin, &config.human_auth) {
        (Some(admin), Some(human)) => {
            match crate::issuer_admin::IssuerAdmin::new(admin, &human.issuer) {
                Ok(client) => {
                    tracing::info!("issuer consent revoke configured (admin client)");
                    state = state.with_issuer_admin(client);
                }
                Err(e) => {
                    tracing::error!(reason = e.reason(), "invalid issuer admin configuration");
                    return ExitCode::FAILURE;
                }
            }
        }
        _ => tracing::info!(
            "{} is not set: revoking an MCP client does not revoke consent at the issuer",
            config::ENV_ISSUER_ADMIN_URL
        ),
    }
    match config.agent_oauth.clone() {
        Some(mut oauth) => {
            oauth.gateway_url.clone_from(&config.gateway_url);
            tracing::info!(issuer = %oauth.issuer, "agent sign-in for MCP clients configured");
            state = state.with_agent_oauth(oauth);
        }
        None => tracing::info!(
            "{} is not set: the agent sign-in (/v1/oauth) is not served",
            config::ENV_CONSOLE_URL
        ),
    }
    if let Some(client) = &config.console_client {
        state = state.with_console_client(client);
    }
    if let Some(cs) = config.console_sessions.take() {
        let Some(console) = state.console_url().map(str::to_owned) else {
            tracing::error!("cookie sign-in needs the console URL");
            return ExitCode::FAILURE;
        };
        let store: Arc<dyn crate::console_sessions::SessionStore> = match &config.redis {
            None => {
                tracing::info!("console sessions are kept in this process's memory");
                Arc::new(crate::console_sessions::MemorySessions::default())
            }
            Some(s) => match crate::console_sessions::RedisSessions::new(
                s.url.expose_secret(),
                s.ca_pem.as_deref(),
                s.mode,
                s.iam.clone(),
                &s.key,
            ) {
                Ok(r) => {
                    tracing::info!(
                        store = %ls_redis::host(s.url.expose_secret()),
                        mode = ?s.mode,
                        "console sessions and 2FA codes are kept in the shared Redis store"
                    );
                    let r = Arc::new(r);
                    state = state.with_code_store(r.clone());
                    r
                }
                Err(e) => {
                    tracing::error!(setting = ?e, "invalid shared Redis store configuration");
                    return ExitCode::FAILURE;
                }
            },
        };
        match crate::console_sessions::web::ConsoleSessions::new(store, cs.client, &console) {
            Ok(sessions) => {
                tracing::info!("cookie sign-in for the console configured (/v1/auth/login)");
                state = state.with_console_sessions(sessions);
            }
            Err(what) => {
                tracing::error!(setting = what, "invalid cookie sign-in configuration");
                return ExitCode::FAILURE;
            }
        }
    }
    match (embedded.ca_keys, &config.core) {
        (Some(keys), _) => state = state.with_ca_keys(keys),
        (None, Some(core)) => match crate::pki::CoreCaKeys::new(core) {
            Ok(keys) => state = state.with_ca_keys(Arc::new(keys)),
            Err(e) => {
                tracing::error!(reason = e.reason(), "invalid core configuration");
                return ExitCode::FAILURE;
            }
        },
        (None, None) => tracing::info!(
            "{} is not set: no certificate authority can be made",
            config::ENV_CORE_URL
        ),
    }
    match (embedded.seal_keys, &config.core) {
        (Some(keys), core) => {
            tracing::info!("seal keys are made by the core in this process");
            if core.is_some() {
                tracing::warn!(
                    "{} is set and ignored: the core is in this process",
                    config::ENV_CORE_URL
                );
            }
            state = state.with_seal_keys(keys);
        }
        (None, Some(core)) => match crate::seal_keys::CoreSealKeys::new(core) {
            Ok(keys) => {
                tracing::info!("seal keys are made by the core");
                state = state.with_seal_keys(std::sync::Arc::new(keys));
            }
            Err(e) => {
                tracing::error!(reason = e.reason(), "invalid core configuration");
                return ExitCode::FAILURE;
            }
        },
        (None, None) => tracing::info!(
            "{} is not set: an environment without a seal key cannot get one",
            config::ENV_CORE_URL
        ),
    }
    // N1: notification email. With a transport, a pass every minute sends what is due while
    // nobody has the console open; without one there is no email channel, and the inbox is
    // brought up to date when it is read.
    let mailer: Option<Arc<dyn Mailer>> = match config.mail.as_ref().map(|m| m.build()) {
        Some(Ok(mailer)) => {
            tracing::info!(transport = mailer.kind(), "notification email configured");
            Some(Arc::from(mailer))
        }
        Some(Err(e)) => {
            tracing::error!(reason = e.0, "invalid mail configuration");
            return ExitCode::FAILURE;
        }
        None => {
            tracing::info!(
                "neither {} nor {} is set: notifications are not emailed",
                config::ENV_SMTP_HOST,
                config::ENV_MAIL_QUEUE_URL
            );
            None
        }
    };
    if let Some(mailer) = &mailer {
        state = state.with_mailer(mailer.clone());
        if let Some(console) = state.console_url()
            && crate::app::is_loopback_url(console)
        {
            tracing::warn!(
                "{} is {console}, which opens only on this machine: email is set up, but invite and password reset \
                 links are not emailed. Set it (LOCKSMITH_URL in the bundle's .env) to the address users open",
                config::ENV_CONSOLE_URL
            );
        }
    }
    // Smith MCP's directory: the MCP Registry's remote servers, mirrored once a day.
    let registry_mirror = if config.mcp_registry {
        Some(
            crate::mcp_registry::Mirror {
                db: database.for_background(),
                base: crate::mcp_registry::REGISTRY_URL.to_owned(),
            }
            .spawn(),
        )
    } else {
        tracing::info!("{}=0: no MCP Registry mirror", config::ENV_MCP_REGISTRY);
        None
    };
    // A server shared by many workspaces may cap the workspaces one person owns (abuse control).
    if let Some(max) = config.max_owned_workspaces {
        state = state.with_max_owned_workspaces(max);
    }
    // A self-hosted install with one workspace: invite-only, and a setup link while nobody has signed in.
    let mut update_check = None;
    let setup_announce = match &config.install {
        crate::install::Install::Shared => {
            // Anyone may sign up here, so someone new hears how to start. In a one-workspace install users are invited.
            state = state.with_welcome_email();
            None
        }
        crate::install::Install::Single { workspace_name } => {
            let single = Arc::new(crate::install::SingleWorkspace::new(workspace_name.clone()));
            state = state.with_single_workspace(single.clone());
            // Diagnostics: the install's own recent logs, for its owners and admins only.
            if let Some(ring) = telemetry.ring() {
                state = state.with_diagnostics(ring);
            }
            let console = state.console_url().map_or_else(
                || format!("http://localhost:{}", config.bind.port()),
                str::to_owned,
            );
            tracing::info!("one-workspace install: sign-up is invite-only");
            if config.update_check {
                if let Some(check) =
                    crate::update_check::UpdateCheck::new(env!("CARGO_PKG_VERSION"))
                {
                    state = state.with_update_check(check.clone());
                    update_check = Some(check.spawn());
                }
            } else {
                tracing::info!("{}=0: no update check", config::ENV_UPDATE_CHECK);
            }
            Some(tokio::spawn(crate::install::announce_setup(
                database.for_background(),
                readiness.clone(),
                single,
                console,
            )))
        }
    };
    // An agent signing key being replaced also protects authenticator secrets: move them to the new one. With an
    // on-demand database the deployment does it, so that a start never wakes the database.
    let moved = state
        .agent_signer_arc()
        .filter(|s| !on_demand && s.account_keys().count() > 1)
        .map(|signer| {
            tokio::spawn(crate::authenticator::reseal_when_ready(
                database.for_background(),
                readiness.clone(),
                signer,
            ))
        });
    let told_at_once = live.clone().map(|bus| {
        tokio::spawn(live::notify_on_change(
            database.for_background(),
            bus,
            mailer.clone(),
            state.console_url().map(str::to_owned),
        ))
    });
    let notifications = loops.then(|| {
        let (db, console) = (
            database.for_background(),
            state.console_url().map(str::to_owned),
        );
        tokio::spawn(async move {
            // The first pass waits a minute: migrations may still be running at start.
            let first = tokio::time::Instant::now() + NOTIFY_EVERY;
            let mut tick = tokio::time::interval_at(first, NOTIFY_EVERY);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tick.tick().await;
                if on_demand && !db.used_within(db::ON_DEMAND_WINDOW) {
                    continue;
                }
                crate::notify::run_all(&db, mailer.as_ref(), console.as_deref()).await;
            }
        })
    });
    // Syncs with auto_sync run by themselves after a change (only where a gateway is connected to run them).
    let auto_syncs = state
        .sync_runner()
        .filter(|_| loops)
        .cloned()
        .map(|runner| {
            let ready = readiness.clone();
            let db = database.for_background();
            let used = db.clone();
            crate::sync_auto::AutoSync::new(db, runner).spawn(move || {
                ready.is_migrated() && (!on_demand || used.used_within(db::ON_DEMAND_WINDOW))
            })
        });
    // What was deleted long enough ago is removed for good, where the operator said how long to keep it.
    if let Some(days) = config.purge_deleted_after_days.filter(|_| loops) {
        let db = database.for_background();
        let used = db.clone();
        let ready = readiness.clone();
        crate::purge::spawn(db, days, crate::purge::Schedule::default(), move || {
            ready.is_migrated() && (!on_demand || used.used_within(db::ON_DEMAND_WINDOW))
        });
    }
    // Deleted accounts and workspaces nobody brought back are erased on the day their owners were told.
    if loops {
        let used = database.for_background();
        let ready = readiness.clone();
        crate::erasure::spawn(
            state.clone(),
            crate::purge::Schedule::default(),
            move || ready.is_migrated() && (!on_demand || used.used_within(db::ON_DEMAND_WINDOW)),
        );
    }
    // Smith MCP status: every server that is on is checked again once a day (only where a gateway is connected).
    let mcp_rechecks = state.mcp_check().cloned().map(|checker| {
        let ready = readiness.clone();
        let db = database.for_background();
        let used = db.clone();
        crate::mcp_recheck::Recheck::new(db, checker).spawn(move || {
            ready.is_migrated() && (!on_demand || used.used_within(db::ON_DEMAND_WINDOW))
        })
    });
    let router = build(state);

    let listener = match tokio::net::TcpListener::bind(config.bind).await {
        Ok(l) => l,
        Err(e) => {
            tracing::error!(error = %e, "failed to bind listen address ({})", config::ENV_BIND);
            return ExitCode::FAILURE;
        }
    };
    tracing::info!(addr = %config.bind, "locksmith-api listening");

    // The companion (if any) is polled from here on. If it ends, the API stops too.
    let companion_ended = Arc::new(AtomicBool::new(false));
    let companion = embedded.companion.map(tokio::spawn);
    let companion_abort = companion
        .as_ref()
        .map(tokio::task::JoinHandle::abort_handle);
    // A database newer than this binary stops the server: it never serves an unknown schema.
    let refused = Arc::new(AtomicBool::new(false));
    let migrations_abort = migrations
        .as_ref()
        .map(tokio::task::JoinHandle::abort_handle);
    let newer_schema = {
        let refused = refused.clone();
        async move {
            if let Some(task) = migrations
                && let Ok(Err(_)) = task.await
            {
                refused.store(true, Ordering::SeqCst);
                return;
            }
            std::future::pending::<()>().await;
        }
    };
    let shutdown = {
        let ended = companion_ended.clone();
        async move {
            tokio::select! {
                () = newer_schema => {}
                () = companion_or_signal(companion, ended) => {}
            }
            // An open stream is an unfinished request: end them, or the server waits for every open tab.
            if let Some(bus) = live {
                bus.close();
            }
        }
    };
    let served = axum::serve(
        listener,
        router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown)
    .await;
    if let Some(c) = companion_abort {
        c.abort();
    }
    if let Some(m) = migrations_abort {
        m.abort();
    }
    probe.abort();
    if let Some(task) = notifications {
        task.abort();
    }
    if let Some(task) = moved {
        task.abort();
    }
    if let Some(task) = told_at_once {
        task.abort();
    }
    if let Some(job) = auto_syncs {
        job.abort();
    }
    if let Some(task) = setup_announce {
        task.abort();
    }
    if let Some(task) = update_check {
        task.abort();
    }
    if let Some(task) = registry_mirror {
        task.abort();
    }
    if let Some(job) = mcp_rechecks {
        job.abort();
    }
    if let Some(job) = checkpoints {
        job.abort();
    }
    database.close().await;
    let _ = tokio::task::spawn_blocking(move || telemetry.shutdown()).await;
    match served {
        Ok(()) if companion_ended.load(Ordering::SeqCst) || refused.load(Ordering::SeqCst) => {
            ExitCode::FAILURE
        }
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!(error = %e, "server error");
            ExitCode::FAILURE
        }
    }
}

/// Until Ctrl-C or SIGTERM, or until the companion ends (then `ended` is set).
async fn companion_or_signal(
    companion: Option<tokio::task::JoinHandle<std::io::Result<()>>>,
    ended: Arc<AtomicBool>,
) {
    match companion {
        Some(task) => tokio::select! {
            () = ls_service::shutdown::signal() => {}
            result = task => {
                ended.store(true, Ordering::SeqCst);
                match result {
                    Ok(Err(e)) => tracing::error!(error = %e, "the companion server failed"),
                    _ => tracing::error!("the companion server stopped"),
                }
            }
        },
        None => ls_service::shutdown::signal().await,
    }
}
