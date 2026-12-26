//! The gateway process, as a library: [`run`] is the whole of `locksmith-gateway`'s `main`, and
//! [`prepare`] builds and binds the gateway for a binary that runs it next to other servers
//! (`locksmith serve all`), which owns telemetry and shutdown.

use std::process::ExitCode;
use std::sync::Arc;

use crate::auth::{AgentAuth, HttpJwks, JwksSettings};
use crate::aws_sign::AwsSigner;
use crate::bindings_publish;
use crate::config::{self, Config, UnwrapConfig};
use crate::decrypt::{ControlPlane, Unwrapper};
use crate::org_app::{self, Shared};
use crate::pg::{
    Connector, PgListener, PgListenerOptions, PgRelayUpstream, PgRelays, tls_acceptor,
};
use crate::ssm_env::SsmEnv;
use crate::tenants::{self, TenantSettings, Tenants};
use ls_envelope::{AwsCredentials, AwsKms, BaoToken, OpenBaoTransit, WrapKeyId};
use ls_service::readiness::{Readiness, ReadyFlag};
use ls_service::telemetry;
use secrecy::ExposeSecret;
use tracing_subscriber::EnvFilter;

use std::future::Future;
use std::pin::Pin;

/// OTel `service.name` for the gateway's spans and logs.
pub const SERVICE_NAME: &str = "locksmith-gateway";

/// The gateway could not start. It has already logged why (names only, never a value).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StartFailed;

/// The rmcp log cap applied to any filter (m1-remote-mcp task 3.3).
pub fn env_filter() -> EnvFilter {
    // rmcp logs whole tool results at debug; capped so a short-lived credential never reaches a
    // log line whatever `RUST_LOG` says (m1-remote-mcp task 3.3).
    // The stdout filter: `LOCKSMITH_LOG`, else `RUST_LOG`, else `info`. The same cap applies to
    // every other sink's filter (`Options::cap_filter`).
    crate::mcp_endpoint::cap_rmcp_logs(telemetry::stdout_filter())
}

/// A built gateway with its listener bound, not yet serving.
pub struct Prepared {
    listener: tokio::net::TcpListener,
    router: axum::Router,
    pg_task: Option<tokio::task::JoinHandle<()>>,
    // The fixed-org app owns background work; it lives as long as the gateway serves.
    _fixed_app: Option<org_app::OrgApp>,
}

impl Prepared {
    /// Where the gateway listens.
    pub fn local_addr(&self) -> std::io::Result<std::net::SocketAddr> {
        self.listener.local_addr()
    }

    /// Serve until `shutdown` resolves (or the listener fails).
    pub async fn serve(
        self,
        shutdown: impl Future<Output = ()> + Send + 'static,
    ) -> std::io::Result<()> {
        // Every request notes its caller's address and User-Agent for the Agents page (shown to
        // admins only); the socket address is what tells a proxied request from a direct one.
        // The server span of each request, continuing the caller's W3C trace (`smith` and the SDKs
        // send `traceparent`), outermost so everything below runs inside it.
        let router = self
            .router
            .layer(axum::middleware::from_fn(crate::client_meta::capture))
            .layer(axum::middleware::from_fn(telemetry::trace_requests));
        let served = axum::serve(
            self.listener,
            router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .with_graceful_shutdown(shutdown)
        .await;
        if let Some(t) = self.pg_task {
            t.abort();
        }
        drop(self._fixed_app);
        served
    }

    /// [`Prepared::serve`] with no shutdown signal of its own, boxed: for a binary that runs the
    /// gateway as a companion of another server and drops it at its own shutdown.
    pub fn into_companion(self) -> Pin<Box<dyn Future<Output = std::io::Result<()>> + Send>> {
        Box::pin(self.serve(std::future::pending()))
    }
}

/// Read the gateway's settings from `lookup` (and files it names), with no SSM step.
pub fn config_from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Config, StartFailed> {
    Config::from_lookup(lookup, |path| std::fs::read_to_string(path).ok()).map_err(|e| {
        tracing::error!(error = %e, "invalid gateway configuration");
        StartFailed
    })
}

/// What a private build adds to the gateway. The default adds nothing.
#[derive(Clone, Default)]
pub struct Extensions {
    /// Credentials made when they are used ([`crate::credential`]).
    pub credentials: Option<Arc<dyn crate::credential::CredentialSources>>,
    /// Internal routes of the build's own, next to the gateway's (`/internal/v1/...`). Each admits a call itself, with
    /// [`ControlPlane::admit_internal`].
    pub routes: Option<Arc<dyn Fn(RouteParts) -> axum::Router + Send + Sync>>,
}

/// What a private build's routes work with.
pub struct RouteParts {
    pub control_plane: Arc<ControlPlane>,
    pub unwrapper: Arc<dyn Unwrapper>,
    /// A fixed-org gateway serves only its own org; the shared gateway serves every org.
    pub fixed_org: Option<uuid::Uuid>,
    pub internal_hosts: Arc<crate::internal_hosts::InternalHosts>,
    /// How this gateway assumes a customer's AWS role ([`crate::aws_role::assume`]).
    pub aws_trust: crate::aws_role::AwsTrust,
}

/// Build the gateway from its configuration and bind its listener. Telemetry must already be up.
pub async fn prepare(config: Config) -> Result<Prepared, StartFailed> {
    prepare_with(config, Extensions::default()).await
}

/// As [`prepare`], with a private build's [`Extensions`].
pub async fn prepare_with(
    mut config: Config,
    extensions: Extensions,
) -> Result<Prepared, StartFailed> {
    let rate_limits = config.rate_limits;
    // The gateway has no database (AR-3): material, grants, audit and sessions all go through the
    // control plane's internal API. It is ready while it serves.
    let readiness: Arc<dyn Readiness> = Arc::new(ReadyFlag::new(true));

    // Decrypt path (S3 design decision 3): only the gateway's KMS credentials may decrypt.
    // Unwrap accepts any version of the configured key name, so the version here is only nominal.
    let unwrapper: Arc<dyn Unwrapper> = match &config.unwrap {
        UnwrapConfig::OpenBao(openbao) => {
            let Ok(key) = WrapKeyId::new(&openbao.key, 1) else {
                tracing::error!(
                    "environment variable {} has an invalid value",
                    config::ENV_OPENBAO_KEY
                );
                return Err(StartFailed);
            };
            let token = BaoToken::new(openbao.token.expose_secret().to_owned());
            let Ok(transit) = OpenBaoTransit::new(&openbao.addr, key, token) else {
                tracing::error!(
                    "OpenBao client could not be configured ({})",
                    config::ENV_OPENBAO_ADDR
                );
                return Err(StartFailed);
            };
            Arc::new(transit)
        }
        // AWS KMS with the role's credentials from the environment (a Lambda function's role,
        // which needs only `kms:Decrypt` on this key).
        UnwrapConfig::AwsKms(kms) => {
            let Ok(key) = WrapKeyId::new(&kms.key, 1) else {
                tracing::error!(
                    "environment variable {} has an invalid value",
                    config::ENV_AWS_KMS_KEY_NAME
                );
                return Err(StartFailed);
            };
            let built = AwsCredentials::from_env()
                .and_then(|creds| AwsKms::new(&kms.region, &kms.key_arn, key, creds));
            let Ok(aws_kms) = built else {
                tracing::error!(
                    "AWS KMS client could not be configured ({}, AWS credentials)",
                    config::ENV_AWS_KMS_KEY_ARN
                );
                return Err(StartFailed);
            };
            Arc::new(aws_kms)
        }
        // The local key of a self-hosted install (decision SH-1, containment).
        UnwrapConfig::Local(kek) => {
            match ls_envelope::LocalKeyWrapper::from_base64(kek.expose_secret()) {
                Ok(local) => {
                    tracing::info!("data keys are unwrapped with the local key (containment)");
                    Arc::new(local)
                }
                Err(_) => {
                    tracing::error!(
                        "environment variable {} has an invalid value",
                        config::ENV_LOCAL_KEK
                    );
                    return Err(StartFailed);
                }
            }
        }
    };
    // Smith MCP's round state is sealed with a key every instance derives alike: the configured state key, else the
    // local key of a self-hosted install, else the service token every instance already shares.
    let elicitation = {
        use secrecy::ExposeSecret as _;
        let sealer = match (&config.mcp_state_key, &config.unwrap) {
            (Some(key), _) => crate::mcp_upstream::elicit::Sealer::new(key.expose()),
            (None, UnwrapConfig::Local(kek)) => {
                crate::mcp_upstream::elicit::Sealer::new(kek.expose_secret().as_bytes())
            }
            (None, _) => crate::mcp_upstream::elicit::Sealer::new(
                config.service_token.expose_secret().as_bytes(),
            ),
        };
        Arc::new(crate::mcp_upstream::elicit::Elicitation::new(
            sealer,
            config.console_url.clone(),
        ))
    };
    // Agent tokens (S4 task 2.1): verified through the control plane's JWKS, cached by kid.
    let Ok(mut jwks) = HttpJwks::new(&config.control_plane_url) else {
        tracing::error!("JWKS client could not be configured");
        return Err(StartFailed);
    };
    // The shared gateway names the org per org app (`ControlPlane::for_org`); nil until then.
    let default_org = config
        .bindings
        .as_ref()
        .map_or(uuid::Uuid::nil(), |b| b.org_id);
    let Ok(control_plane) = ControlPlane::new(
        config.control_plane_url.clone(),
        default_org,
        config.service_token,
    ) else {
        tracing::error!("control-plane client could not be configured");
        return Err(StartFailed);
    };
    let mut control_plane = control_plane.accepting(config.service_tokens_also_accepted);
    // Behind an AWS_IAM endpoint (a Lambda function URL), every control-plane call is signed.
    if let Some(service) = &config.control_plane_sigv4 {
        let signer = match AwsSigner::from_env(service) {
            Ok(s) => Arc::new(s),
            Err(e) => {
                tracing::error!(error = %e, "control-plane SigV4 could not be configured ({})", config::ENV_CONTROL_PLANE_SIGV4);
                return Err(StartFailed);
            }
        };
        jwks = jwks.with_sigv4(signer.clone());
        // Such an API runs only while it is called, and so may its database.
        control_plane = match control_plane.with_sigv4(signer).waiting_for_wake() {
            Ok(c) => c,
            Err(_) => {
                tracing::error!("control-plane client could not be configured");
                return Err(StartFailed);
            }
        };
    }
    let control_plane = Arc::new(control_plane);
    if config.aws_sts_endpoint.is_some() {
        tracing::warn!(
            "{} is set: AWS credentials are requested from a non-AWS STS endpoint (local use only)",
            config::ENV_AWS_STS_ENDPOINT
        );
    }
    let oauth_http = match crate::sync_run::client(
        false,
        Arc::new(crate::internal_hosts::InternalHosts::default()),
        Arc::new(std::sync::atomic::AtomicBool::new(false)),
    ) {
        Ok(c) => c,
        Err(_) => {
            tracing::error!("oauth token client could not be built");
            return Err(StartFailed);
        }
    };
    // One trust for syncs and agents, so the gateway's own account is read once.
    let aws_trust = crate::aws_role::AwsTrust {
        sts_endpoint: config.aws_sts_endpoint.clone(),
        ..Default::default()
    };
    let jwks: Arc<dyn crate::auth::JwksSource> = Arc::new(jwks);
    let pg_connector = Arc::new(pg_connector()?);
    let shared = Shared {
        pg_connector,
        oauth_http: oauth_http.clone(),
        mcp_apps: config.oauth_apps.mcp.clone(),
        control_plane: control_plane.clone(),
        jwks: jwks.clone(),
        unwrapper,
        readiness: readiness.clone(),
        mcp_allowed_hosts: config.mcp_allowed_hosts.clone(),
        mcp_stateless: config.mcp_stateless,
        mcp_oauth: config.mcp_oauth.clone(),
        elicitation,
        aws: crate::aws::AwsOptions {
            sts_endpoint: config.aws_sts_endpoint.clone(),
            identity: Some(crate::aws::Identity {
                trust: aws_trust.clone(),
                http: oauth_http.clone(),
            }),
            ..Default::default()
        },
        gcp: config.issuer.clone().map(|issuer| {
            crate::gcp_calls::GcpAccess::new(issuer, oauth_http.clone(), Default::default())
        }),
        upkeep: config.upkeep,
        // GW-2: the shared gateway pins a granted secret with no binding on its first relay.
        first_use_pins: config.bindings.is_none(),
        internal_hosts: Arc::new(config.internal_hosts.clone()),
        short_lived_backend: match &config.short_lived_store {
            None => None,
            Some(settings) => match crate::short_lived_redis::RedisTokens::new(settings) {
                Ok(b) => {
                    tracing::info!(
                        store = %settings.host(),
                        "short-lived credentials are kept in the shared store ({})",
                        crate::short_lived_redis::ENV_URL
                    );
                    Some(Arc::new(b) as Arc<dyn crate::short_lived::TokenBackend>)
                }
                Err(e) => {
                    tracing::error!(error = %e, "short-lived credential store could not be configured");
                    return Err(StartFailed);
                }
            },
        },
        credentials: extensions.credentials,
    };
    if !shared.internal_hosts.is_empty() {
        tracing::info!(
            internal_hosts = %shared.internal_hosts.describe(),
            "internal hosts are set ({}): saved bindings may reach them",
            config::ENV_INTERNAL_HOSTS
        );
    }

    // Share links for saved secrets: the control plane asks this gateway to seal a version's data key to a link.
    let rewrap = crate::share_rewrap::router(crate::share_rewrap::RewrapState {
        control_plane: control_plane.clone(),
        unwrapper: shared.unwrapper.clone(),
        fixed_org: config.bindings.as_ref().map(|b| b.org_id),
    });
    // Kubernetes clusters that pull their secrets: the same, for every version a cluster has no data key for.
    let cluster_rewrap = crate::cluster_rewrap::router(crate::cluster_rewrap::ClusterRewrapState {
        control_plane: control_plane.clone(),
        unwrapper: shared.unwrapper.clone(),
        fixed_org: config.bindings.as_ref().map(|b| b.org_id),
    });
    // Service accounts: the control plane asks this gateway to seal the secrets a CI job reads to that job.
    let read_rewrap = crate::read_rewrap::router(crate::read_rewrap::ReadRewrapState {
        control_plane: control_plane.clone(),
        unwrapper: shared.unwrapper.clone(),
        tokens: Arc::new(AgentAuth::any_org(jwks.clone(), JwksSettings::default())),
        fixed_org: config.bindings.as_ref().map(|b| b.org_id),
    });
    // Restore this version: the control plane asks this gateway to re-seal an older value as the newest version.
    let restores = crate::version_restore::router(crate::version_restore::RestoreState {
        control_plane: control_plane.clone(),
        unwrapper: shared.unwrapper.clone(),
        fixed_org: config.bindings.as_ref().map(|b| b.org_id),
    });
    // Secret scanning: the control plane asks this gateway which stored secret a found key is.
    let scan_match = crate::scan_match::router(crate::scan_match::MatchState {
        control_plane: control_plane.clone(),
        unwrapper: shared.unwrapper.clone(),
        fixed_org: config.bindings.as_ref().map(|b| b.org_id),
    });
    // Certificate authorities: the control plane asks this gateway to sign a certificate or a revocation list.
    let pki = crate::pki_sign::router(crate::pki_sign::PkiState {
        control_plane: control_plane.clone(),
        unwrapper: shared.unwrapper.clone(),
        fixed_org: config.bindings.as_ref().map(|b| b.org_id),
    });
    // Signing in to another system with OAuth: the popup's start and callback, and refresh on use in syncs and checks.
    let oauth_apps = Arc::new(std::mem::take(&mut config.oauth_apps));
    let github_setup = Arc::new(std::mem::replace(
        &mut config.github_setup,
        crate::github_app_setup::Setup::new(None, false),
    ));
    if !oauth_apps.is_empty() {
        tracing::info!(providers = %oauth_apps.ids().join(","), "oauth apps for connections are set");
    }
    let oauth = crate::oauth_broker::router(crate::oauth_broker::BrokerState {
        control_plane: control_plane.clone(),
        unwrapper: shared.unwrapper.clone(),
        apps: oauth_apps.clone(),
        public_url: config.public_url.clone(),
        console_url: config.console_url.clone(),
        fixed_org: config.bindings.as_ref().map(|b| b.org_id),
        manifests: Arc::new(ls_providers::registry::find),
        http: oauth_http.clone(),
        local_test_provider: false,
    });
    // Making a self-hosted install's own GitHub App (the manifest flow).
    let github_app_setup = crate::github_app_setup::router(crate::github_app_setup::SetupState {
        control_plane: control_plane.clone(),
        apps: oauth_apps.clone(),
        setup: github_setup,
        public_url: config.public_url.clone(),
        console_url: config.console_url.clone(),
        http: oauth_http.clone(),
    });
    // Syncs to other systems: the control plane asks this gateway to run one (it reads the sync back from there).
    let syncs = crate::sync_run::router(
        crate::sync_run::SyncState::new(
            control_plane.clone(),
            shared.unwrapper.clone(),
            config.bindings.as_ref().map(|b| b.org_id),
        )
        .with_internal_hosts(shared.internal_hosts.clone())
        .with_oauth_apps(oauth_apps.clone())
        .with_aws_trust(aws_trust.clone())
        .with_gcp_access(shared.gcp.clone()),
    );
    // Deliveries: the control plane asks this gateway to send a body to a saved destination with its credential.
    let deliveries = crate::delivery::router(crate::delivery::DeliveryState {
        control_plane: control_plane.clone(),
        unwrapper: shared.unwrapper.clone(),
        fixed_org: config.bindings.as_ref().map(|b| b.org_id),
        internal_hosts: shared.internal_hosts.clone(),
        local_test_destination: false,
    });
    // Connect means verified: the control plane asks this gateway to reach an MCP server before it saves it.
    let mcp_checks = crate::mcp_check::router(crate::mcp_check::CheckState {
        oauth_http,
        mcp_apps: shared.mcp_apps.clone(),
        control_plane: control_plane.clone(),
        unwrapper: shared.unwrapper.clone(),
        resolver: Arc::new(crate::egress::SystemResolver),
        internal_hosts: shared.internal_hosts.clone(),
        fixed_org: config.bindings.as_ref().map(|b| b.org_id),
        local_test_upstream: false,
    });
    // A saved database's user: the control plane asks this gateway to sign in and say what it may do.
    let database_checks = match crate::pg::PgClients::new(shared.internal_hosts.clone()) {
        Ok(databases) => {
            crate::pg::account_check::router(crate::pg::account_check::AccountCheckState {
                control_plane: control_plane.clone(),
                unwrapper: shared.unwrapper.clone(),
                databases: Arc::new(databases),
                fixed_org: config.bindings.as_ref().map(|b| b.org_id),
                local_test_database: false,
            })
        }
        Err(e) => {
            tracing::error!(error = %e, "no TLS settings for database connections");
            return Err(StartFailed);
        }
    };
    // Smith MCP's directory: this gateway reads the public MCP Registry for the control plane.
    let mcp_registry = url::Url::parse(crate::mcp_registry::REGISTRY_URL)
        .ok()
        .and_then(|base| {
            crate::mcp_registry::RegistryState::new(
                control_plane.clone(),
                config.bindings.as_ref().map(|b| b.org_id),
                base,
            )
            .ok()
        })
        .map_or_else(axum::Router::new, crate::mcp_registry::router);
    // The files Google Cloud reads to check the identity tokens this gateway signs.
    let issuer = config
        .issuer
        .clone()
        .map_or_else(axum::Router::new, crate::workload_issuer::router);
    let added = extensions.routes.map_or_else(axum::Router::new, |routes| {
        routes(RouteParts {
            control_plane: control_plane.clone(),
            unwrapper: shared.unwrapper.clone(),
            fixed_org: config.bindings.as_ref().map(|b| b.org_id),
            internal_hosts: shared.internal_hosts.clone(),
            aws_trust,
        })
    });
    let mut pg_task = None;
    let mut _fixed_app = None;
    let (router, binding_count) = match config.bindings {
        // The shared gateway (GW-1): every org, each request in the org of its agent token.
        None => {
            let verifier = Arc::new(AgentAuth::any_org(jwks, JwksSettings::default()));
            verifier.refresh().await;
            let tenants = Arc::new(
                Tenants::new(shared, verifier, control_plane, TenantSettings::default()).await,
            );
            if let Some(pg) = &config.pg_listen {
                pg_task = Some(start_pg(pg, tenants.clone()).await?);
            }
            (tenants::router(tenants), 0)
        }
        // One org and its bindings from the settings (self-hosted, on-premise).
        Some(bindings) => {
            let binding_count = bindings.bindings.len();
            // Task 6.2: the non-secret inventory goes to the control plane in the background;
            // a failure only logs and never blocks the relay.
            bindings_publish::spawn_publish(control_plane, bindings_publish::summaries(&bindings));
            let app = org_app::build(bindings, &shared).await;
            if let Some(pg) = &config.pg_listen {
                pg_task = Some(start_pg(pg, app.relay.clone()).await?);
            }
            let router = app.router.clone();
            _fixed_app = Some(app);
            (router, binding_count)
        }
    };
    let listener = match tokio::net::TcpListener::bind(config.bind).await {
        Ok(l) => l,
        Err(e) => {
            tracing::error!(error = %e, "failed to bind listen address ({})", config::ENV_BIND);
            return Err(StartFailed);
        }
    };
    tracing::info!(addr = %config.bind, bindings = binding_count, "locksmith-gateway listening");
    Ok(Prepared {
        listener,
        router: crate::rate_limit::layer(
            router
                .merge(rewrap)
                .merge(cluster_rewrap)
                .merge(read_rewrap)
                .merge(restores)
                .merge(scan_match)
                .merge(pki)
                .merge(syncs)
                .merge(deliveries)
                .merge(mcp_checks)
                .merge(database_checks)
                .merge(mcp_registry)
                .merge(oauth)
                .merge(github_app_setup)
                .merge(issuer)
                .merge(added),
            rate_limits,
        ),
        pg_task,
        _fixed_app,
    })
}

/// The whole `locksmith-gateway` process: settings (SSM, then the environment), telemetry, the
/// gateway, and a graceful shutdown on Ctrl-C or SIGTERM.
pub async fn run() -> ExitCode {
    run_with(Extensions::default()).await
}

/// As [`run`], with a private build's [`Extensions`].
pub async fn run_with(extensions: Extensions) -> ExitCode {
    // Settings that live in SSM (Lambda): read once, before the configuration loads.
    let ssm = match SsmEnv::load_from_env().await {
        Ok(v) => v,
        Err(e) => {
            tracing_subscriber::fmt()
                .with_env_filter(env_filter())
                .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stdout()))
                .init();
            tracing::error!(error = %e, "settings could not be read from SSM");
            return ExitCode::FAILURE;
        }
    };
    run_with_lookup_and(
        move |k| ssm.get(k).or_else(|| std::env::var(k).ok()),
        extensions,
    )
    .await
}

/// As [`run`], with every setting answered by `lookup` (no SSM step): the self-hosted
/// `locksmith serve gateway`, whose keys are made on first start.
pub async fn run_with_lookup(lookup: impl Fn(&str) -> Option<String>) -> ExitCode {
    run_with_lookup_and(lookup, Extensions::default()).await
}

/// As [`run_with_lookup`], with a private build's [`Extensions`].
pub async fn run_with_lookup_and(
    lookup: impl Fn(&str) -> Option<String>,
    extensions: Extensions,
) -> ExitCode {
    let config = match Config::from_lookup(lookup, |path| std::fs::read_to_string(path).ok()) {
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
        &telemetry::Options {
            service_name: SERVICE_NAME,
            cap_filter: crate::mcp_endpoint::cap_rmcp_logs,
            ..telemetry::Options::default()
        },
    ) {
        Ok(t) => t,
        Err(_) => return ExitCode::FAILURE,
    };
    let served = match prepare_with(config, extensions).await {
        Ok(p) => p.serve(ls_service::shutdown::signal()).await,
        Err(StartFailed) => {
            let _ = tokio::task::spawn_blocking(move || telemetry.shutdown()).await;
            return ExitCode::FAILURE;
        }
    };
    let _ = tokio::task::spawn_blocking(move || telemetry.shutdown()).await;
    match served {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!(error = %e, "server error");
            ExitCode::FAILURE
        }
    }
}

/// Connects to the databases of agents' sessions and queries.
fn pg_connector() -> Result<Connector, StartFailed> {
    ls_http::tls_config()
        .ok()
        .and_then(|c| Connector::new(c).ok())
        .ok_or_else(|| {
            tracing::error!("pg upstream TLS client setup failed");
            StartFailed
        })
}

/// Postgres listener (D3). TLS is required, so it does not start without a
/// certificate and key.
async fn start_pg(
    pg: &config::PgListenConfig,
    relays: impl Into<PgRelays>,
) -> Result<tokio::task::JoinHandle<()>, StartFailed> {
    let cert = std::fs::read(&pg.cert_path).ok();
    let key = std::fs::read(&pg.key_path)
        .ok()
        .map(zeroize::Zeroizing::new);
    let (Some(cert), Some(key)) = (cert, key) else {
        tracing::error!(
            "pg listener TLS files could not be read ({}, {})",
            config::ENV_PG_TLS_CERT,
            config::ENV_PG_TLS_KEY
        );
        return Err(StartFailed);
    };
    let tls = match tls_acceptor(&cert, &key) {
        Ok(t) => t,
        Err(e) => {
            tracing::error!(error = %e, "pg listener TLS setup failed");
            return Err(StartFailed);
        }
    };
    drop(key);
    let listener = match tokio::net::TcpListener::bind(pg.addr).await {
        Ok(l) => l,
        Err(e) => {
            tracing::error!(error = %e, "failed to bind pg listen address ({})", config::ENV_PG_LISTEN);
            return Err(StartFailed);
        }
    };
    let upstream = Arc::new(PgRelayUpstream::new(pg_connector()?));
    let pg_listener = Arc::new(
        PgListener::new(relays, tls, upstream.clone(), PgListenerOptions::default())
            .with_cancel_map(upstream.cancel_map()),
    );
    tracing::info!(addr = %pg.addr, "pg listener started");
    Ok(tokio::spawn(async move {
        if let Err(e) = pg_listener.serve(listener).await {
            tracing::error!(error = %e, "pg listener stopped");
        }
    }))
}
