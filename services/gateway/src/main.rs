use std::process::ExitCode;
use std::sync::Arc;

use ls_envelope::{AwsCredentials, AwsKms, BaoToken, OpenBaoTransit, WrapKeyId};
use ls_gateway::auth::{AgentAuth, HttpJwks, JwksSettings};
use ls_gateway::aws_sign::AwsSigner;
use ls_gateway::bindings_publish;
use ls_gateway::config::{self, Config, UnwrapConfig};
use ls_gateway::decrypt::{ControlPlane, Unwrapper};
use ls_gateway::org_app::{self, Shared};
use ls_gateway::pg::{Connector, PgListener, PgListenerOptions, PgRelayUpstream, tls_acceptor};
use ls_gateway::relay::Relay;
use ls_gateway::ssm_env::SsmEnv;
use ls_gateway::tenants::{self, TenantSettings, Tenants};
use ls_service::readiness::{Readiness, ReadyFlag};
use ls_service::telemetry;
use secrecy::ExposeSecret;
use tracing_subscriber::EnvFilter;

/// OTel `service.name` for the gateway's spans and logs.
const SERVICE_NAME: &str = "locksmith-gateway";

fn env_filter() -> EnvFilter {
    // rmcp logs whole tool results at debug; capped so a short-lived credential never reaches a
    // log line whatever `RUST_LOG` says (m1-remote-mcp task 3.3).
    ls_gateway::mcp_endpoint::cap_rmcp_logs(
        EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
    )
}

#[tokio::main]
async fn main() -> ExitCode {
    // Settings that live in SSM (Lambda): read once, before the configuration loads.
    let ssm = match SsmEnv::load_from_env().await {
        Ok(v) => v,
        Err(e) => {
            tracing_subscriber::fmt()
                .with_env_filter(env_filter())
                .init();
            tracing::error!(error = %e, "settings could not be read from SSM");
            return ExitCode::FAILURE;
        }
    };
    let config = match Config::from_lookup(
        |k| ssm.get(k).or_else(|| std::env::var(k).ok()),
        |path| std::fs::read_to_string(path).ok(),
    ) {
        Ok(c) => c,
        Err(e) => {
            tracing_subscriber::fmt()
                .with_env_filter(env_filter())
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
            ..telemetry::Options::default()
        },
    ) {
        Ok(t) => t,
        Err(_) => return ExitCode::FAILURE,
    };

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
                return ExitCode::FAILURE;
            };
            let token = BaoToken::new(openbao.token.expose_secret().to_owned());
            let Ok(transit) = OpenBaoTransit::new(&openbao.addr, key, token) else {
                tracing::error!(
                    "OpenBao client could not be configured ({})",
                    config::ENV_OPENBAO_ADDR
                );
                return ExitCode::FAILURE;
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
                return ExitCode::FAILURE;
            };
            let built = AwsCredentials::from_env()
                .and_then(|creds| AwsKms::new(&kms.region, &kms.key_arn, key, creds));
            let Ok(aws_kms) = built else {
                tracing::error!(
                    "AWS KMS client could not be configured ({}, AWS credentials)",
                    config::ENV_AWS_KMS_KEY_ARN
                );
                return ExitCode::FAILURE;
            };
            Arc::new(aws_kms)
        }
    };
    // Agent tokens (S4 task 2.1): verified through the control plane's JWKS, cached by kid.
    let Ok(mut jwks) = HttpJwks::new(&config.control_plane_url) else {
        tracing::error!("JWKS client could not be configured");
        return ExitCode::FAILURE;
    };
    // The shared gateway names the org per org app (`ControlPlane::for_org`); nil until then.
    let default_org = config
        .bindings
        .as_ref()
        .map_or(uuid::Uuid::nil(), |b| b.org_id);
    let Ok(mut control_plane) = ControlPlane::new(
        config.control_plane_url.clone(),
        default_org,
        config.service_token,
    ) else {
        tracing::error!("control-plane client could not be configured");
        return ExitCode::FAILURE;
    };
    // Behind an AWS_IAM endpoint (a Lambda function URL), every control-plane call is signed.
    if let Some(service) = &config.control_plane_sigv4 {
        let signer = match AwsSigner::from_env(service) {
            Ok(s) => Arc::new(s),
            Err(e) => {
                tracing::error!(error = %e, "control-plane SigV4 could not be configured ({})", config::ENV_CONTROL_PLANE_SIGV4);
                return ExitCode::FAILURE;
            }
        };
        jwks = jwks.with_sigv4(signer.clone());
        control_plane = control_plane.with_sigv4(signer);
    }
    let control_plane = Arc::new(control_plane);
    if config.aws_sts_endpoint.is_some() {
        tracing::warn!(
            "{} is set: AWS credentials are requested from a non-AWS STS endpoint (local use only)",
            config::ENV_AWS_STS_ENDPOINT
        );
    }
    let jwks: Arc<dyn ls_gateway::auth::JwksSource> = Arc::new(jwks);
    let shared = Shared {
        control_plane: control_plane.clone(),
        jwks: jwks.clone(),
        unwrapper,
        readiness: readiness.clone(),
        mcp_allowed_hosts: config.mcp_allowed_hosts.clone(),
        mcp_stateless: config.mcp_stateless,
        mcp_oauth: config.mcp_oauth.clone(),
        aws: ls_gateway::aws::AwsOptions {
            sts_endpoint: config.aws_sts_endpoint.clone(),
        },
        upkeep: config.upkeep,
        // GW-2: the shared gateway pins a granted secret with no binding on its first relay.
        first_use_pins: config.bindings.is_none(),
    };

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
                match start_pg(pg, app.relay.clone()).await {
                    Ok(task) => pg_task = Some(task),
                    Err(code) => return code,
                }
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
            return ExitCode::FAILURE;
        }
    };
    tracing::info!(addr = %config.bind, bindings = binding_count, "locksmith-gateway listening");

    let served = axum::serve(listener, router)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await;
    if let Some(t) = pg_task {
        t.abort();
    }
    let _ = tokio::task::spawn_blocking(move || telemetry.shutdown()).await;
    match served {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!(error = %e, "server error");
            ExitCode::FAILURE
        }
    }
}

/// Postgres listener (D3), fixed-org only. TLS is required, so it does not start without a
/// certificate and key.
async fn start_pg(
    pg: &config::PgListenConfig,
    relay: Arc<Relay>,
) -> Result<tokio::task::JoinHandle<()>, ExitCode> {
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
        return Err(ExitCode::FAILURE);
    };
    let tls = match tls_acceptor(&cert, &key) {
        Ok(t) => t,
        Err(e) => {
            tracing::error!(error = %e, "pg listener TLS setup failed");
            return Err(ExitCode::FAILURE);
        }
    };
    drop(key);
    let listener = match tokio::net::TcpListener::bind(pg.addr).await {
        Ok(l) => l,
        Err(e) => {
            tracing::error!(error = %e, "failed to bind pg listen address ({})", config::ENV_PG_LISTEN);
            return Err(ExitCode::FAILURE);
        }
    };
    let Some(connector) = ls_http::tls_config()
        .ok()
        .and_then(|c| Connector::new(c).ok())
    else {
        tracing::error!("pg upstream TLS client setup failed");
        return Err(ExitCode::FAILURE);
    };
    let upstream = Arc::new(PgRelayUpstream::new(connector));
    let pg_listener = Arc::new(
        PgListener::new(
            relay.clone(),
            tls,
            upstream.clone(),
            PgListenerOptions::default(),
        )
        .with_cancel_map(upstream.cancel_map()),
    );
    tracing::info!(addr = %pg.addr, bindings = relay.bindings().pg.len(), "pg listener started");
    Ok(tokio::spawn(async move {
        if let Err(e) = pg_listener.serve(listener).await {
            tracing::error!(error = %e, "pg listener stopped");
        }
    }))
}
