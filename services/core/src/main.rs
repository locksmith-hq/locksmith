use std::process::ExitCode;

use ls_core_service::config::Config;
use ls_core_service::{server, telemetry};
use tracing_subscriber::EnvFilter;

/// The stdout filter: `LOCKSMITH_LOG`, else `RUST_LOG`, else `info`.
fn env_filter() -> EnvFilter {
    telemetry::stdout_filter()
}

#[tokio::main]
async fn main() -> ExitCode {
    let config = match Config::from_env() {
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
    let options = telemetry::Options {
        service_name: "locksmith-core",
        ..telemetry::Options::default()
    };
    let telemetry = match telemetry::init(
        config.otlp_endpoint.as_deref(),
        env_filter(),
        std::io::stdout,
        &options,
    ) {
        Ok(t) => t,
        Err(_) => return ExitCode::FAILURE,
    };
    let bind = config.bind;
    let state = match server::state(config) {
        Ok(s) => s,
        Err(e) => {
            match e.reason() {
                Some(reason) => tracing::error!(reason, "{e}"),
                None => tracing::error!("{e}"),
            }
            return ExitCode::FAILURE;
        }
    };
    let listener = match tokio::net::TcpListener::bind(bind).await {
        Ok(l) => l,
        Err(e) => {
            tracing::error!(error = %e, "cannot bind");
            return ExitCode::FAILURE;
        }
    };
    tracing::info!(%bind, "core service listening");
    let served = server::serve(listener, state).await;
    // Flush what is queued (blocking, bounded by the export timeout).
    let _ = tokio::task::spawn_blocking(move || telemetry.shutdown()).await;
    if served.is_err() {
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
