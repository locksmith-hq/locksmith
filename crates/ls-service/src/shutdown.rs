//! The stop signal every server waits on: Ctrl-C (SIGINT) or SIGTERM, the signal Docker and Kubernetes send
//! on stop. A server that waits only for Ctrl-C is killed after the grace period, cutting relays in flight and
//! dropping unflushed telemetry.

/// Resolves on the first of SIGINT (Ctrl-C) or, on Unix, SIGTERM. If a handler cannot be installed, that
/// signal is left out and the other one still ends the wait.
pub async fn signal() {
    let interrupt = async {
        if tokio::signal::ctrl_c().await.is_err() {
            std::future::pending::<()>().await;
        }
    };
    #[cfg(unix)]
    let terminate = async {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = interrupt => tracing::info!(signal = "SIGINT", "shutdown signal received"),
        () = terminate => tracing::info!(signal = "SIGTERM", "shutdown signal received"),
    }
}

#[cfg(all(test, unix))]
mod tests {
    #[tokio::test]
    async fn sigterm_ends_the_wait() {
        let waiting = tokio::spawn(super::signal());
        // Let the handler install before the signal is sent.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        // SAFETY: sends SIGTERM to this test process, whose handler is now installed by `signal()`.
        let pid = std::process::id();
        let status = std::process::Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .status();
        assert!(status.expect("kill runs").success());
        tokio::time::timeout(std::time::Duration::from_secs(5), waiting)
            .await
            .expect("SIGTERM ends the wait")
            .expect("task");
    }
}
