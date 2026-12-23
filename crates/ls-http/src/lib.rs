//! The one way Locksmith builds outbound HTTPS clients: rustls with the aws-lc-rs provider, the OS
//! trust store, TLS 1.2 and 1.3, no redirects, no proxy from the environment. Callers add their own
//! timeouts, pinning and pool options to the returned builder.
//!
//! Key exchange prefers the hybrid post-quantum X25519MLKEM768 group (rustls `prefer-post-quantum`)
//! and falls back to X25519 for servers without it, so traffic recorded today cannot be decrypted
//! later by a quantum computer.

use std::sync::{Arc, OnceLock};

/// The client could not be set up (TLS configuration). Carries nothing else.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuildError;

impl std::fmt::Display for BuildError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("could not build the HTTP client")
    }
}

impl std::error::Error for BuildError {}

/// The shared rustls client configuration. Built once per process (the platform verifier and
/// provider setup are not free) and cloned for each caller; a clone shares the verifier and the
/// session-resumption cache.
pub fn tls_config() -> Result<rustls::ClientConfig, BuildError> {
    static CONFIG: OnceLock<Result<rustls::ClientConfig, BuildError>> = OnceLock::new();
    CONFIG.get_or_init(build_tls_config).clone()
}

fn build_tls_config() -> Result<rustls::ClientConfig, BuildError> {
    use rustls_platform_verifier::BuilderVerifierExt as _;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    Ok(rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| BuildError)?
        .with_platform_verifier()
        .map_err(|_| BuildError)?
        .with_no_client_auth())
}

/// An async client builder that never follows redirects and ignores `HTTP(S)_PROXY`.
pub fn builder() -> Result<reqwest::ClientBuilder, BuildError> {
    Ok(reqwest::Client::builder()
        .tls_backend_preconfigured(tls_config()?)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy())
}

/// As [`builder`], trusting only the certificate authorities in `pem`: for a server with its own, such as the
/// Kubernetes API a pod calls. The OS trust store is not used.
pub fn builder_trusting(pem: &str) -> Result<reqwest::ClientBuilder, BuildError> {
    use rustls::pki_types::pem::PemObject as _;
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls::pki_types::CertificateDer::pem_slice_iter(pem.as_bytes()) {
        roots
            .add(cert.map_err(|_| BuildError)?)
            .map_err(|_| BuildError)?;
    }
    if roots.is_empty() {
        return Err(BuildError);
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| BuildError)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(reqwest::Client::builder()
        .tls_backend_preconfigured(config)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy())
}

/// As [`builder`], for the blocking client.
#[cfg(feature = "blocking")]
pub fn blocking_builder() -> Result<reqwest::blocking::ClientBuilder, BuildError> {
    Ok(reqwest::blocking::Client::builder()
        .tls_backend_preconfigured(tls_config()?)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy())
}

/// The class of a failed request, for a log line. Never log the error itself: its text can hold the whole URL.
pub fn error_type(e: &reqwest::Error) -> &'static str {
    if e.is_timeout() {
        "timeout"
    } else if e.is_connect() {
        "connect"
    } else if e.is_body() || e.is_decode() {
        "body"
    } else if e.is_builder() {
        "request_not_built"
    } else {
        "transport"
    }
}

/// Why [`read_capped`] stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapError {
    /// The body is larger than the cap (by `Content-Length` or by bytes read).
    TooLarge,
    /// The connection failed while reading the body.
    Transport,
}

/// Read a response body of at most `max` bytes. A `Content-Length` above the cap is refused
/// before reading; otherwise the body is read in chunks and refused as soon as it passes the
/// cap, so memory stays bounded for a server that lies about or omits the length. Status
/// checks stay with the caller.
pub async fn read_capped(mut response: reqwest::Response, max: usize) -> Result<Vec<u8>, CapError> {
    if response.content_length().is_some_and(|n| n > max as u64) {
        return Err(CapError::TooLarge);
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| CapError::Transport)? {
        if body.len().saturating_add(chunk.len()) > max {
            return Err(CapError::TooLarge);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// Key exchange offers the hybrid post-quantum group first, with X25519 as the fallback.
    #[test]
    fn prefers_post_quantum_key_exchange() {
        let cfg = tls_config().unwrap();
        let groups: Vec<_> = cfg
            .crypto_provider()
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect();
        assert_eq!(groups.first(), Some(&rustls::NamedGroup::X25519MLKEM768));
        assert!(groups.contains(&rustls::NamedGroup::X25519));
    }

    /// A public test certificate; its key was thrown away.
    const CA: &str = "-----BEGIN CERTIFICATE-----\n\
MIIBejCCASGgAwIBAgIUYTjhwWZdXX3YS1HIx5sYIHIuVnUwCgYIKoZIzj0EAwIw\n\
EjEQMA4GA1UEAwwHdGVzdC1jYTAgFw0yNjEyMjMwNjM0NTJaGA8yMTI2MTEyOTA2\n\
MzQ1MlowEjEQMA4GA1UEAwwHdGVzdC1jYTBZMBMGByqGSM49AgEGCCqGSM49AwEH\n\
A0IABASZfad4c4YrS535dscPLzGYRSGWA8reCHlgjqewONM63MCTH//KMuXad4A2\n\
JpSGzBhICiSSSGgFELajb1QIt62jUzBRMB0GA1UdDgQWBBQWXOm0iWTEmMGZuf8k\n\
exyhUKiaHzAfBgNVHSMEGDAWgBQWXOm0iWTEmMGZuf8kexyhUKiaHzAPBgNVHRMB\n\
Af8EBTADAQH/MAoGCCqGSM49BAMCA0cAMEQCIAn2V3SbFFIqDd6M/1/HRZ6Yc+QV\n\
MPAJ8yZOHR5q7qN9AiAU/gPmIVKFJwQxihqdty9Vp+ALm8SHOeoR6j+pKAXuyQ==\n\
-----END CERTIFICATE-----";

    /// A private authority is used only when there is one: text without a certificate is an error, never a client
    /// that trusts something else.
    #[test]
    fn a_private_authority_must_hold_a_certificate() {
        assert!(builder_trusting(CA).unwrap().build().is_ok());
        for bad in ["", "not a certificate", &CA[..80]] {
            assert!(builder_trusting(bad).is_err());
        }
    }

    /// Built once: every caller gets a clone of the same configuration.
    #[test]
    fn tls_config_is_built_once() {
        let a = tls_config().unwrap();
        let b = tls_config().unwrap();
        assert!(Arc::ptr_eq(a.crypto_provider(), b.crypto_provider()));
    }

    #[tokio::test]
    async fn does_not_follow_redirects() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/a"))
            .respond_with(ResponseTemplate::new(302).insert_header("location", "/b"))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/b"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&server)
            .await;
        let client = builder().unwrap().build().unwrap();
        let resp = client
            .get(format!("{}/a", server.uri()))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 302);
    }

    /// Runs in a child process that has `HTTP_PROXY` set (the workspace forbids `unsafe`, which
    /// `set_var` needs). Ignored so it only runs through the parent test.
    #[tokio::test]
    #[ignore = "child process of ignores_proxy_environment; needs HTTP_PROXY set"]
    async fn proxy_child() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;
        let client = builder().unwrap().build().unwrap();
        let resp = client.get(server.uri()).send().await.unwrap();
        assert_eq!(resp.status().as_u16(), 200);
    }

    #[test]
    fn ignores_proxy_environment() {
        let exe = std::env::current_exe().unwrap();
        let out = std::process::Command::new(exe)
            .args(["--exact", "tests::proxy_child", "--ignored"])
            .env("HTTP_PROXY", "http://127.0.0.1:9")
            .env("http_proxy", "http://127.0.0.1:9")
            .env("ALL_PROXY", "http://127.0.0.1:9")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stdout)
        );
    }

    async fn get(server: &MockServer, body: Vec<u8>) -> reqwest::Response {
        Mock::given(method("GET"))
            .and(path("/body"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(body))
            .mount(server)
            .await;
        builder()
            .unwrap()
            .build()
            .unwrap()
            .get(format!("{}/body", server.uri()))
            .send()
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn capped_read_under_and_exact_cap() {
        let server = MockServer::start().await;
        let resp = get(&server, vec![7; 10]).await;
        assert_eq!(read_capped(resp, 10).await.unwrap(), vec![7; 10]);
        let resp = get(&server, vec![7; 10]).await;
        assert_eq!(read_capped(resp, 100).await.unwrap().len(), 10);
    }

    #[tokio::test]
    async fn capped_read_over_cap_with_content_length() {
        let server = MockServer::start().await;
        let resp = get(&server, vec![7; 11]).await;
        assert!(resp.content_length().is_some());
        assert_eq!(read_capped(resp, 10).await, Err(CapError::TooLarge));
    }

    #[tokio::test]
    async fn capped_read_over_cap_without_content_length() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        // Chunked body, no Content-Length: only the byte count can stop it.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n")
                .await;
            for _ in 0..3 {
                let _ = sock.write_all(b"6\r\nabcdef\r\n").await;
            }
            let _ = sock.write_all(b"0\r\n\r\n").await;
        });
        let resp = builder()
            .unwrap()
            .build()
            .unwrap()
            .get(format!("http://{addr}/"))
            .send()
            .await
            .unwrap();
        assert!(resp.content_length().is_none());
        assert_eq!(read_capped(resp, 10).await, Err(CapError::TooLarge));
    }

    /// A server that reads the request, then answers `reply` and closes (or never answers).
    async fn raw_server(reply: Option<&'static [u8]>) -> String {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let _ = sock.read(&mut [0u8; 1024]).await;
            match reply {
                Some(r) => drop(sock.write_all(r).await),
                None => std::future::pending().await,
            }
        });
        format!("http://{addr}/hook?token=canary-in-url")
    }

    /// The log line of a failed request says what kind of failure it was and nothing of the URL.
    #[tokio::test]
    async fn a_failed_request_is_named_by_its_class() {
        let client = builder()
            .unwrap()
            .timeout(std::time::Duration::from_millis(300))
            .build()
            .unwrap();
        let send = async |url: String| match client.get(url).send().await {
            Ok(r) => error_type(&r.bytes().await.unwrap_err()),
            Err(e) => error_type(&e),
        };
        assert_eq!(send(raw_server(None).await).await, "timeout");
        assert_eq!(send("http://127.0.0.1:1/".into()).await, "connect");
        assert_eq!(send("not a url".into()).await, "request_not_built");
        assert_eq!(send(raw_server(Some(b"")).await).await, "transport");
        let short = b"HTTP/1.1 200 OK\r\ncontent-length: 50\r\n\r\nhalf";
        assert_eq!(send(raw_server(Some(short)).await).await, "body");
    }

    #[tokio::test]
    async fn a_body_cut_off_is_a_failure_not_a_short_answer() {
        let short = b"HTTP/1.1 200 OK\r\ncontent-length: 50\r\n\r\nhalf";
        let url = raw_server(Some(short)).await;
        let client = builder().unwrap().build().unwrap();
        let resp = client.get(url).send().await.unwrap();
        assert_eq!(read_capped(resp, 100).await, Err(CapError::Transport));
    }
}
