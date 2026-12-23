//! `locksmith kubernetes-operator`: runs in a Kubernetes cluster and keeps one Kubernetes Secret equal to one
//! Locksmith environment (plan easier-integrations.md, slice S8).
//!
//! It asks Locksmith for the environment's secrets every minute (`POST /v1/kubernetes-clusters/pull`), opens them
//! here with the cluster's token, and writes them with a server-side apply. Nothing reaches into the cluster, and
//! Locksmith never holds what opens the values: the token was made in the browser and shown once.
//!
//! - It writes only whole answers. When Locksmith cannot be reached, or the cluster was removed there, the Kubernetes
//!   Secret stays as it is, so running workloads keep what they have.
//! - A secret whose name Kubernetes cannot hold is left out and counted in the log.
//! - It needs `get` and `patch` on that one Kubernetes Secret, which the Helm chart makes empty.
//!
//! No secret name, value or token is ever logged.

use std::process::ExitCode;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD};
use ls_envelope::{SecretBytes, SecretKey32, ShareBinding, open_share};
use secrecy::{ExposeSecret as _, SecretString};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

pub const ENV_URL: &str = "LOCKSMITH_CLUSTER_URL";
pub const ENV_TOKEN: &str = "LOCKSMITH_CLUSTER_TOKEN";
pub const ENV_SECRET: &str = "LOCKSMITH_KUBERNETES_SECRET";
pub const ENV_INTERVAL: &str = "LOCKSMITH_KUBERNETES_INTERVAL";

/// What a cluster's token starts with; the rest is the 32-byte cluster key in base64url.
pub const TOKEN_PREFIX: &str = "lskc_";
/// The label hashed with the key into the lookup, the same as for a share link (`packages/seal`).
const LOOKUP_LABEL: &[u8] = b"locksmith-share-lookup-v1";
/// Where Kubernetes puts a pod's own credentials.
const SERVICE_ACCOUNT: &str = "/var/run/secrets/kubernetes.io/serviceaccount";
const DEFAULT_INTERVAL: Duration = Duration::from_secs(60);
const MIN_INTERVAL: u64 = 10;
/// Kubernetes refuses a Secret whose values are over 1 MiB together.
const MAX_SECRET_BYTES: usize = 1024 * 1024;
const MAX_ANSWER_BYTES: usize = 16 * 1024 * 1024;
const TIMEOUT: Duration = Duration::from_secs(60);
/// Asks Kubernetes for an object's metadata only, so a Secret's values are never read back.
const METADATA_ONLY: &str = "application/json;as=PartialObjectMetadata;g=meta.k8s.io;v=v1";

/// Why a round wrote nothing. Carries nothing from an answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    Unreachable,
    Removed,
    LocksmithRefused(u16),
    BadAnswer,
    CannotOpen,
    TooLarge,
    KubernetesUnreachable,
    KubernetesNoAccess,
    SecretMissing,
    KubernetesRefused(u16),
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unreachable => f.write_str("Locksmith did not answer"),
            Self::Removed => f.write_str(
                "Locksmith does not know this cluster: it was removed, or the token is wrong. The Kubernetes Secret is left as it is",
            ),
            Self::LocksmithRefused(s) => write!(f, "Locksmith answered {s}"),
            Self::BadAnswer => f.write_str("Locksmith's answer could not be read"),
            Self::CannotOpen => f.write_str("a value does not open with this cluster's token"),
            Self::TooLarge => f.write_str("the environment is larger than a Kubernetes Secret may be (1 MiB)"),
            Self::KubernetesUnreachable => f.write_str("the Kubernetes API did not answer"),
            Self::KubernetesNoAccess => {
                f.write_str("Kubernetes refused: the service account needs get and patch on the Secret")
            }
            Self::SecretMissing => f.write_str(
                "the Kubernetes Secret does not exist: run helm upgrade to make it again",
            ),
            Self::KubernetesRefused(s) => write!(f, "the Kubernetes API answered {s}"),
        }
    }
}

/// The cluster's token, split into what is sent and what never leaves the pod.
struct Token {
    key: SecretKey32,
    lookup: SecretString,
}

impl Token {
    fn parse(raw: &str) -> Option<Self> {
        let encoded = raw.trim().strip_prefix(TOKEN_PREFIX)?;
        let bytes = Zeroizing::new(URL_SAFE_NO_PAD.decode(encoded).ok()?);
        let key: [u8; 32] = bytes.as_slice().try_into().ok()?;
        let mut h = Sha256::new();
        h.update(LOOKUP_LABEL);
        h.update(bytes.as_slice());
        Some(Self {
            lookup: URL_SAFE_NO_PAD.encode(h.finalize()).into(),
            key: SecretKey32::from_bytes(key),
        })
    }
}

/// How to reach the Kubernetes API from inside a pod.
struct Kubernetes {
    http: reqwest::Client,
    base: String,
    /// Read before every call: Kubernetes replaces the token while the pod runs.
    token_file: std::path::PathBuf,
    namespace: String,
    secret: String,
}

pub struct Operator {
    locksmith: reqwest::Client,
    pull_url: String,
    token: Token,
    kubernetes: Kubernetes,
    every: Duration,
    /// The last answer written and the Kubernetes Secret's `resourceVersion` after it. When that version moved,
    /// something else changed the Secret, so the next round writes it in full again.
    written: Option<Written>,
}

struct Written {
    state: String,
    resource_version: String,
}

#[derive(Deserialize)]
struct Pulled {
    state: String,
    org_ref: String,
    items: Vec<PulledSecret>,
}

#[derive(Deserialize)]
struct PulledSecret {
    name: String,
    bind_ref: String,
    version: u32,
    ciphertext: String,
    wrapped_dek: String,
}

#[derive(Deserialize)]
struct Metadata {
    metadata: ObjectMeta,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ObjectMeta {
    resource_version: String,
}

/// What a round did.
#[derive(Debug, PartialEq, Eq)]
pub enum Round {
    Unchanged,
    /// How many values were written, and how many were left out for their name.
    Wrote {
        count: usize,
        left_out: usize,
    },
}

/// A name Kubernetes takes as a key of a Secret.
fn is_key(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name != "."
        && !name.starts_with("..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// The name of a Kubernetes object, as it goes into a URL.
fn is_object_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'.'))
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn ref_bytes(r: &str) -> Option<[u8; 16]> {
    URL_SAFE_NO_PAD.decode(r).ok()?.try_into().ok()
}

impl Operator {
    /// Settings from the environment and the pod's own files. An error names the setting, never its value.
    pub fn from_lookup(
        get: impl Fn(&str) -> Option<String>,
        service_account: &std::path::Path,
    ) -> Result<Self, String> {
        let need = |k: &str| {
            get(k)
                .filter(|v| !v.trim().is_empty())
                .ok_or_else(|| format!("{k} is not set"))
        };
        let url = need(ENV_URL)?;
        let url = url.trim().trim_end_matches('/');
        if !(url.starts_with("https://") || url.starts_with("http://")) {
            return Err(format!("{ENV_URL} must be an http:// or https:// address"));
        }
        let token = Token::parse(&Zeroizing::new(need(ENV_TOKEN)?)).ok_or_else(|| {
            format!("{ENV_TOKEN} is not a cluster token (it starts with {TOKEN_PREFIX})")
        })?;
        let secret = need(ENV_SECRET)?.trim().to_owned();
        if !is_object_name(&secret) {
            return Err(format!("{ENV_SECRET} is not a Kubernetes name"));
        }
        let every = match get(ENV_INTERVAL).filter(|v| !v.trim().is_empty()) {
            None => DEFAULT_INTERVAL,
            Some(v) => v
                .trim()
                .parse()
                .ok()
                .filter(|s| *s >= MIN_INTERVAL)
                .map(Duration::from_secs)
                .ok_or_else(|| {
                    format!("{ENV_INTERVAL} must be a number of seconds, at least {MIN_INTERVAL}")
                })?,
        };
        let host = need("KUBERNETES_SERVICE_HOST").map_err(
            |_| "this command runs in a Kubernetes pod (KUBERNETES_SERVICE_HOST is not set)",
        )?;
        let host = if host.contains(':') {
            format!("[{host}]")
        } else {
            host
        };
        let port = get("KUBERNETES_SERVICE_PORT_HTTPS").unwrap_or_else(|| "443".to_owned());
        let file = |name: &str| {
            std::fs::read_to_string(service_account.join(name))
                .map_err(|_| format!("the pod has no service account file {name}"))
        };
        let namespace = file("namespace")?.trim().to_owned();
        if !is_object_name(&namespace) {
            return Err("the pod's namespace is not a Kubernetes name".to_owned());
        }
        let unbuilt = |_| "the HTTP client could not be set up".to_owned();
        let kubernetes = Kubernetes {
            http: ls_http::builder_trusting(&file("ca.crt")?)
                .map_err(|_| "the pod's ca.crt is not a certificate".to_owned())?
                .timeout(TIMEOUT)
                .build()
                .map_err(unbuilt)?,
            base: format!("https://{host}:{port}"),
            token_file: service_account.join("token"),
            namespace,
            secret,
        };
        let locksmith = ls_http::builder()
            .map_err(|e| e.to_string())?
            .timeout(TIMEOUT)
            .build()
            .map_err(unbuilt)?;
        Ok(Self {
            locksmith,
            pull_url: format!("{url}/v1/kubernetes-clusters/pull"),
            token,
            kubernetes,
            every,
            written: None,
        })
    }

    /// One look at both sides; writes the Kubernetes Secret when Locksmith or the Secret itself changed.
    pub async fn round(&mut self) -> Result<Round, Failure> {
        let live = self.kubernetes.resource_version().await?;
        let known = self
            .written
            .as_ref()
            .filter(|w| w.resource_version == live)
            .map(|w| w.state.as_str());
        let Some(pulled) = self.pull(known).await? else {
            return Ok(Round::Unchanged);
        };
        let (body, round) = self.manifest(&pulled)?;
        let resource_version = self.kubernetes.apply(body).await?;
        self.written = Some(Written {
            state: pulled.state,
            resource_version,
        });
        Ok(round)
    }

    async fn pull(&self, state: Option<&str>) -> Result<Option<Pulled>, Failure> {
        let body =
            serde_json::json!({ "lookup": self.token.lookup.expose_secret(), "state": state })
                .to_string();
        let answer = self
            .locksmith
            .post(&self.pull_url)
            .header("content-type", "application/json")
            // The cloud's edge refuses a body that comes without its hash.
            .header("x-amz-content-sha256", hex(&Sha256::digest(&body)))
            .body(body)
            .send()
            .await
            .map_err(|_| Failure::Unreachable)?;
        match answer.status().as_u16() {
            200 => {}
            204 => return Ok(None),
            404 => return Err(Failure::Removed),
            s => return Err(Failure::LocksmithRefused(s)),
        }
        let raw = ls_http::read_capped(answer, MAX_ANSWER_BYTES)
            .await
            .map_err(|_| Failure::BadAnswer)?;
        serde_json::from_slice(&raw)
            .map(Some)
            .map_err(|_| Failure::BadAnswer)
    }

    /// The Kubernetes Secret to apply, every value opened. Built by hand in one buffer that is wiped after it is sent.
    fn manifest(&self, pulled: &Pulled) -> Result<(Zeroizing<Vec<u8>>, Round), Failure> {
        let org_id = ref_bytes(&pulled.org_ref).ok_or(Failure::BadAnswer)?;
        let mut opened: Vec<(&str, SecretBytes)> = Vec::with_capacity(pulled.items.len());
        let mut left_out = 0;
        let mut size = 0usize;
        for s in &pulled.items {
            if !is_key(&s.name) {
                left_out += 1;
                continue;
            }
            let binding = ShareBinding {
                org_id,
                bind_id: ref_bytes(&s.bind_ref).ok_or(Failure::BadAnswer)?,
                version: s.version,
            };
            let ciphertext = B64.decode(&s.ciphertext).map_err(|_| Failure::BadAnswer)?;
            let wrapped = B64.decode(&s.wrapped_dek).map_err(|_| Failure::BadAnswer)?;
            let key = SecretKey32::from_bytes(*self.token.key.expose());
            let value = open_share(key, &binding, &ciphertext, &wrapped)
                .map_err(|_| Failure::CannotOpen)?;
            size += value.expose().len();
            if size > MAX_SECRET_BYTES {
                return Err(Failure::TooLarge);
            }
            opened.push((&s.name, value));
        }
        let head = serde_json::json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": { "name": self.kubernetes.secret, "namespace": self.kubernetes.namespace },
        })
        .to_string();
        // Sized up front: a buffer that grew would leave a copy of the values behind.
        let room = head.len()
            + 16
            + opened
                .iter()
                .map(|(n, v)| n.len() + 8 + v.expose().len().div_ceil(3) * 4)
                .sum::<usize>();
        let mut body = Zeroizing::new(Vec::with_capacity(room));
        body.extend_from_slice(&head.as_bytes()[..head.len() - 1]);
        body.extend_from_slice(b",\"data\":{");
        for (i, (name, value)) in opened.iter().enumerate() {
            if i > 0 {
                body.push(b',');
            }
            // `is_key` leaves nothing in a name that JSON escapes, nor base64 in a value.
            body.push(b'"');
            body.extend_from_slice(name.as_bytes());
            body.extend_from_slice(b"\":\"");
            let start = body.len();
            let len = value.expose().len().div_ceil(3) * 4;
            body.resize(start + len, 0);
            B64.encode_slice(value.expose(), &mut body[start..])
                .map_err(|_| Failure::BadAnswer)?;
            body.push(b'"');
        }
        body.extend_from_slice(b"}}");
        debug_assert!(body.len() <= room);
        let count = opened.len();
        Ok((body, Round::Wrote { count, left_out }))
    }

    /// Rounds until the process is told to stop. A failure is logged when it starts, not on every round it lasts.
    async fn run(mut self) {
        let mut failing: Option<Failure> = None;
        loop {
            match self.round().await {
                Ok(done) => {
                    if failing.take().is_some() {
                        tracing::info!("kubernetes sync recovered");
                    }
                    if let Round::Wrote { count, left_out } = done {
                        tracing::info!(count, "kubernetes secret written");
                        if left_out > 0 {
                            tracing::warn!(
                                count = left_out,
                                "names kubernetes cannot hold were left out"
                            );
                        }
                    }
                }
                Err(e) if failing == Some(e) => {
                    tracing::debug!(error.message = %e, "kubernetes sync still failing");
                }
                Err(e) => {
                    tracing::error!(error.message = %e, "kubernetes sync failed");
                    failing = Some(e);
                }
            }
            tokio::time::sleep(self.every).await;
        }
    }
}

impl Kubernetes {
    fn url(&self) -> String {
        format!(
            "{}/api/v1/namespaces/{}/secrets/{}",
            self.base, self.namespace, self.secret
        )
    }

    async fn resource_version(&self) -> Result<String, Failure> {
        self.call(self.http.get(self.url())).await
    }

    /// Server-side apply: this operator owns the values it wrote, so a secret deleted in Locksmith goes here too,
    /// and nothing else on the object is touched.
    async fn apply(&self, body: Zeroizing<Vec<u8>>) -> Result<String, Failure> {
        self.call(
            self.http
                .patch(format!("{}?fieldManager=locksmith&force=true", self.url()))
                .header("content-type", "application/apply-patch+yaml")
                .body(bytes::Bytes::from_owner(body)),
        )
        .await
    }

    async fn call(&self, request: reqwest::RequestBuilder) -> Result<String, Failure> {
        let token: SecretString = tokio::fs::read_to_string(&self.token_file)
            .await
            .map_err(|_| Failure::KubernetesNoAccess)?
            .into();
        let answer = request
            .bearer_auth(token.expose_secret().trim())
            .header("accept", METADATA_ONLY)
            .send()
            .await
            .map_err(|_| Failure::KubernetesUnreachable)?;
        match answer.status().as_u16() {
            200 | 201 => {}
            401 | 403 => return Err(Failure::KubernetesNoAccess),
            404 => return Err(Failure::SecretMissing),
            s => return Err(Failure::KubernetesRefused(s)),
        }
        let raw = ls_http::read_capped(answer, MAX_ANSWER_BYTES)
            .await
            .map_err(|_| Failure::KubernetesUnreachable)?;
        let object: Metadata =
            serde_json::from_slice(&raw).map_err(|_| Failure::KubernetesUnreachable)?;
        Ok(object.metadata.resource_version)
    }
}

/// The whole command: settings, telemetry, then rounds until SIGTERM.
pub async fn run() -> ExitCode {
    let telemetry = match ls_service::telemetry::init(
        std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT").ok().as_deref(),
        ls_service::telemetry::stdout_filter(),
        std::io::stdout,
        &ls_service::telemetry::Options {
            service_name: "locksmith-kubernetes-operator",
            ..ls_service::telemetry::Options::default()
        },
    ) {
        Ok(t) => t,
        Err(_) => return ExitCode::FAILURE,
    };
    let code = match Operator::from_lookup(
        |k| std::env::var(k).ok(),
        std::path::Path::new(SERVICE_ACCOUNT),
    ) {
        Ok(operator) => {
            tracing::info!(
                interval_s = operator.every.as_secs(),
                "kubernetes operator started"
            );
            tokio::select! {
                () = operator.run() => {}
                () = ls_service::shutdown::signal() => {}
            }
            ExitCode::SUCCESS
        }
        Err(why) => {
            tracing::error!(error.message = %why, "cannot start");
            ExitCode::FAILURE
        }
    };
    let _ = tokio::task::spawn_blocking(move || telemetry.shutdown()).await;
    code
}

#[cfg(test)]
mod tests {
    use super::*;
    use ls_envelope::{link_public_key, seal_share};
    use serde_json::{Value, json};
    use wiremock::matchers::{body_partial_json, header, method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const KEY: [u8; 32] = [7; 32];
    const ORG: [u8; 16] = [1; 16];
    const SECRET_PATH: &str = "/api/v1/namespaces/shop/secrets/app-secrets";

    fn token() -> String {
        format!("{TOKEN_PREFIX}{}", URL_SAFE_NO_PAD.encode(KEY))
    }

    fn operator(
        locksmith: &MockServer,
        kubernetes: &MockServer,
        dir: &std::path::Path,
    ) -> Operator {
        std::fs::write(dir.join("token"), "pod-token\n").unwrap();
        let http = || ls_http::builder().unwrap().build().unwrap();
        Operator {
            locksmith: http(),
            pull_url: format!("{}/v1/kubernetes-clusters/pull", locksmith.uri()),
            token: Token::parse(&token()).unwrap(),
            kubernetes: Kubernetes {
                http: http(),
                base: kubernetes.uri(),
                token_file: dir.join("token"),
                namespace: "shop".to_owned(),
                secret: "app-secrets".to_owned(),
            },
            every: DEFAULT_INTERVAL,
            written: None,
        }
    }

    fn sealed(name: &str, id: u8, value: &[u8], to: [u8; 32]) -> Value {
        // A share is sealed at version 1, as a first version is.
        let binding = ShareBinding {
            org_id: ORG,
            bind_id: [id; 16],
            version: 1,
        };
        let public = link_public_key(SecretKey32::from_bytes(to));
        let s = seal_share(&binding, &public, &SecretBytes::new(value.to_vec())).unwrap();
        json!({
            "name": name, "bind_ref": URL_SAFE_NO_PAD.encode([id; 16]), "version": 1,
            "ciphertext": B64.encode(s.ciphertext), "wrapped_dek": B64.encode(s.wrapped_dek),
        })
    }

    fn answer(items: &[Value]) -> ResponseTemplate {
        ResponseTemplate::new(200).set_body_json(json!({
            "state": "s1", "org_ref": URL_SAFE_NO_PAD.encode(ORG), "items": items,
        }))
    }

    fn object(version: &str) -> ResponseTemplate {
        ResponseTemplate::new(200).set_body_json(
            json!({ "kind": "PartialObjectMetadata", "metadata": { "resourceVersion": version } }),
        )
    }

    async fn live(kubernetes: &MockServer, version: &str) {
        Mock::given(method("GET"))
            .and(path(SECRET_PATH))
            .and(header("authorization", "Bearer pod-token"))
            .and(header("accept", METADATA_ONLY))
            .respond_with(object(version))
            .mount(kubernetes)
            .await;
    }

    async fn writes(server: &MockServer) -> Vec<Value> {
        let all = server.received_requests().await.unwrap();
        all.iter()
            .filter(|r| r.method.as_str() == "PATCH")
            .map(|r| serde_json::from_slice(&r.body).unwrap())
            .collect()
    }

    #[test]
    fn the_lookup_is_the_one_the_console_registers() {
        // `shareLookup` of packages/seal for a key of 32 sevens.
        let t = Token::parse(&token()).unwrap();
        let mut h = Sha256::new();
        h.update(b"locksmith-share-lookup-v1");
        h.update(KEY);
        assert_eq!(
            t.lookup.expose_secret(),
            URL_SAFE_NO_PAD.encode(h.finalize())
        );
        assert!(Token::parse("lskc_short").is_none());
        assert!(
            Token::parse(&URL_SAFE_NO_PAD.encode(KEY)).is_none(),
            "the prefix is required"
        );
    }

    #[test]
    fn only_names_kubernetes_holds_are_keys() {
        for ok in ["DB_URL", "tls.crt", "a-b", ".env"] {
            assert!(is_key(ok), "{ok}");
        }
        for bad in ["", ".", "..", "..x", "a b", "a/b", "caf\u{e9}", "a\"b"] {
            assert!(!is_key(bad), "{bad}");
        }
    }

    #[tokio::test]
    async fn writes_opened_values_then_only_what_changed() {
        let (l, k, dir) = (
            MockServer::start().await,
            MockServer::start().await,
            tempfile::tempdir().unwrap(),
        );
        live(&k, "5").await;
        Mock::given(method("PATCH"))
            .and(path(SECRET_PATH))
            .and(query_param("fieldManager", "locksmith"))
            .and(header("content-type", "application/apply-patch+yaml"))
            .and(header("accept", METADATA_ONLY))
            .respond_with(object("5"))
            .mount(&k)
            .await;
        Mock::given(method("POST"))
            .and(body_partial_json(json!({ "state": "s1" })))
            .respond_with(ResponseTemplate::new(204))
            .with_priority(1)
            .mount(&l)
            .await;
        Mock::given(method("POST"))
            .respond_with(answer(&[
                sealed("DB_URL", 2, b"postgres://x", KEY),
                sealed("EMPTY", 3, b"", KEY),
                sealed("not a key", 4, b"y", KEY),
            ]))
            .mount(&l)
            .await;
        let mut op = operator(&l, &k, dir.path());
        assert_eq!(
            op.round().await,
            Ok(Round::Wrote {
                count: 2,
                left_out: 1
            })
        );
        assert_eq!(op.round().await, Ok(Round::Unchanged));
        let sent = writes(&k).await;
        assert_eq!(sent.len(), 1);
        assert_eq!(
            sent[0],
            json!({
                "apiVersion": "v1", "kind": "Secret",
                "metadata": { "name": "app-secrets", "namespace": "shop" },
                "data": { "DB_URL": B64.encode("postgres://x"), "EMPTY": "" },
            })
        );
        let asked = l.received_requests().await.unwrap();
        for r in &asked {
            assert!(
                !String::from_utf8_lossy(&r.body).contains(&URL_SAFE_NO_PAD.encode(KEY)),
                "the key was sent"
            );
            assert_eq!(
                r.headers["x-amz-content-sha256"].to_str().unwrap(),
                hex(&Sha256::digest(&r.body))
            );
        }
    }

    #[tokio::test]
    async fn a_secret_changed_by_hand_is_written_again() {
        let (l, k, dir) = (
            MockServer::start().await,
            MockServer::start().await,
            tempfile::tempdir().unwrap(),
        );
        live(&k, "9").await;
        Mock::given(method("PATCH"))
            .respond_with(object("8"))
            .mount(&k)
            .await;
        Mock::given(method("POST"))
            .respond_with(answer(&[sealed("A", 2, b"1", KEY)]))
            .mount(&l)
            .await;
        let mut op = operator(&l, &k, dir.path());
        op.round().await.unwrap();
        op.round().await.unwrap();
        let asked = l.received_requests().await.unwrap();
        let second: Value = serde_json::from_slice(&asked[1].body).unwrap();
        assert_eq!(second["state"], Value::Null);
        assert_eq!(writes(&k).await.len(), 2);
    }

    #[tokio::test]
    async fn nothing_is_written_unless_the_whole_answer_opens() {
        let (k, dir) = (MockServer::start().await, tempfile::tempdir().unwrap());
        live(&k, "1").await;
        let big = vec![b'x'; MAX_SECRET_BYTES + 1];
        for (reply, want, says) in [
            (
                ResponseTemplate::new(404),
                Failure::Removed,
                "it was removed, or the token is wrong",
            ),
            (
                ResponseTemplate::new(503),
                Failure::LocksmithRefused(503),
                "Locksmith answered 503",
            ),
            (
                ResponseTemplate::new(200).set_body_string("<html>"),
                Failure::BadAnswer,
                "could not be read",
            ),
            (
                answer(&[sealed("A", 2, b"1", KEY), sealed("B", 3, b"2", [8; 32])]),
                Failure::CannotOpen,
                "does not open with this cluster's token",
            ),
            (
                answer(&[sealed("A", 2, &big, KEY)]),
                Failure::TooLarge,
                "(1 MiB)",
            ),
        ] {
            let l = MockServer::start().await;
            Mock::given(method("POST"))
                .respond_with(reply)
                .mount(&l)
                .await;
            assert_eq!(operator(&l, &k, dir.path()).round().await, Err(want));
            assert!(want.to_string().contains(says), "{want}");
        }
        assert!(writes(&k).await.is_empty());
    }

    #[tokio::test]
    async fn kubernetes_refusals_name_what_to_fix() {
        let (l, dir) = (MockServer::start().await, tempfile::tempdir().unwrap());
        for (status, want, says) in [
            (403, Failure::KubernetesNoAccess, "needs get and patch"),
            (404, Failure::SecretMissing, "run helm upgrade"),
            (500, Failure::KubernetesRefused(500), "answered 500"),
            (200, Failure::KubernetesUnreachable, "did not answer"),
        ] {
            let k = MockServer::start().await;
            Mock::given(method("GET"))
                .respond_with(ResponseTemplate::new(status))
                .mount(&k)
                .await;
            let mut op = operator(&l, &k, dir.path());
            assert_eq!(op.round().await, Err(want));
            assert!(want.to_string().contains(says), "{want}");
            // Kubernetes gives the pod no token: the same as no access.
            op.kubernetes.token_file = dir.path().join("gone");
            assert_eq!(op.round().await, Err(Failure::KubernetesNoAccess));
        }
        assert!(
            l.received_requests().await.unwrap().is_empty(),
            "nothing is asked of Locksmith"
        );
    }

    #[tokio::test]
    async fn a_failing_sync_keeps_asking_and_writes_once_locksmith_answers() {
        let (l, k, dir) = (
            MockServer::start().await,
            MockServer::start().await,
            tempfile::tempdir().unwrap(),
        );
        live(&k, "1").await;
        Mock::given(method("PATCH"))
            .respond_with(object("2"))
            .mount(&k)
            .await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(503))
            .up_to_n_times(2)
            .with_priority(1)
            .mount(&l)
            .await;
        Mock::given(method("POST"))
            .respond_with(answer(&[
                sealed("A", 2, b"1", KEY),
                sealed("not a key", 3, b"2", KEY),
            ]))
            .mount(&l)
            .await;
        let mut op = operator(&l, &k, dir.path());
        op.every = Duration::from_millis(5);
        let written = async {
            while writes(&k).await.is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        let done = async {
            tokio::select! {
                () = op.run() => {}
                () = written => {}
            }
        };
        tokio::time::timeout(Duration::from_secs(20), done)
            .await
            .expect("it wrote after two refusals");
        assert!(l.received_requests().await.unwrap().len() >= 3);
        assert_eq!(writes(&k).await[0]["data"], json!({ "A": B64.encode("1") }));
    }

    #[test]
    fn settings_say_what_is_wrong_and_never_the_token() {
        let dir = tempfile::tempdir().unwrap();
        let full = |k: &str| match k {
            ENV_URL => Some("https://locksmith.example.test/".to_owned()),
            ENV_TOKEN => Some("wrong-token".to_owned()),
            ENV_SECRET => Some("app-secrets".to_owned()),
            "KUBERNETES_SERVICE_HOST" => Some("10.0.0.1".to_owned()),
            _ => None,
        };
        let error = |r: Result<Operator, String>| r.err().unwrap();
        assert_eq!(
            error(Operator::from_lookup(|_| None, dir.path())),
            "LOCKSMITH_CLUSTER_URL is not set"
        );
        let e = error(Operator::from_lookup(full, dir.path()));
        assert!(e.contains(ENV_TOKEN) && !e.contains("wrong-token"), "{e}");
        let good = |k: &str| {
            if k == ENV_TOKEN {
                Some(token())
            } else {
                full(k)
            }
        };
        assert!(error(Operator::from_lookup(good, dir.path())).contains("namespace"));
        std::fs::write(dir.path().join("namespace"), "shop").unwrap();
        std::fs::write(dir.path().join("ca.crt"), "not a certificate").unwrap();
        assert!(error(Operator::from_lookup(good, dir.path())).contains("ca.crt"));
        let slow = |k: &str| {
            if k == ENV_INTERVAL {
                Some("1".to_owned())
            } else {
                good(k)
            }
        };
        assert!(error(Operator::from_lookup(slow, dir.path())).contains(ENV_INTERVAL));
        for (setting, value) in [
            (ENV_URL, "locksmith.example.test"),
            (ENV_SECRET, "App Secrets"),
        ] {
            let wrong = |k: &str| {
                if k == setting {
                    Some(value.to_owned())
                } else {
                    good(k)
                }
            };
            assert!(error(Operator::from_lookup(wrong, dir.path())).contains(setting));
        }

        // A pod with everything in place, on a cluster with IPv6 addresses.
        let ca = rcgen::generate_simple_self_signed(vec!["kubernetes".to_owned()]).unwrap();
        std::fs::write(dir.path().join("ca.crt"), ca.cert.pem()).unwrap();
        let v6 = |k: &str| match k {
            "KUBERNETES_SERVICE_HOST" => Some("fd00::1".to_owned()),
            ENV_INTERVAL => Some("30".to_owned()),
            _ => good(k),
        };
        let op = Operator::from_lookup(v6, dir.path()).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            op.kubernetes.url(),
            "https://[fd00::1]:443/api/v1/namespaces/shop/secrets/app-secrets"
        );
        assert_eq!(
            op.pull_url,
            "https://locksmith.example.test/v1/kubernetes-clusters/pull"
        );
        assert_eq!(op.every, Duration::from_secs(30));
        std::fs::write(dir.path().join("namespace"), "../other").unwrap();
        assert!(error(Operator::from_lookup(good, dir.path())).contains("namespace"));
    }
}
