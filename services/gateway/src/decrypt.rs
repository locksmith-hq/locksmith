//! The decrypt path (S3 design decisions 2 and 3): fetch a version's stored envelope from the
//! control plane, unwrap its data key with the gateway's KMS credential, open the ciphertext.
//!
//! - [`MaterialSource`] fetches ciphertext and the wrapped DEK ([`ControlPlane`] over the
//!   internal material endpoint). Neither is secret.
//! - [`Unwrapper`] unwraps a DEK; every `ls_envelope::KeyWrapper` (so [`OpenBaoTransit`]) is one.
//! - [`DekCache`] keeps unwrapped DEKs for a bounded TTL (default 60 s, at most 1000 entries).
//!   Entries hold the key in `ls-envelope`'s [`DataKey`], whose `SecretKey32` is zeroized on
//!   drop, so eviction zeroizes (once any in-flight request using the key finishes).
//! - [`Decryptor::decrypt`] returns the value in [`SecretBytes`] (zeroized on drop).
//!
//! No type here that holds a key or a value implements `Debug`, `Display` or `Clone`, and no
//! error carries key material, the value or a KMS / control-plane response body.
//!
//! [`OpenBaoTransit`]: ls_envelope::OpenBaoTransit

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use ls_envelope::header::HEADER_LEN;
use ls_envelope::{
    Binding, DataKey, Header, KeyWrapper, Purpose, SealKeyKind, SealPrivateKey, SecretBytes,
    SecretKey32, WrapError, WrappedDek, open_dek_hpke, open_version,
};
use reqwest::header::{AUTHORIZATION, HeaderValue};
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use tracing::Instrument as _;
use url::Url;
use uuid::Uuid;

use crate::aws_sign::AwsSigner;
use crate::http_client;

/// A boxed, sendable future (the traits here are used as trait objects).
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Header naming the org the gateway acts for on the internal endpoint (S3 task 1).
pub const ORG_HEADER: &str = "X-Locksmith-Org";

/// Largest material response read. A version blob is bounded by the control plane's value limit.
const MAX_MATERIAL_RESPONSE: usize = 1024 * 1024;

/// The stored envelope of one secret version. Not secret: ciphertext and a KMS-wrapped key.
pub struct Material {
    pub ciphertext: Vec<u8>,
    /// What the KMS unwraps: the version's data key, or for a browser-sealed version
    /// ([`Self::sealed`]) the private half of its environment's seal key.
    pub wrapped_dek: WrappedDek,
    /// A version sealed in the browser (t7): its data key, sealed with HPKE to the seal key.
    pub sealed: Option<SealedDek>,
}

/// A data key sealed with HPKE to an environment seal key (A0-7 `dek-wrap`, alg_id 3). Not secret.
pub struct SealedDek {
    /// The seal key's environment: the KMS binding of its private half is (org, environment, 0).
    pub environment_id: Uuid,
    pub blob: Vec<u8>,
}

/// Why the material could not be fetched. No variant carries a response body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaterialError {
    /// The control plane has no such version for this org.
    NotFound,
    /// The control plane refused the service token.
    Denied,
    /// Unreachable, timed out or answered with an unexpected status.
    Unavailable,
    /// The answer did not parse, or names another secret, version or key.
    BadResponse,
}

/// Fetches the stored envelope of a secret version.
pub trait MaterialSource: Send + Sync {
    fn fetch(
        &self,
        secret_id: Uuid,
        version: u32,
    ) -> BoxFuture<'_, Result<Material, MaterialError>>;
}

/// Unwraps a data key with the gateway's KMS credential.
pub trait Unwrapper: Send + Sync {
    fn unwrap_dek<'a>(
        &'a self,
        wrapped: &'a WrappedDek,
        binding: &'a Binding,
    ) -> BoxFuture<'a, Result<SecretKey32, WrapError>>;
}

impl<K: KeyWrapper + Send + Sync> Unwrapper for K {
    fn unwrap_dek<'a>(
        &'a self,
        wrapped: &'a WrappedDek,
        binding: &'a Binding,
    ) -> BoxFuture<'a, Result<SecretKey32, WrapError>> {
        Box::pin(self.unwrap(wrapped, binding))
    }
}

/// The control plane's internal material endpoint, called with the gateway service token.
/// No `Debug` or `Clone`: it holds the token.
pub struct ControlPlane {
    client: reqwest::Client,
    base: Url,
    org_id: Uuid,
    token: Arc<SecretString>,
    /// Accepted from the control plane next to `token`, never presented.
    also_accepted: Arc<[SecretString]>,
    /// Set behind an `AWS_IAM` endpoint ([`crate::config::ENV_CONTROL_PLANE_SIGV4`]).
    sigv4: Option<Arc<AwsSigner>>,
}

/// Where the service token rides when SigV4 owns `Authorization`; the control plane's host
/// moves it back.
pub const SIGNED_TOKEN_HEADER: &str = "x-locksmith-authorization";
/// Names the address of the caller a control-plane call is made for (unsigned, like the token header).
pub const CLIENT_IP_HEADER: &str = "x-locksmith-client-ip";

/// How long one call to the API may take.
const API_TIMEOUT: Duration = Duration::from_secs(10);

/// The same for an API that sleeps when idle: its database may need 40 s to wake
/// (`ls_control_plane::db::PoolSettings::on_demand`), and the API answers after that.
const WAKING_API_TIMEOUT: Duration = Duration::from_secs(50);

impl ControlPlane {
    pub fn new(
        base: Url,
        org_id: Uuid,
        token: SecretString,
    ) -> Result<Self, http_client::ClientBuildError> {
        let client = http_client::build_for_api(Duration::from_secs(3), API_TIMEOUT)?;
        Ok(Self {
            client,
            base,
            org_id,
            token: Arc::new(token),
            also_accepted: Arc::new([]),
            sigv4: None,
        })
    }

    /// The same client (connection pool, token, signer) acting for `org`: every call names that
    /// org. The shared gateway builds one per org it serves ([`crate::tenants`]).
    pub fn for_org(&self, org_id: Uuid) -> Self {
        Self {
            client: self.client.clone(),
            base: self.base.clone(),
            org_id,
            token: self.token.clone(),
            also_accepted: self.also_accepted.clone(),
            sigv4: self.sigv4.clone(),
        }
    }

    /// Accept these from the control plane too, while the service token is being replaced.
    pub fn accepting(mut self, others: Vec<SecretString>) -> Self {
        self.also_accepted = others.into();
        self
    }

    /// Whether `presented` is this gateway's service token, or one accepted next to it: the control plane calls the gateway's own internal
    /// routes with it ([`crate::share_rewrap`]). Compares SHA-256 digests, so the time taken says nothing about
    /// the token.
    pub fn is_service_token(&self, presented: &str) -> bool {
        use sha2::{Digest, Sha256};
        let got = Sha256::digest(presented.as_bytes());
        std::iter::once(&*self.token)
            .chain(self.also_accepted.iter())
            .map(SecretString::expose_secret)
            .any(|t| !t.is_empty() && Sha256::digest(t.as_bytes()) == got)
    }

    /// The prologue of every internal route the control plane calls on the gateway (sync runs,
    /// deliveries, share rewraps, PKI signing, MCP checks): the bearer must be this gateway's
    /// service token (`401`), [`ORG_HEADER`] must name an org (`400`), and a fixed-org gateway
    /// serves only its own org (`404`). The org on success.
    pub fn admit_internal(
        &self,
        fixed_org: Option<Uuid>,
        headers: &axum::http::HeaderMap,
    ) -> Result<Uuid, axum::http::StatusCode> {
        use axum::http::StatusCode;
        let token = headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| ls_service::auth::bearer(v.as_bytes()))
            .and_then(|t| std::str::from_utf8(t).ok());
        if !token.is_some_and(|t| self.is_service_token(t)) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let org = headers
            .get(ORG_HEADER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| Uuid::try_parse(v).ok())
            .ok_or(StatusCode::BAD_REQUEST)?;
        if fixed_org.is_some_and(|fixed| fixed != org) {
            return Err(StatusCode::NOT_FOUND);
        }
        Ok(org)
    }

    /// The org this client acts for.
    pub fn org_id(&self) -> Uuid {
        self.org_id
    }

    /// Sign every call with SigV4; the service token moves to [`SIGNED_TOKEN_HEADER`].
    pub fn with_sigv4(mut self, signer: Arc<AwsSigner>) -> Self {
        self.sigv4 = Some(signer);
        self
    }

    /// Wait for an API that sleeps when idle, so the call that wakes it is answered instead of refused.
    pub fn waiting_for_wake(self) -> Result<Self, http_client::ClientBuildError> {
        self.with_timeout(WAKING_API_TIMEOUT)
    }

    fn with_timeout(mut self, timeout: Duration) -> Result<Self, http_client::ClientBuildError> {
        self.client = http_client::build_for_api(Duration::from_secs(3), timeout)?;
        Ok(self)
    }

    /// A request to `path` with the service token, the org header and, for a body, the JSON
    /// content type; signed when [`Self::with_sigv4`] was set.
    fn request(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> Result<reqwest::RequestBuilder, Internal> {
        let url = self.base.join(path).map_err(|_| Internal::BadResponse)?;
        let mut auth = HeaderValue::try_from(format!("Bearer {}", self.token.expose_secret()))
            .map_err(|_| Internal::Denied)?;
        auth.set_sensitive(true);
        let org = self.org_id.to_string();
        let mut req = self
            .client
            .request(method.clone(), url.clone())
            .header(ORG_HEADER, org.as_str());
        // The control plane continues this trace (unsigned: not part of the SigV4 headers).
        for (k, v) in ls_service::telemetry::inject_headers() {
            req = req.header(k, v);
        }
        // Whose request this call is for: a sign-in the gateway forwards is checked against the agent's IP allow-list.
        if let Some(ip) = crate::client_meta::current().and_then(|m| m.ip) {
            req = req.header(CLIENT_IP_HEADER, ip.to_string());
        }
        let json = "application/json";
        if body.is_some() {
            req = req.header(reqwest::header::CONTENT_TYPE, json);
        }
        match &self.sigv4 {
            None => req = req.header(AUTHORIZATION, auth),
            Some(signer) => {
                req = req.header(SIGNED_TOKEN_HEADER, auth);
                // The token header stays unsigned (it is checked by the control plane itself).
                let mut signed: Vec<(&str, &str)> = vec![(ORG_HEADER, org.as_str())];
                if body.is_some() {
                    signed.push(("content-type", json));
                }
                let bytes = body.as_deref().unwrap_or_default();
                for (k, v) in signer.sign(&method, &url, &signed, bytes, SystemTime::now()) {
                    req = req.header(k, v);
                }
            }
        }
        if let Some(body) = body {
            req = req.body(body);
        }
        Ok(req)
    }

    /// Send one internal call, again after each of [`BUSY_WAITS`] while the platform in front of the control plane
    /// has no free run for it ([`refused_before_api`]). Still none after the last wait: `Unavailable`, so a caller
    /// never takes a busy platform for the control plane's own answer.
    async fn send(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> Result<reqwest::Response, Internal> {
        let mut waits = BUSY_WAITS.iter();
        loop {
            // Built again for each try: a signature carries its time.
            let resp = self
                .request(method.clone(), path, body.clone())?
                .send()
                .await
                .map_err(|e| unanswered(&e))?;
            if !refused_before_api(&resp) {
                return Ok(resp);
            }
            let Some(wait) = waits.next() else {
                ls_service::telemetry::call_refused("control_plane", "internal", 429);
                return Err(Internal::Unavailable);
            };
            tokio::time::sleep(*wait).await;
        }
    }

    /// `GET` an `/internal/v1` path with the service token and the org header; the body, read up
    /// to `max` bytes. Errors carry the status class only, never a response body.
    pub(crate) async fn internal_get(&self, path: &str, max: usize) -> Result<Vec<u8>, Internal> {
        let mut resp = self.send(reqwest::Method::GET, path, None).await?;
        match resp.status().as_u16() {
            200 => {}
            404 => return Err(Internal::NotFound),
            401 | 403 => return Err(Internal::Denied),
            other => {
                ls_service::telemetry::call_refused("control_plane", "internal", other);
                return Err(Internal::Unavailable);
            }
        }
        let mut body = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|e| unanswered(&e))? {
            if body.len() + chunk.len() > max {
                return Err(Internal::BadResponse);
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }

    /// `POST` a JSON body to an `/internal/v1` path with the service token and the org header.
    /// Returns the status and the body read up to `max` bytes; `Err` only when no answer
    /// arrived. Callers map the status; no error carries a response body.
    /// Public for a build's own [`crate::credential::CredentialSource`].
    pub async fn internal_post_json(
        &self,
        path: &str,
        body: Vec<u8>,
        max: usize,
    ) -> Result<(u16, Vec<u8>), Internal> {
        self.internal_send_json(reqwest::Method::POST, path, body, max)
            .await
    }

    /// `PUT` a JSON body, the same way as [`Self::internal_post_json`].
    pub(crate) async fn internal_put_json(
        &self,
        path: &str,
        body: Vec<u8>,
        max: usize,
    ) -> Result<(u16, Vec<u8>), Internal> {
        self.internal_send_json(reqwest::Method::PUT, path, body, max)
            .await
    }

    async fn internal_send_json(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Vec<u8>,
        max: usize,
    ) -> Result<(u16, Vec<u8>), Internal> {
        let mut resp = self.send(method, path, Some(body)).await?;
        let status = resp.status().as_u16();
        if status >= 500 {
            ls_service::telemetry::call_refused("control_plane", "internal", status);
        }
        let mut out = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|e| unanswered(&e))? {
            if out.len() + chunk.len() > max {
                return Err(Internal::BadResponse);
            }
            out.extend_from_slice(&chunk);
        }
        Ok((status, out))
    }

    async fn get(&self, secret_id: Uuid, version: u32) -> Result<Material, MaterialError> {
        let path = format!("internal/v1/secrets/{secret_id}/versions/{version}/material");
        let body = self
            .internal_get(&path, MAX_MATERIAL_RESPONSE)
            .await
            .map_err(|e| match e {
                Internal::NotFound => MaterialError::NotFound,
                Internal::Denied => MaterialError::Denied,
                Internal::Unavailable => MaterialError::Unavailable,
                Internal::BadResponse => MaterialError::BadResponse,
            })?;
        parse_material(&body, secret_id, version)
    }
}

/// Waits before asking again when the platform had no free run for the control plane.
const BUSY_WAITS: [Duration; 4] = [
    Duration::from_millis(100),
    Duration::from_millis(250),
    Duration::from_millis(500),
    Duration::from_millis(1000),
];

/// True for a `429` from the platform the control plane runs on (AWS Lambda at its concurrency limit): the control
/// plane never saw the request, so sending it again is safe for any method. Its own refusals are problem documents.
fn refused_before_api(resp: &reqwest::Response) -> bool {
    resp.status() == reqwest::StatusCode::TOO_MANY_REQUESTS
        && !resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with("application/problem+json"))
}

/// The control plane did not answer: logged here once, for every internal call. The path is left to the trace (the
/// control plane's own span has its route).
#[track_caller]
fn unanswered(e: &reqwest::Error) -> Internal {
    ls_service::telemetry::call_unanswered("control_plane", "internal", ls_http::error_type(e));
    Internal::Unavailable
}

/// How an internal control-plane call failed. Status classes only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Internal {
    NotFound,
    Denied,
    Unavailable,
    BadResponse,
}

impl MaterialSource for ControlPlane {
    fn fetch(
        &self,
        secret_id: Uuid,
        version: u32,
    ) -> BoxFuture<'_, Result<Material, MaterialError>> {
        Box::pin(self.get(secret_id, version))
    }
}

#[derive(Deserialize)]
struct MaterialJson {
    secret_id: Uuid,
    version: u32,
    key_id: String,
    ciphertext: String,
    wrapped_dek: String,
    seal_key: Option<SealKeyJson>,
}

#[derive(Deserialize)]
struct SealKeyJson {
    environment_id: Uuid,
    wrap_key_id: String,
    wrapped_key: String,
}

/// Parse the endpoint's JSON and check it answers the question asked.
pub fn parse_material(
    body: &[u8],
    secret_id: Uuid,
    version: u32,
) -> Result<Material, MaterialError> {
    let m: MaterialJson = serde_json::from_slice(body).map_err(|_| MaterialError::BadResponse)?;
    if m.secret_id != secret_id || m.version != version {
        return Err(MaterialError::BadResponse);
    }
    let ciphertext = B64
        .decode(&m.ciphertext)
        .map_err(|_| MaterialError::BadResponse)?;
    let wrapped = B64
        .decode(&m.wrapped_dek)
        .map_err(|_| MaterialError::BadResponse)?;
    if wrapped
        .get(3)
        .copied()
        .and_then(SealKeyKind::from_alg_id)
        .is_some()
    {
        return parse_sealed(ciphertext, wrapped, &m.key_id, m.seal_key);
    }
    let wrapped_dek = WrappedDek::from_bytes(wrapped).map_err(|_| MaterialError::BadResponse)?;
    if wrapped_dek.key_id().to_string() != m.key_id {
        return Err(MaterialError::BadResponse);
    }
    Ok(Material {
        ciphertext,
        wrapped_dek,
        sealed: None,
    })
}

/// A browser-sealed version: the row's key id names the seal key in the HPKE header, and the seal
/// key's private half is a KMS wrap under the key id the answer states.
fn parse_sealed(
    ciphertext: Vec<u8>,
    blob: Vec<u8>,
    key_id: &str,
    seal_key: Option<SealKeyJson>,
) -> Result<Material, MaterialError> {
    let seal_key = seal_key.ok_or(MaterialError::BadResponse)?;
    let header_key = blob
        .get(4..HEADER_LEN)
        .and_then(|b| Uuid::from_slice(b).ok())
        .ok_or(MaterialError::BadResponse)?;
    if key_id != format!("seal:{header_key}") {
        return Err(MaterialError::BadResponse);
    }
    let private = B64
        .decode(&seal_key.wrapped_key)
        .map_err(|_| MaterialError::BadResponse)?;
    let wrapped_dek = WrappedDek::from_bytes(private).map_err(|_| MaterialError::BadResponse)?;
    if wrapped_dek.key_id().to_string() != seal_key.wrap_key_id {
        return Err(MaterialError::BadResponse);
    }
    Ok(Material {
        ciphertext,
        wrapped_dek,
        sealed: Some(SealedDek {
            environment_id: seal_key.environment_id,
            blob,
        }),
    })
}

/// DEK cache bounds (design decision 3).
#[derive(Debug, Clone, Copy)]
pub struct CacheSettings {
    pub ttl: Duration,
    pub max_entries: usize,
}

impl Default for CacheSettings {
    fn default() -> Self {
        Self {
            ttl: Duration::from_secs(60),
            max_entries: 1000,
        }
    }
}

type CacheKey = (Uuid, u32);

/// One cached key. No `Debug`/`Clone`: it owns a DEK.
struct CacheEntry {
    dek: Arc<DataKey>,
    inserted: Instant,
}

/// Unwrapped DEKs by (secret id, version), for at most `ttl`. Expired entries are dropped on
/// every access and by [`DekCache::purge_expired`]; dropping the last `Arc` zeroizes the key.
pub struct DekCache {
    settings: CacheSettings,
    entries: Mutex<HashMap<CacheKey, CacheEntry>>,
}

impl DekCache {
    pub fn new(settings: CacheSettings) -> Self {
        Self {
            settings,
            entries: Mutex::new(HashMap::new()),
        }
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<CacheKey, CacheEntry>> {
        // A panic while holding the lock cannot leave a half-written entry; keep serving.
        self.entries.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn get(&self, secret_id: Uuid, version: u32) -> Option<Arc<DataKey>> {
        self.get_at(secret_id, version, Instant::now())
    }

    pub fn insert(&self, secret_id: Uuid, version: u32, dek: DataKey) -> Arc<DataKey> {
        self.insert_at(secret_id, version, dek, Instant::now())
    }

    /// Drop every expired entry (zeroizing its key). Returns how many were dropped.
    pub fn purge_expired(&self) -> usize {
        self.purge_at(Instant::now())
    }

    pub fn len(&self) -> usize {
        self.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn expired(&self, e: &CacheEntry, now: Instant) -> bool {
        now.saturating_duration_since(e.inserted) >= self.settings.ttl
    }

    fn get_at(&self, secret_id: Uuid, version: u32, now: Instant) -> Option<Arc<DataKey>> {
        let mut map = self.lock();
        let key = (secret_id, version);
        let fresh = map.get(&key).map(|e| !self.expired(e, now))?;
        if fresh {
            map.get(&key).map(|e| e.dek.clone())
        } else {
            map.remove(&key);
            None
        }
    }

    fn insert_at(&self, secret_id: Uuid, version: u32, dek: DataKey, now: Instant) -> Arc<DataKey> {
        let dek = Arc::new(dek);
        if self.settings.max_entries == 0 || self.settings.ttl.is_zero() {
            return dek;
        }
        let mut map = self.lock();
        map.retain(|_, e| !self.expired(e, now));
        while map.len() >= self.settings.max_entries {
            let oldest = map.iter().min_by_key(|(_, e)| e.inserted).map(|(k, _)| *k);
            match oldest {
                Some(k) => {
                    map.remove(&k);
                }
                None => break,
            }
        }
        map.insert(
            (secret_id, version),
            CacheEntry {
                dek: dek.clone(),
                inserted: now,
            },
        );
        dek
    }

    fn purge_at(&self, now: Instant) -> usize {
        let mut map = self.lock();
        let before = map.len();
        map.retain(|_, e| !self.expired(e, now));
        before - map.len()
    }

    /// Purge expired entries every `every` until the returned handle is aborted, so an unused
    /// key does not outlive its TTL by more than one interval.
    pub fn spawn_sweeper(self: &Arc<Self>, every: Duration) -> tokio::task::JoinHandle<()> {
        let cache = Arc::downgrade(self);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(every).await;
                match cache.upgrade() {
                    Some(c) => {
                        c.purge_expired();
                    }
                    None => return,
                }
            }
        })
    }
}

/// Why a value could not be decrypted. No variant carries key material or the value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecryptError {
    Material(MaterialError),
    /// The KMS refused or failed to unwrap the data key.
    Unwrap(WrapError),
    /// The ciphertext did not open under the data key and binding.
    Open,
}

impl std::fmt::Display for DecryptError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Material(e) => write!(f, "secret material unavailable ({e:?})"),
            Self::Unwrap(e) => write!(f, "data key unwrap failed: {e}"),
            Self::Open => f.write_str("secret version did not decrypt"),
        }
    }
}

impl std::error::Error for DecryptError {}

/// Fetch, unwrap (through the cache) and open one secret version for the gateway's org. A clone shares
/// the cache.
#[derive(Clone)]
pub struct Decryptor {
    org_id: Uuid,
    material: Arc<dyn MaterialSource>,
    unwrapper: Arc<dyn Unwrapper>,
    cache: Arc<DekCache>,
}

impl Decryptor {
    pub fn new(
        org_id: Uuid,
        material: Arc<dyn MaterialSource>,
        unwrapper: Arc<dyn Unwrapper>,
        cache: Arc<DekCache>,
    ) -> Self {
        Self {
            org_id,
            material,
            unwrapper,
            cache,
        }
    }

    /// The org whose secrets (and KMS keys) this decryptor opens.
    pub(crate) fn org_id(&self) -> Uuid {
        self.org_id
    }

    /// The gateway's unwrapper: also unwraps KMS key versions ([`crate::kms`]).
    pub(crate) fn unwrapper(&self) -> &dyn Unwrapper {
        self.unwrapper.as_ref()
    }

    pub fn cache(&self) -> &Arc<DekCache> {
        &self.cache
    }

    /// The A0-7 binding of a version for `purpose`.
    pub fn binding(&self, secret_id: Uuid, version: u32, purpose: Purpose) -> Binding {
        Binding {
            org_id: *self.org_id.as_bytes(),
            secret_id: *secret_id.as_bytes(),
            version,
            purpose,
        }
    }

    /// One `secret.read` flow run (ls-flows): a version the control plane does not have is a
    /// refusal; any other error is a failure.
    pub async fn decrypt(
        &self,
        secret_id: Uuid,
        version: u32,
    ) -> Result<SecretBytes, DecryptError> {
        let flow = ls_flows::catalog::SECRET_READ.start();
        let result = self
            .open(secret_id, version)
            .instrument(flow.span().clone())
            .await;
        match &result {
            Ok(_) => flow.ok(),
            Err(DecryptError::Material(MaterialError::NotFound)) => flow.refused("not_found"),
            Err(e) => flow.fail_ref(e),
        }
        result
    }

    async fn open(&self, secret_id: Uuid, version: u32) -> Result<SecretBytes, DecryptError> {
        let material = self
            .material
            .fetch(secret_id, version)
            .await
            .map_err(DecryptError::Material)?;
        let dek = match self.cache.get(secret_id, version) {
            Some(dek) => dek,
            None => {
                let key = open_data_key(
                    self.unwrapper.as_ref(),
                    self.org_id,
                    &material,
                    secret_id,
                    version,
                )
                .await?;
                let header = Header::parse(&material.ciphertext).map_err(|_| DecryptError::Open)?;
                self.cache
                    .insert(secret_id, version, DataKey::from_parts(header.key_id, key))
            }
        };
        open_version(
            &dek,
            &self.binding(secret_id, version, Purpose::SecretPayload),
            &material.ciphertext,
        )
        .map_err(|_| DecryptError::Open)
    }
}

/// Unwrap one version's data key with the KMS: directly, or for a browser-sealed version through its environment's
/// seal key (whose private half is wrapped for `(org, environment, version 0)`). Used by the decrypt path and by
/// share links ([`crate::share_rewrap`]), which seal the key to a link instead of opening the value.
pub async fn open_data_key(
    unwrapper: &dyn Unwrapper,
    org_id: Uuid,
    material: &Material,
    secret_id: Uuid,
    version: u32,
) -> Result<SecretKey32, DecryptError> {
    let binding = |id: Uuid, version: u32| Binding {
        org_id: *org_id.as_bytes(),
        secret_id: *id.as_bytes(),
        version,
        purpose: Purpose::DekWrap,
    };
    match &material.sealed {
        None => unwrapper
            .unwrap_dek(&material.wrapped_dek, &binding(secret_id, version))
            .await
            .map_err(DecryptError::Unwrap),
        Some(sealed) => {
            let private = unwrapper
                .unwrap_dek(&material.wrapped_dek, &binding(sealed.environment_id, 0))
                .await
                .map_err(DecryptError::Unwrap)?;
            // The blob's alg_id names the kind (X-Wing, or X25519 for older keys);
            // `open_dek_hpke` refuses a blob of the other kind.
            let kind = sealed
                .blob
                .get(3)
                .copied()
                .and_then(SealKeyKind::from_alg_id)
                .ok_or(DecryptError::Open)?;
            let private = SealPrivateKey::from_secret(kind, private);
            open_dek_hpke(&private, &binding(secret_id, version), &sealed.blob)
                .map_err(|_| DecryptError::Open)
        }
    }
}

/// Test support: seal a value as the control plane would, with a stand-in KMS wrap.
#[cfg(test)]
pub(crate) mod testkit {
    use super::*;
    use ls_envelope::{WrapKeyId, seal_version};
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// The key id the fake KMS wraps under.
    pub fn key() -> WrapKeyId {
        WrapKeyId::new("gateway", 1).unwrap()
    }

    /// A sealed version: the stored material, plus the raw DEK the fake KMS hands back.
    pub struct Sealed {
        pub ciphertext: Vec<u8>,
        pub wrapped: Vec<u8>,
        pub dek: [u8; 32],
    }

    pub fn seal(org: Uuid, secret: Uuid, version: u32, value: &[u8]) -> Sealed {
        let binding = Binding {
            org_id: *org.as_bytes(),
            secret_id: *secret.as_bytes(),
            version,
            purpose: Purpose::SecretPayload,
        };
        let sealed = seal_version(&binding, &SecretBytes::new(value.to_vec())).unwrap();
        let (ciphertext, dek) = sealed.into_parts();
        // A structurally valid dek-wrap blob; its body is opaque to the gateway.
        // Distinct per (secret, version), so a stub KMS can answer each one.
        let mut wrapped = Header::v1(key().to_key_id()).encode().to_vec();
        wrapped.extend_from_slice(secret.as_bytes());
        wrapped.extend_from_slice(&version.to_be_bytes());
        wrapped.extend_from_slice(&[7u8; 40]);
        Sealed {
            ciphertext,
            wrapped,
            dek: *dek.expose(),
        }
    }

    impl Sealed {
        pub fn json(&self, secret: Uuid, version: u32) -> serde_json::Value {
            serde_json::json!({
                "secret_id": secret,
                "version": version,
                "key_id": key().to_string(),
                "ciphertext": B64.encode(&self.ciphertext),
                "wrapped_dek": B64.encode(&self.wrapped),
            })
        }

        /// The transit ciphertext the gateway sends to OpenBao to unwrap this DEK (base64 part).
        pub fn transit_ciphertext(&self) -> String {
            B64.encode(&self.wrapped[ls_envelope::header::HEADER_LEN..])
        }

        pub fn material(&self) -> Material {
            Material {
                ciphertext: self.ciphertext.clone(),
                wrapped_dek: WrappedDek::from_bytes(self.wrapped.clone()).unwrap(),
                sealed: None,
            }
        }
    }

    /// Serves one sealed version; counts fetches.
    pub struct FakeMaterial {
        pub sealed: Sealed,
        pub secret: Uuid,
        pub version: u32,
        pub fetches: AtomicUsize,
    }

    impl MaterialSource for FakeMaterial {
        fn fetch(
            &self,
            secret_id: Uuid,
            version: u32,
        ) -> BoxFuture<'_, Result<Material, MaterialError>> {
            self.fetches.fetch_add(1, Ordering::SeqCst);
            let found = secret_id == self.secret && version == self.version;
            Box::pin(async move {
                if found {
                    Ok(self.sealed.material())
                } else {
                    Err(MaterialError::NotFound)
                }
            })
        }
    }

    /// The service token of [`control_plane`].
    pub const TOKEN: &str = "test-only-gateway-service-token-0123456789";

    /// A control-plane client for no org yet, as an internal route's state holds it.
    pub fn control_plane(uri: &str) -> std::sync::Arc<ControlPlane> {
        let client = ControlPlane::new(uri.parse().unwrap(), Uuid::nil(), TOKEN.into());
        std::sync::Arc::new(client.unwrap())
    }

    /// The control plane answers the version's sealed material.
    pub async fn mount_material(
        server: &wiremock::MockServer,
        sealed: &Sealed,
        secret: Uuid,
        version: u32,
    ) {
        use wiremock::matchers::{method, path};
        wiremock::Mock::given(method("GET"))
            .and(path(format!(
                "/internal/v1/secrets/{secret}/versions/{version}/material"
            )))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_json(sealed.json(secret, version)),
            )
            .mount(server)
            .await;
    }

    /// Returns a fixed DEK (or an error) and counts unwrap calls.
    pub struct FakeKms {
        pub dek: Option<[u8; 32]>,
        pub calls: AtomicUsize,
    }

    impl FakeKms {
        /// A KMS that opens this version.
        pub fn opening(sealed: &Sealed) -> Self {
            Self {
                dek: Some(sealed.dek),
                calls: AtomicUsize::new(0),
            }
        }
    }

    impl Unwrapper for FakeKms {
        fn unwrap_dek<'a>(
            &'a self,
            _wrapped: &'a WrappedDek,
            binding: &'a Binding,
        ) -> BoxFuture<'a, Result<SecretKey32, WrapError>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let purpose_ok = binding.purpose == Purpose::DekWrap;
            Box::pin(async move {
                match self.dek {
                    Some(k) if purpose_ok => Ok(SecretKey32::from_bytes(k)),
                    Some(_) => Err(WrapError::Purpose),
                    None => Err(WrapError::Rejected { status: 500 }),
                }
            })
        }
    }
}

#[cfg(test)]
mod tests;
