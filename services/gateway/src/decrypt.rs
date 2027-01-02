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
mod tests {
    use super::testkit::*;
    use super::*;
    use ls_envelope::{BaoToken, OpenBaoTransit};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const ORG: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_000000000001);
    const SECRET: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_000000000002);
    const VALUE: &[u8] = b"canary-decrypt-3f9a1c";

    fn decryptor(sealed: Sealed, kms: Arc<dyn Unwrapper>) -> (Decryptor, Arc<FakeMaterial>) {
        let material = Arc::new(FakeMaterial {
            sealed,
            secret: SECRET,
            version: 1,
            fetches: AtomicUsize::new(0),
        });
        let d = Decryptor::new(
            ORG,
            material.clone(),
            kms,
            Arc::new(DekCache::new(CacheSettings::default())),
        );
        (d, material)
    }

    #[tokio::test]
    async fn decrypt_opens_and_caches_the_dek() {
        let sealed = seal(ORG, SECRET, 1, VALUE);
        let kms = Arc::new(FakeKms {
            dek: Some(sealed.dek),
            calls: AtomicUsize::new(0),
        });
        let (d, material) = decryptor(sealed, kms.clone());
        for _ in 0..3 {
            let v = d.decrypt(SECRET, 1).await.expect("decrypts");
            assert!(v.expose() == VALUE, "value mismatch");
        }
        assert_eq!(material.fetches.load(Ordering::SeqCst), 3);
        assert_eq!(
            kms.calls.load(Ordering::SeqCst),
            1,
            "DEK cached after first unwrap"
        );
        assert_eq!(d.cache().len(), 1);
    }

    #[tokio::test]
    async fn decrypt_failures_name_the_step_only() {
        let sealed = seal(ORG, SECRET, 1, VALUE);
        let kms = Arc::new(FakeKms {
            dek: None,
            calls: AtomicUsize::new(0),
        });
        let (d, _) = decryptor(sealed, kms);
        let e = d.decrypt(SECRET, 1).await.err().unwrap();
        assert_eq!(e, DecryptError::Unwrap(WrapError::Rejected { status: 500 }));
        assert!(d.cache().is_empty(), "nothing cached on failure");
        assert_eq!(
            d.decrypt(SECRET, 2).await.err(),
            Some(DecryptError::Material(MaterialError::NotFound))
        );

        // Wrong DEK: the AEAD refuses; the error says so and nothing more.
        let sealed = seal(ORG, SECRET, 1, VALUE);
        let kms = Arc::new(FakeKms {
            dek: Some([9u8; 32]),
            calls: AtomicUsize::new(0),
        });
        let (d, _) = decryptor(sealed, kms);
        let e = d.decrypt(SECRET, 1).await.err().unwrap();
        assert_eq!(e, DecryptError::Open);
        let text = format!("{e} {e:?}");
        assert!(!text.contains("canary"), "{text}");
    }

    #[tokio::test]
    async fn decrypt_under_another_org_fails() {
        let other = Uuid::from_u128(0x0197c1f0_0000_7000_8000_0000000000ff);
        let sealed = seal(other, SECRET, 1, VALUE);
        let kms = Arc::new(FakeKms {
            dek: Some(sealed.dek),
            calls: AtomicUsize::new(0),
        });
        let (d, _) = decryptor(sealed, kms);
        assert_eq!(d.decrypt(SECRET, 1).await.err(), Some(DecryptError::Open));
    }

    /// The real `OpenBaoTransit` client against a stub transit endpoint: the gateway token goes
    /// out on the decrypt call and the returned key opens the version.
    #[tokio::test]
    async fn decrypt_through_openbao_transit() {
        let sealed = seal(ORG, SECRET, 1, VALUE);
        let bao = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/transit/decrypt/gateway"))
            .and(header("X-Vault-Token", "gateway-bao-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": { "plaintext": B64.encode(sealed.dek) }
            })))
            .expect(1)
            .mount(&bao)
            .await;
        let transit = OpenBaoTransit::new(
            &bao.uri(),
            key(),
            BaoToken::new("gateway-bao-token".to_owned()),
        )
        .unwrap();
        let (d, _) = decryptor(sealed, Arc::new(transit));
        let v = d.decrypt(SECRET, 1).await.expect("decrypts");
        assert!(v.expose() == VALUE);
        let v = d.decrypt(SECRET, 1).await.expect("cached");
        assert!(v.expose() == VALUE);
    }

    #[tokio::test]
    async fn control_plane_client_sends_token_and_org_and_parses() {
        let sealed = seal(ORG, SECRET, 1, VALUE);
        let cp = MockServer::start().await;
        let token = "s".repeat(32);
        Mock::given(method("GET"))
            .and(path(format!(
                "/internal/v1/secrets/{SECRET}/versions/1/material"
            )))
            .and(header("authorization", format!("Bearer {token}").as_str()))
            .and(header(ORG_HEADER, ORG.to_string().as_str()))
            .respond_with(ResponseTemplate::new(200).set_body_json(sealed.json(SECRET, 1)))
            .mount(&cp)
            .await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&cp)
            .await;
        let client = ControlPlane::new(cp.uri().parse().unwrap(), ORG, token.into()).unwrap();
        let m = client.fetch(SECRET, 1).await.expect("material");
        assert_eq!(m.ciphertext, sealed.ciphertext);
        assert_eq!(
            client.fetch(SECRET, 2).await.err(),
            Some(MaterialError::NotFound)
        );
    }

    #[tokio::test]
    async fn a_token_being_replaced_is_accepted_but_never_presented() {
        let cp = MockServer::start().await;
        let (new, old) = ("n".repeat(32), "o".repeat(32));
        Mock::given(header("authorization", format!("Bearer {new}").as_str()))
            .respond_with(ResponseTemplate::new(404))
            .expect(1)
            .mount(&cp)
            .await;
        let client = ControlPlane::new(cp.uri().parse().unwrap(), ORG, new.clone().into())
            .unwrap()
            .accepting(vec![old.clone().into()])
            .for_org(ORG);
        assert!(client.is_service_token(&new));
        assert!(client.is_service_token(&old));
        assert!(!client.is_service_token(&"x".repeat(32)));
        assert!(!client.is_service_token(""));
        assert_eq!(
            client.fetch(SECRET, 1).await.err(),
            Some(MaterialError::NotFound)
        );
    }

    #[tokio::test]
    async fn signed_calls_move_the_token_and_carry_sigv4() {
        let cp = MockServer::start().await;
        let token = "t".repeat(32);
        // Signed: SigV4 owns Authorization, the service token rides in its own header.
        Mock::given(method("POST"))
            .and(path("/internal/v1/x"))
            .and(header(SIGNED_TOKEN_HEADER, format!("Bearer {token}").as_str()))
            .and(header(ORG_HEADER, ORG.to_string().as_str()))
            .and(header("content-type", "application/json"))
            .and(wiremock::matchers::header_exists("x-amz-date"))
            .and(wiremock::matchers::header_exists("x-amz-content-sha256"))
            .and(wiremock::matchers::header_regex(
                "authorization",
                "^AWS4-HMAC-SHA256 Credential=AKID/[0-9]{8}/us-east-1/lambda/aws4_request, SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date, Signature=[0-9a-f]{64}$",
            ))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&cp)
            .await;
        let signer =
            AwsSigner::new("AKID".into(), "secret".into(), None, "us-east-1", "lambda").unwrap();
        let client = ControlPlane::new(cp.uri().parse().unwrap(), ORG, token.clone().into())
            .unwrap()
            .with_sigv4(Arc::new(signer));
        let (status, _) = client
            .internal_post_json("/internal/v1/x", b"{}".to_vec(), 1024)
            .await
            .unwrap();
        assert_eq!(status, 204);
    }

    /// The API answers only once its database is awake: a call that waits for that is answered, and the wait is longer
    /// than the API's own.
    #[tokio::test]
    async fn a_call_waits_for_an_api_that_is_waking() {
        let cp = MockServer::start().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(ResponseTemplate::new(204).set_delay(Duration::from_millis(700)))
            .mount(&cp)
            .await;
        let ask = |c: ControlPlane| async move {
            c.internal_post_json("/internal/v1/x", b"{}".to_vec(), 1024)
                .await
        };
        let hurried = client(&cp).with_timeout(Duration::from_millis(100));
        assert!(ask(hurried.unwrap()).await.is_err());
        let (status, _) = ask(client(&cp).waiting_for_wake().unwrap()).await.unwrap();
        assert_eq!(status, 204);
        assert!(
            WAKING_API_TIMEOUT > ls_control_plane::db::PoolSettings::on_demand().acquire_timeout
        );
    }

    fn client(cp: &MockServer) -> ControlPlane {
        ControlPlane::new(cp.uri().parse().unwrap(), ORG, "t".repeat(32).into()).unwrap()
    }

    #[tokio::test]
    async fn a_call_the_platform_had_no_run_for_is_sent_again() {
        let cp = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(429).set_body_string("{}"))
            .up_to_n_times(2)
            .mount(&cp)
            .await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&cp)
            .await;
        let answer = client(&cp)
            .internal_post_json("/internal/v1/x", b"{}".to_vec(), 1024)
            .await;
        assert_eq!(answer.unwrap().0, 204);
        assert_eq!(cp.received_requests().await.unwrap().len(), 3);
    }

    #[tokio::test]
    async fn a_platform_that_stays_busy_is_unavailable_and_the_apis_own_429_stands() {
        let busy = MockServer::start().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(ResponseTemplate::new(429))
            .expect(1 + BUSY_WAITS.len() as u64)
            .mount(&busy)
            .await;
        let answer = client(&busy)
            .internal_post_json("/internal/v1/x", b"{}".to_vec(), 1024)
            .await;
        assert_eq!(answer.err(), Some(Internal::Unavailable));

        let own = MockServer::start().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(ResponseTemplate::new(429).set_body_raw("{}", "application/problem+json"))
            .expect(1)
            .mount(&own)
            .await;
        let answer = client(&own)
            .internal_post_json("/internal/v1/x", b"{}".to_vec(), 1024)
            .await;
        assert_eq!(answer.unwrap().0, 429);
    }

    #[test]
    fn material_must_answer_the_question_asked() {
        let sealed = seal(ORG, SECRET, 1, VALUE);
        let ok = sealed.json(SECRET, 1).to_string();
        assert!(parse_material(ok.as_bytes(), SECRET, 1).is_ok());
        assert_eq!(
            parse_material(ok.as_bytes(), SECRET, 2).err(),
            Some(MaterialError::BadResponse)
        );
        let mut wrong_key = sealed.json(SECRET, 1);
        wrong_key["key_id"] = "other:v1".into();
        assert_eq!(
            parse_material(wrong_key.to_string().as_bytes(), SECRET, 1).err(),
            Some(MaterialError::BadResponse)
        );
        assert_eq!(
            parse_material(b"{}", SECRET, 1).err(),
            Some(MaterialError::BadResponse)
        );
    }

    fn data_key(byte: u8) -> DataKey {
        DataKey::from_parts(
            ls_envelope::KeyId([byte; 16]),
            SecretKey32::from_bytes([byte; 32]),
        )
    }

    #[test]
    fn cache_expires_after_ttl_and_drops_the_key() {
        let cache = DekCache::new(CacheSettings {
            ttl: Duration::from_secs(60),
            max_entries: 10,
        });
        let t0 = Instant::now();
        let weak = Arc::downgrade(&cache.insert_at(SECRET, 1, data_key(1), t0));
        assert!(
            cache
                .get_at(SECRET, 1, t0 + Duration::from_secs(59))
                .is_some()
        );
        assert!(weak.upgrade().is_some());
        assert!(
            cache
                .get_at(SECRET, 1, t0 + Duration::from_secs(60))
                .is_none()
        );
        // Evicted and no other holder: the DataKey (and its zeroize-on-drop key) is gone.
        assert!(weak.upgrade().is_none(), "evicted key still alive");
        assert!(cache.is_empty());

        let weak = Arc::downgrade(&cache.insert_at(SECRET, 2, data_key(2), t0));
        assert_eq!(cache.purge_at(t0 + Duration::from_secs(61)), 1);
        assert!(weak.upgrade().is_none());
    }

    #[test]
    fn cache_is_bounded_and_evicts_oldest() {
        let cache = DekCache::new(CacheSettings {
            ttl: Duration::from_secs(60),
            max_entries: 2,
        });
        let t0 = Instant::now();
        let first = Arc::downgrade(&cache.insert_at(SECRET, 1, data_key(1), t0));
        cache.insert_at(SECRET, 2, data_key(2), t0 + Duration::from_secs(1));
        cache.insert_at(SECRET, 3, data_key(3), t0 + Duration::from_secs(2));
        assert_eq!(cache.len(), 2);
        assert!(first.upgrade().is_none(), "oldest evicted and dropped");
        assert!(
            cache
                .get_at(SECRET, 1, t0 + Duration::from_secs(3))
                .is_none()
        );
        assert!(
            cache
                .get_at(SECRET, 3, t0 + Duration::from_secs(3))
                .is_some()
        );
    }

    #[test]
    fn cache_disabled_keeps_nothing() {
        let cache = DekCache::new(CacheSettings {
            ttl: Duration::ZERO,
            max_entries: 10,
        });
        let weak = Arc::downgrade(&cache.insert(SECRET, 1, data_key(1)));
        assert!(cache.is_empty());
        assert!(weak.upgrade().is_none());
    }

    #[tokio::test]
    async fn sweeper_purges_expired_entries() {
        let cache = Arc::new(DekCache::new(CacheSettings {
            ttl: Duration::from_millis(20),
            max_entries: 10,
        }));
        let weak = Arc::downgrade(&cache.insert(SECRET, 1, data_key(1)));
        let h = cache.spawn_sweeper(Duration::from_millis(10));
        tokio::time::sleep(Duration::from_millis(100)).await;
        h.abort();
        assert!(cache.is_empty());
        assert!(weak.upgrade().is_none());
    }

    /// t7: a version sealed in the browser opens through the seal key: the KMS unwraps the seal
    /// key's private half for (org, environment, 0), which opens the HPKE-sealed data key.
    #[tokio::test]
    async fn opens_a_browser_sealed_version() {
        opens_sealed(SealKeyKind::XWing).await;
    }

    /// Versions sealed to a key made before X-Wing (X25519, `alg_id` 3) still open.
    #[tokio::test]
    async fn opens_a_version_sealed_to_an_older_x25519_key() {
        opens_sealed(SealKeyKind::X25519).await;
    }

    async fn opens_sealed(kind: SealKeyKind) {
        use ls_envelope::{KeyId, seal_dek_hpke, seal_version};
        const ENV: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_0000000000e1);
        let private = [5u8; 32];
        let public =
            SealPrivateKey::from_secret(kind, SecretKey32::from_bytes(private)).public_key();
        let payload = Binding {
            org_id: *ORG.as_bytes(),
            secret_id: *SECRET.as_bytes(),
            version: 1,
            purpose: Purpose::SecretPayload,
        };
        let (ciphertext, dek) = seal_version(&payload, &SecretBytes::new(VALUE.to_vec()))
            .unwrap()
            .into_parts();
        let seal_id = Uuid::new_v4();
        let wrap = Binding {
            purpose: Purpose::DekWrap,
            ..payload
        };
        let blob = seal_dek_hpke(&dek, &public, KeyId(*seal_id.as_bytes()), &wrap).unwrap();
        let json = |key_id: String| {
            serde_json::json!({
                "secret_id": SECRET,
                "version": 1,
                "key_id": key_id,
                "ciphertext": B64.encode(&ciphertext),
                "wrapped_dek": B64.encode(&blob),
                "seal_key": {
                    "environment_id": ENV,
                    "wrap_key_id": key().to_string(),
                    "wrapped_key": B64.encode(seal(ORG, ENV, 0, b"x").wrapped),
                },
            })
            .to_string()
        };
        let good = json(format!("seal:{seal_id}"));
        // The row's key id must name the seal key in the HPKE header, and a seal key is required.
        assert!(
            parse_material(
                json("seal:00000000-0000-4000-8000-000000000000".into()).as_bytes(),
                SECRET,
                1
            )
            .is_err()
        );
        let mut no_key: serde_json::Value = serde_json::from_str(&good).unwrap();
        no_key.as_object_mut().unwrap().remove("seal_key");
        assert!(parse_material(no_key.to_string().as_bytes(), SECRET, 1).is_err());

        struct One(String);
        impl MaterialSource for One {
            fn fetch(&self, s: Uuid, v: u32) -> BoxFuture<'_, Result<Material, MaterialError>> {
                Box::pin(async move { parse_material(self.0.as_bytes(), s, v) })
            }
        }
        /// Hands back the seal private key, only for the environment binding at version 0.
        struct SealKms([u8; 32], AtomicUsize);
        impl Unwrapper for SealKms {
            fn unwrap_dek<'a>(
                &'a self,
                _w: &'a WrappedDek,
                b: &'a Binding,
            ) -> BoxFuture<'a, Result<SecretKey32, WrapError>> {
                self.1.fetch_add(1, Ordering::SeqCst);
                let ok = b.org_id == *ORG.as_bytes()
                    && b.secret_id == *ENV.as_bytes()
                    && b.version == 0
                    && b.purpose == Purpose::DekWrap;
                let key = self.0;
                Box::pin(async move {
                    if ok {
                        Ok(SecretKey32::from_bytes(key))
                    } else {
                        Err(WrapError::Rejected { status: 400 })
                    }
                })
            }
        }
        let kms = Arc::new(SealKms(private, AtomicUsize::new(0)));
        let d = Decryptor::new(
            ORG,
            Arc::new(One(good.clone())),
            kms.clone(),
            Arc::new(DekCache::new(CacheSettings::default())),
        );
        assert_eq!(d.decrypt(SECRET, 1).await.unwrap().expose(), VALUE);
        // Cached: a second read does not unwrap again.
        assert_eq!(d.decrypt(SECRET, 1).await.unwrap().expose(), VALUE);
        assert_eq!(kms.1.load(Ordering::SeqCst), 1);

        // Another seal private key cannot open it.
        let wrong = Decryptor::new(
            ORG,
            Arc::new(One(good)),
            Arc::new(SealKms([6u8; 32], AtomicUsize::new(0))),
            Arc::new(DekCache::new(CacheSettings::default())),
        );
        assert_eq!(
            wrong.decrypt(SECRET, 1).await.err(),
            Some(DecryptError::Open)
        );
    }
}
