//! `POST /v1/kms/keys/{key_id}/{operation}`: an agent uses a Locksmith KMS key without ever
//! holding it.
//!
//! `key_id` is the key's public id (`kms_...`), the id the console and the API show; the
//! internal uuid still works for older callers. Anything else is a `404 key_not_found` before the
//! control plane is asked. New tokens name [`ls_kms::token_key_id`] of the public id in their
//! header, never the uuid; tokens made before still open and verify.
//!
//! The control plane only wraps key versions; the gateway is the only place a version is
//! unwrapped, exactly as for secret data keys. Order of checks: agent token, operation name, body
//! shape and sizes, then the key's material from the control plane
//! (`GET /internal/v1/kms/keys/{key_id}/material?agent_id=`), which names the key's state and the
//! agent's live grant. A key of another org is a `404`. A refused use (no grant, an operation the
//! grant or the spec does not allow, a disabled key or one pending deletion) is answered `403`
//! with a fixed reason and recorded as `kms.used` with outcome `denied`. Only then are the
//! versions the operation needs (the primary, the one a token names, or both: never the whole
//! history) unwrapped with the gateway's own KMS credential (binding: the org, the key id, the
//! version, purpose `dek-wrap`), the operation runs in memory, and the seeds are dropped
//! (zeroized) when the handler returns.
//!
//! Every success appends `kms.used` before the answer is sent, retried like the relay's outcome
//! event; when the ledger does not take it, the result is withheld (`500 audit_failed`): no use of
//! a key is unrecorded. Events carry the key, the operation, the version and the outcome, never
//! a plaintext, a message, a signature or a key. Answers are `Cache-Control: no-store`.

use std::sync::Arc;

use crate::decrypt::BoxFuture;
use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use ls_envelope::{Binding, Purpose, WrappedDek};
use ls_kms::{KeyMaterial, KeyRing, KeySpec, KmsError, Operation};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tracing::Instrument as _;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::decrypt::{ControlPlane, Internal};
use crate::relay::{Relay, error};

/// Largest request body: a 64 KiB input in base64 plus a signature and a context.
pub const MAX_BODY: usize = 128 * 1024;
/// Largest material answer. The control plane sends at most two versions (the primary and the one
/// a token names), so this never grows with a key's history.
const MAX_MATERIAL: usize = 64 * 1024;

/// A key's state and the agent's grant, as the control plane answers it.
#[derive(Debug, Clone, Deserialize)]
pub struct KmsMaterial {
    pub key_id: Uuid,
    /// The key's public id. Absent only from a control plane older than this gateway: its
    /// tokens then keep naming the uuid.
    #[serde(default)]
    pub public_id: Option<String>,
    pub spec: String,
    pub state: String,
    pub primary_version: u32,
    pub min_version: u32,
    pub operations: Vec<String>,
    /// The workspace used all the key operations its plan allows this month.
    #[serde(default)]
    pub operations_limit_reached: bool,
    pub versions: Vec<KmsVersion>,
}

/// One wrapped version.
#[derive(Debug, Clone, Deserialize)]
pub struct KmsVersion {
    pub version: u32,
    pub wrap_key_id: String,
    /// Base64 of the wrapped seed.
    pub wrapped_key: String,
    /// Base64 of the private key encrypted under the seed, for the specs that keep one (RSA).
    #[serde(default)]
    pub sealed_private_key: Option<String>,
}

/// One use of a key, for the ledger (`kms.used`).
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct KmsUse {
    pub agent_id: Uuid,
    pub key_id: Uuid,
    pub operation: &'static str,
    /// `ok`, `denied` or `error`.
    pub outcome: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_version: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
}

/// Why recording a use failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordError {
    /// The control plane refused it; retrying will not help.
    Rejected,
    /// Not reachable now.
    Unavailable,
}

/// A key as the agent named it: its public id or its uuid. Checked before anything is asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyRef {
    Public(String),
    Uuid(Uuid),
}

impl KeyRef {
    /// `kms_` and 14 to 32 ASCII letters and digits, or a uuid. Anything else names no key.
    pub fn parse(s: &str) -> Option<Self> {
        if let Some(tail) = s.strip_prefix("kms_") {
            return ((14..=32).contains(&tail.len())
                && tail.bytes().all(|b| b.is_ascii_alphanumeric()))
            .then(|| Self::Public(s.to_owned()));
        }
        Uuid::parse_str(s).ok().map(Self::Uuid)
    }

    /// Whether the control plane's answer is about this key.
    fn names(&self, m: &KmsMaterial) -> bool {
        match self {
            Self::Uuid(id) => m.key_id == *id,
            Self::Public(p) => m.public_id.as_deref() == Some(p.as_str()),
        }
    }
}

impl std::fmt::Display for KeyRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Public(p) => f.write_str(p),
            Self::Uuid(u) => write!(f, "{u}"),
        }
    }
}

/// Where the gateway reads key material and records uses: the control plane in production.
pub trait KmsSource: Send + Sync {
    fn material(
        &self,
        key: KeyRef,
        agent_id: Uuid,
        version: Option<u32>,
    ) -> BoxFuture<'_, Result<KmsMaterial, Internal>>;
    fn record(&self, use_: KmsUse) -> BoxFuture<'_, Result<(), RecordError>>;
}

impl KmsSource for ControlPlane {
    fn material(
        &self,
        key: KeyRef,
        agent_id: Uuid,
        version: Option<u32>,
    ) -> BoxFuture<'_, Result<KmsMaterial, Internal>> {
        Box::pin(async move {
            // `key` is a uuid or `kms_` and letters and digits: safe in a path as it is.
            let mut path = format!("internal/v1/kms/keys/{key}/material?agent_id={agent_id}");
            if let Some(v) = version {
                path.push_str(&format!("&version={v}"));
            }
            let body = self.internal_get(&path, MAX_MATERIAL).await?;
            serde_json::from_slice(&body).map_err(|_| Internal::BadResponse)
        })
    }

    fn record(&self, use_: KmsUse) -> BoxFuture<'_, Result<(), RecordError>> {
        Box::pin(async move {
            let body = serde_json::to_vec(&use_).map_err(|_| RecordError::Rejected)?;
            match self
                .internal_post_json("internal/v1/kms/events", body, 4096)
                .await
            {
                Ok((status, _)) if (200..300).contains(&status) => Ok(()),
                Ok((status, _)) if status >= 500 => Err(RecordError::Unavailable),
                Ok(_) => Err(RecordError::Rejected),
                Err(Internal::Unavailable) => Err(RecordError::Unavailable),
                Err(_) => Err(RecordError::Rejected),
            }
        })
    }
}

/// The request body. Byte fields are standard base64. Every field is wiped when it is dropped.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct OpRequest {
    #[serde(default)]
    plaintext: Option<String>,
    #[serde(default)]
    ciphertext: Option<String>,
    /// Encryption context: bound to the ciphertext, needed again to decrypt.
    #[serde(default)]
    context: Option<String>,
    /// For `re_encrypt`: the context of the new ciphertext (default: `context`).
    #[serde(default)]
    new_context: Option<String>,
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    signature: Option<String>,
    #[serde(default)]
    mac: Option<String>,
}

impl Drop for OpRequest {
    fn drop(&mut self) {
        let fields = [
            &mut self.plaintext,
            &mut self.ciphertext,
            &mut self.context,
            &mut self.new_context,
            &mut self.message,
            &mut self.signature,
            &mut self.mac,
        ];
        for v in fields.into_iter().flatten() {
            v.zeroize();
        }
    }
}

/// A refusal: status, slug and the ledger reason (when the use is recorded).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Refusal {
    status: StatusCode,
    slug: &'static str,
    outcome: &'static str,
    reason: Option<&'static str>,
}

const fn refusal(
    status: StatusCode,
    slug: &'static str,
    outcome: &'static str,
    reason: Option<&'static str>,
) -> Refusal {
    Refusal {
        status,
        slug,
        outcome,
        reason,
    }
}

const NO_GRANT: Refusal = refusal(
    StatusCode::FORBIDDEN,
    "no_grant",
    "denied",
    Some("no_grant"),
);
const OP_NOT_ALLOWED: Refusal = refusal(
    StatusCode::FORBIDDEN,
    "operation_not_allowed",
    "denied",
    Some("operation_not_allowed"),
);
const KEY_DISABLED: Refusal = refusal(
    StatusCode::FORBIDDEN,
    "key_disabled",
    "denied",
    Some("key_disabled"),
);
const KEY_PENDING_DELETION: Refusal = refusal(
    StatusCode::FORBIDDEN,
    "key_pending_deletion",
    "denied",
    Some("key_pending_deletion"),
);
const OPERATIONS_LIMIT: Refusal = refusal(
    StatusCode::TOO_MANY_REQUESTS,
    "operations_limit",
    "denied",
    Some("operations_limit"),
);
const KEY_SERVICE: Refusal = refusal(
    StatusCode::BAD_GATEWAY,
    "key_service_error",
    "error",
    Some("key_service"),
);

/// The ledger reason and answer for an operation's own failure.
fn kms_refusal(e: KmsError) -> Refusal {
    match e {
        KmsError::VersionRetired => refusal(
            StatusCode::BAD_REQUEST,
            "version_retired",
            "error",
            Some("version_retired"),
        ),
        KmsError::Integrity => refusal(
            StatusCode::BAD_REQUEST,
            "integrity_check_failed",
            "error",
            Some("integrity"),
        ),
        KmsError::Rng => KEY_SERVICE,
        KmsError::Unsupported => OP_NOT_ALLOWED,
        KmsError::TooLarge => refusal(
            StatusCode::PAYLOAD_TOO_LARGE,
            "too_large",
            "error",
            Some("bad_input"),
        ),
        KmsError::Malformed
        | KmsError::WrongKey
        | KmsError::VersionUnavailable
        | KmsError::BadPublicKey => refusal(
            StatusCode::BAD_REQUEST,
            "bad_token",
            "error",
            Some("bad_input"),
        ),
    }
}

fn no_store(mut r: Response, request_id: &str) -> Response {
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Ok(v) = HeaderValue::from_str(request_id) {
        r.headers_mut().insert("x-request-id", v);
    }
    r
}

fn bad_request(reason: &'static str, request_id: &str) -> Response {
    let mut r = (
        StatusCode::BAD_REQUEST,
        Json(json!({"error": "bad_request", "reason": reason, "request_id": request_id})),
    )
        .into_response();
    if let Ok(v) = HeaderValue::from_str(request_id) {
        r.headers_mut().insert("x-request-id", v);
    }
    r
}

/// A base64 field, decoded. `Err` names the field.
fn field(v: &Option<String>, name: &'static str) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    match v {
        Some(s) => {
            let mut out = Zeroizing::new(Vec::with_capacity(s.len()));
            B64.decode_vec(s, &mut out).map_err(|_| name)?;
            Ok(out)
        }
        None => Err(name),
    }
}

fn optional(v: &Option<String>, name: &'static str) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    match v {
        Some(_) => field(v, name),
        None => Ok(Zeroizing::new(Vec::new())),
    }
}

fn empty() -> Zeroizing<Vec<u8>> {
    Zeroizing::new(Vec::new())
}

/// Standard base64 of a secret, in a buffer that is wiped when dropped.
fn b64_secret(bytes: &[u8]) -> Zeroizing<String> {
    let mut s = Zeroizing::new(String::with_capacity(bytes.len().div_ceil(3) * 4));
    B64.encode_string(bytes, &mut s);
    s
}

/// The inputs an operation needs, decoded and size-checked before any key is fetched.
struct Inputs {
    data: Zeroizing<Vec<u8>>,
    context: Zeroizing<Vec<u8>>,
    new_context: Zeroizing<Vec<u8>>,
    token: Zeroizing<Vec<u8>>,
}

fn inputs(op: Operation, req: &OpRequest) -> Result<Inputs, &'static str> {
    let context = optional(&req.context, "context")?;
    let new_context = match &req.new_context {
        Some(_) => optional(&req.new_context, "new_context")?,
        None => context.clone(),
    };
    if context.len() > ls_kms::MAX_CONTEXT || new_context.len() > ls_kms::MAX_CONTEXT {
        return Err("context_too_large");
    }
    let (data, token) = match op {
        Operation::Encrypt => (field(&req.plaintext, "plaintext")?, empty()),
        Operation::Decrypt | Operation::ReEncrypt => {
            (empty(), field(&req.ciphertext, "ciphertext")?)
        }
        Operation::GenerateDataKey => (empty(), empty()),
        Operation::Sign | Operation::GenerateMac => (field(&req.message, "message")?, empty()),
        Operation::Verify => (
            field(&req.message, "message")?,
            field(&req.signature, "signature")?,
        ),
        Operation::VerifyMac => (field(&req.message, "message")?, field(&req.mac, "mac")?),
    };
    if data.len() > ls_kms::MAX_PLAINTEXT.max(ls_kms::MAX_MESSAGE) {
        return Err("input_too_large");
    }
    Ok(Inputs {
        data,
        context,
        new_context,
        token,
    })
}

/// Whether the key and the grant allow `op` now; the refusal otherwise.
fn allowed(m: &KmsMaterial, spec: KeySpec, op: Operation) -> Result<(), Refusal> {
    match m.state.as_str() {
        "enabled" => {}
        "pending_deletion" => return Err(KEY_PENDING_DELETION),
        _ => return Err(KEY_DISABLED),
    }
    if m.operations.is_empty() {
        return Err(NO_GRANT);
    }
    if !spec.supports(op) || !m.operations.iter().any(|o| o == op.as_str()) {
        return Err(OP_NOT_ALLOWED);
    }
    if m.operations_limit_reached {
        return Err(OPERATIONS_LIMIT);
    }
    if m.versions.is_empty() {
        return Err(NO_GRANT);
    }
    Ok(())
}

/// A JSON answer that holds a secret (a plaintext or a data key): written straight into a buffer
/// that is wiped when dropped, never through a `serde_json::Value`.
#[derive(Serialize)]
struct SecretAnswer<'a> {
    plaintext: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    ciphertext: Option<&'a str>,
    key_version: u32,
}

fn secret_body(a: &SecretAnswer<'_>) -> Result<Zeroizing<Vec<u8>>, KmsError> {
    let mut out = Zeroizing::new(Vec::with_capacity(
        a.plaintext.len() + a.ciphertext.map_or(0, str::len) + 64,
    ));
    serde_json::to_writer(&mut *out, a).map_err(|_| KmsError::Rng)?;
    Ok(out)
}

fn public_body(v: &Value) -> Result<Zeroizing<Vec<u8>>, KmsError> {
    serde_json::to_vec(v)
        .map(Zeroizing::new)
        .map_err(|_| KmsError::Rng)
}

/// The version a ciphertext, signature or MAC names, when its header parses.
fn token_version(token: &[u8]) -> Option<u32> {
    ls_kms::TokenHeader::parse(token)
        .ok()
        .map(|h| h.key_version)
}

/// The versions `op` needs: the primary to seal, sign or MAC; the token's to open or verify;
/// both to re-encrypt. Nothing else is unwrapped.
fn needed_versions(op: Operation, primary: u32, token: Option<u32>) -> Vec<u32> {
    let mut v = match op {
        Operation::Encrypt
        | Operation::GenerateDataKey
        | Operation::Sign
        | Operation::GenerateMac => vec![primary],
        Operation::Decrypt | Operation::Verify | Operation::VerifyMac => {
            token.into_iter().collect()
        }
        Operation::ReEncrypt => std::iter::once(primary).chain(token).collect(),
    };
    v.sort_unstable();
    v.dedup();
    v
}

/// Run `op`. The answer is JSON with base64 byte fields; plaintexts leave only in the answer, and
/// every copy of one on the way is wiped.
fn run(
    ring: &KeyRing,
    op: Operation,
    inp: &Inputs,
) -> Result<(Zeroizing<Vec<u8>>, Option<u32>), KmsError> {
    let primary = ring.primary_version();
    Ok(match op {
        Operation::Encrypt => {
            let ct = ring.encrypt(&inp.data, &inp.context)?;
            (
                public_body(&json!({"ciphertext": B64.encode(ct), "key_version": primary}))?,
                Some(primary),
            )
        }
        Operation::Decrypt => {
            let d = ring.decrypt(&inp.token, &inp.context)?;
            let pt = b64_secret(d.plaintext.expose());
            (
                secret_body(&SecretAnswer {
                    plaintext: &pt,
                    ciphertext: None,
                    key_version: d.key_version,
                })?,
                Some(d.key_version),
            )
        }
        Operation::ReEncrypt => {
            let ct = ring.re_encrypt(&inp.token, &inp.context, &inp.new_context)?;
            (
                public_body(&json!({
                    "ciphertext": B64.encode(ct),
                    "key_version": primary,
                    "source_key_version": token_version(&inp.token),
                }))?,
                Some(primary),
            )
        }
        Operation::GenerateDataKey => {
            let k = ring.generate_data_key(&inp.context)?;
            let pt = b64_secret(k.plaintext.expose());
            let ct = B64.encode(&k.ciphertext);
            (
                secret_body(&SecretAnswer {
                    plaintext: &pt,
                    ciphertext: Some(&ct),
                    key_version: k.key_version,
                })?,
                Some(k.key_version),
            )
        }
        Operation::Sign => {
            let sig = ring.sign(&inp.data)?;
            (
                public_body(&json!({"signature": B64.encode(sig), "key_version": primary}))?,
                Some(primary),
            )
        }
        Operation::GenerateMac => {
            let mac = ring.generate_mac(&inp.data)?;
            (
                public_body(&json!({"mac": B64.encode(mac), "key_version": primary}))?,
                Some(primary),
            )
        }
        Operation::Verify => {
            let valid = ring.verify(&inp.data, &inp.token)?;
            let v = token_version(&inp.token);
            (public_body(&json!({"valid": valid, "key_version": v}))?, v)
        }
        Operation::VerifyMac => {
            let valid = ring.verify_mac(&inp.data, &inp.token)?;
            let v = token_version(&inp.token);
            (public_body(&json!({"valid": valid, "key_version": v}))?, v)
        }
    })
}

/// Unwrap the versions in `needed` that the answer carries into a ring: one key-service call per
/// version, at most two. Any failure is a key-service error: the material came from the control
/// plane, not from the agent.
async fn ring(
    relay: &Relay,
    m: &KmsMaterial,
    spec: KeySpec,
    needed: &[u32],
) -> Result<KeyRing, ()> {
    let org = relay.decryptor().org_id();
    let unwrapper = relay.decryptor().unwrapper();
    let mut ring = match &m.public_id {
        Some(p) => KeyRing::new(
            ls_kms::token_key_id(p),
            spec,
            m.primary_version,
            m.min_version,
        )
        .also_reading(*m.key_id.as_bytes()),
        None => KeyRing::new(*m.key_id.as_bytes(), spec, m.primary_version, m.min_version),
    };
    for v in m.versions.iter().filter(|v| needed.contains(&v.version)) {
        let blob = B64.decode(&v.wrapped_key).map_err(|_| ())?;
        let wrapped = WrappedDek::from_bytes(blob).map_err(|_| ())?;
        if wrapped.key_id().to_string() != v.wrap_key_id {
            return Err(());
        }
        let binding = Binding {
            org_id: *org.as_bytes(),
            secret_id: *m.key_id.as_bytes(),
            version: v.version,
            purpose: Purpose::DekWrap,
        };
        let seed = unwrapper
            .unwrap_dek(&wrapped, &binding)
            .await
            .map_err(|_| ())?;
        let sealed = match &v.sealed_private_key {
            Some(s) => Some(B64.decode(s).map_err(|_| ())?),
            None => None,
        };
        let material = KeyMaterial::from_stored(spec, seed, sealed.as_deref()).map_err(|_| ())?;
        ring.insert(v.version, material).map_err(|_| ())?;
    }
    Ok(ring)
}

/// Append the use, retried like the relay's outcome event. `false`: not recorded.
async fn record(relay: &Relay, kms: &dyn KmsSource, use_: KmsUse) -> bool {
    let opts = relay.options();
    let mut wait = opts.outcome_retry_backoff;
    for try_no in 0..=opts.outcome_retries {
        match kms.record(use_.clone()).await {
            Ok(()) => return true,
            Err(RecordError::Rejected) => break,
            Err(RecordError::Unavailable) => {
                if try_no < opts.outcome_retries {
                    tokio::time::sleep(wait).await;
                    wait = wait.saturating_mul(2);
                }
            }
        }
    }
    tracing::error!(operation = use_.operation, "kms.used not appended");
    false
}

/// The handler. See the module docs for the order of checks.
pub async fn handle(
    relay: Arc<Relay>,
    key: &str,
    operation: &str,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let request_id = Uuid::new_v4().to_string();
    let Some(kms) = relay.kms().cloned() else {
        return error(StatusCode::SERVICE_UNAVAILABLE, "unavailable", &request_id);
    };
    let agent = match relay.auth().authenticate(&headers).await {
        Ok(a) => a,
        Err(e) => {
            tracing::info!(reason = e.as_str(), "kms: agent token refused");
            return crate::relay::auth_refused(e, &request_id);
        }
    };
    let Some(op) = Operation::parse(operation) else {
        return error(StatusCode::NOT_FOUND, "unknown_operation", &request_id);
    };
    let Some(key) = KeyRef::parse(key) else {
        return error(StatusCode::NOT_FOUND, "key_not_found", &request_id);
    };
    let req: OpRequest = if body.iter().all(u8::is_ascii_whitespace) {
        OpRequest::default()
    } else {
        match serde_json::from_slice(&body) {
            Ok(r) => r,
            Err(_) => return bad_request("body", &request_id),
        }
    };
    let inp = match inputs(op, &req) {
        Ok(i) => i,
        Err(reason) => return bad_request(reason, &request_id),
    };
    let asked = match op {
        Operation::Decrypt | Operation::ReEncrypt | Operation::Verify | Operation::VerifyMac => {
            token_version(&inp.token)
        }
        _ => None,
    };
    let m = match kms.material(key.clone(), agent.agent_id, asked).await {
        Ok(m) if key.names(&m) => m,
        Ok(_) => return error(StatusCode::BAD_GATEWAY, "key_service_error", &request_id),
        Err(Internal::NotFound) => {
            return error(StatusCode::NOT_FOUND, "key_not_found", &request_id);
        }
        Err(Internal::Denied) | Err(Internal::BadResponse) => {
            return error(StatusCode::BAD_GATEWAY, "key_service_error", &request_id);
        }
        Err(Internal::Unavailable) => {
            return error(StatusCode::SERVICE_UNAVAILABLE, "unavailable", &request_id);
        }
    };
    let key_id = m.key_id;
    let use_of = |r: &Refusal, version: Option<u32>| KmsUse {
        agent_id: agent.agent_id,
        key_id,
        operation: op.as_str(),
        outcome: r.outcome,
        key_version: version,
        reason: r.reason,
    };
    let refuse = |r: Refusal, version: Option<u32>| {
        let relay = relay.clone();
        let kms = kms.clone();
        let ev = use_of(&r, version);
        let request_id = request_id.clone();
        async move {
            // A refusal is answered whether or not the ledger took it: nothing was released.
            record(&relay, kms.as_ref(), ev).await;
            no_store(error(r.status, r.slug, &request_id), &request_id)
        }
    };
    let Some(spec) = KeySpec::parse(&m.spec) else {
        return refuse(KEY_SERVICE, None).await;
    };
    if let Err(r) = allowed(&m, spec, op) {
        return refuse(r, None).await;
    }
    let needed = needed_versions(op, m.primary_version, asked);
    let Ok(ring) = ring(&relay, &m, spec, &needed).await else {
        tracing::error!("kms: a key version did not unwrap");
        return refuse(KEY_SERVICE, None).await;
    };
    let (answer, version) = match run(&ring, op, &inp) {
        Ok(a) => a,
        Err(e) => {
            return refuse(kms_refusal(e), token_version(&inp.token)).await;
        }
    };
    drop(ring);
    let ok = KmsUse {
        agent_id: agent.agent_id,
        key_id,
        operation: op.as_str(),
        outcome: "ok",
        key_version: version,
        reason: None,
    };
    if !record(&relay, kms.as_ref(), ok).await {
        return no_store(
            error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "audit_failed",
                &request_id,
            ),
            &request_id,
        );
    }
    let body = Bytes::copy_from_slice(&answer);
    drop(answer);
    no_store(
        (
            StatusCode::OK,
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            )],
            body,
        )
            .into_response(),
        &request_id,
    )
}

/// The route.
pub async fn route(
    State(state): State<crate::app::AppState>,
    Path((key, operation)): Path<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(relay) = state.relay() else {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "unavailable",
            &Uuid::new_v4().to_string(),
        );
    };
    // An install without KMS keys answers 503 to every call: nothing is broken, so no flow.
    if relay.kms().is_none() {
        return handle(relay, &key, &operation, headers, body).await;
    }
    // kms.operation (ls-flows), judged by the answer: a 5xx is a failure, a 4xx a refusal.
    let flow = ls_flows::catalog::KMS_OPERATION.start();
    let response = handle(relay, &key, &operation, headers, body)
        .instrument(flow.span().clone())
        .await;
    let status = response.status();
    if status.is_server_error() {
        flow.fail_with(
            "http_status",
            &format_args!("kms operation answered {}", status.as_u16()),
        );
    } else if status.is_success() {
        flow.ok();
    } else {
        flow.refused("client_error");
    }
    response
}

#[cfg(test)]
#[path = "kms_tests.rs"]
mod tests;
