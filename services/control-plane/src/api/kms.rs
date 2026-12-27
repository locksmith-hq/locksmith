//! Key management (crates/ls-kms/README.md): keys a project keeps in Locksmith that its agents use and never hold.
//!
//! - Keys: `POST /v1/kms/keys`, `GET /v1/projects/{project_id}/kms/keys`, `GET|PATCH /v1/kms/keys/{key_id}`.
//!   A key has a spec ([`ls_kms::KeySpec`]: AES-256-GCM, HMAC-SHA-256, X-Wing, ML-DSA-65/87, Ed25519+ML-DSA-65,
//!   Ed25519) and numbered versions. The project's viewers see keys; those who manage the project (workspace
//!   owners and admins, the project's admins) create, change, rotate and delete them and give them to agents.
//! - Versions: each one is a 32-byte seed made here, wrapped at once with the same key service that wraps secret
//!   data keys (binding: org, key id, version, `dek-wrap`), and dropped. The control plane cannot unwrap, so it
//!   never holds a key again. An asymmetric version also keeps its public key, which anyone who sees the key may
//!   read and use (`/public-key`, `/verify`).
//! - Grants: an agent uses a key only through a grant naming it and the operations allowed, until an optional
//!   expiry. Agents call the gateway, which reads `GET /internal/v1/kms/keys/{key_id}/material` (wrapped seeds
//!   only, and only for an agent with a grant), unwraps there and runs the operation. Each use goes to the ledger
//!   through `POST /internal/v1/kms/events` before the gateway answers.
//! - Rotation: `POST .../rotate`, or on a schedule (`rotation_days`): a due key gets its next version the next time
//!   the gateway reads it, so no job has to run. Old versions keep decrypting and verifying down to `min_version`.
//! - Deletion: never at once. `POST .../deletion` makes the key unusable and sets a date 7 to 30 days out; until
//!   then `DELETE .../deletion` takes it back. After it the key stays unusable for good (rows are never deleted).
//! - Defaults: `GET|PUT /v1/kms/defaults`, the rotation a new key starts with and the wait of a deletion, when a
//!   request leaves them out. Workspace owners and admins change them; each key keeps its own afterwards.
//!
//! Nothing here returns, logs or audits a seed, a plaintext or a ciphertext.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use ls_audit::{Actor, Attrs, Code, Event, Target, Text, attr, kind, outcome};
use ls_envelope::{Binding, DataKey, KeyId, Purpose, WrappedDek};
use ls_kms::{KeyMaterial, KeySpec, Operation, SecretKey32, Usage};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::extract::{ApiJson, ApiPath, ApiQuery};
use super::responses::{
    CreateErrors, InternalReadErrors, InternalWriteErrors, ListErrors, ReadErrors, WriteErrors,
};
use super::{created, project_exists, utc};
use crate::app::AppState;
use crate::auth::{OrgBinding, ServiceOrgBinding};
use crate::authz::Permission;
use crate::db::sql::{self, PgConnection, PgRow, Row};
use crate::kms::DekWrapper;
use crate::plans::{self, Counted};
use crate::policy;
use crate::problem::{ApiError, Kind};
use crate::project_access::{Access, ProjectRole};

const MAX_NAME_CHARS: usize = 100;
const MAX_DESCRIPTION_CHARS: usize = 500;
const MIN_DELETION_DAYS: u32 = 7;
const MAX_DELETION_DAYS: u32 = 30;
const MAX_ROTATION_DAYS: u32 = 3650;
/// Most keys one list returns. A plan limits keys long before this.
const MAX_LIST: i64 = 1000;

/// Whether a row of `kms_keys` is still a key: one past its deletion date is gone for good, though its row says
/// `pending_deletion`. The one place that says so, for every query that has to know.
macro_rules! key_exists {
    () => {
        "(state <> 'pending_deletion' OR deletion_at > now())"
    };
}
pub(crate) use key_exists;

// ---- shapes ----

/// A key: what it does and where its versions stand. Never any key material.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct KmsKey {
    pub id: Uuid,
    pub project_id: Uuid,
    pub name: String,
    pub description: String,
    /// `aes-256-gcm`, `hmac-sha-256`, `x-wing`, `ml-dsa-65`, `ml-dsa-87`, `ed25519+ml-dsa-65`, `ed25519`,
    /// `ecdsa-p256` or `rsa-3072`.
    pub spec: String,
    /// `encrypt_decrypt`, `mac` or `sign_verify`.
    pub usage: String,
    /// The operations this spec supports; a grant gives an agent some of them.
    pub operations: Vec<String>,
    /// `enabled`, `disabled` or `pending_deletion`.
    pub state: String,
    /// The version that encrypts, signs and MACs. Starts at 1.
    pub primary_version: u32,
    /// Versions below this are retired: their tokens are refused.
    pub min_version: u32,
    /// Days between automatic rotations, or none.
    pub rotation_days: Option<u32>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub next_rotation_at: Option<OffsetDateTime>,
    /// When a key pending deletion is gone for good; it can be taken back until then.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub deletion_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub updated_at: OffsetDateTime,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct KmsKeyList {
    pub items: Vec<KmsKey>,
    /// More exist than one answer lists (at most 1000).
    pub truncated: bool,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewKmsKey {
    pub project_id: Uuid,
    /// 1 to 100 of `A-Z a-z 0-9 . _ -`, starting with a letter or digit; unique in the project.
    pub name: String,
    #[serde(default)]
    pub description: String,
    /// One of the specs in [`KmsKey::spec`]. Defaults to `aes-256-gcm`.
    #[serde(default)]
    pub spec: Option<String>,
    /// Rotate automatically every this many days (1 to 3650); `0` for manual rotation only. Leave out for the
    /// workspace's default (`GET /v1/kms/defaults`).
    #[serde(default)]
    pub rotation_days: Option<u32>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct KmsKeyUpdate {
    #[serde(default)]
    pub description: Option<String>,
    /// Turn the key off (`false`) or on again. A key pending deletion takes neither.
    #[serde(default)]
    pub enabled: Option<bool>,
    /// Days between automatic rotations; `0` turns automatic rotation off.
    #[serde(default)]
    pub rotation_days: Option<u32>,
    /// Retire every version below this one (1 to the primary version). Retiring only goes up: tokens made with a
    /// retired version stay unreadable.
    #[serde(default)]
    pub min_version: Option<u32>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct KmsKeyDeletion {
    /// Days until the key is gone for good, 7 to 30. Leave out for the workspace's default (30 unless changed).
    #[serde(default)]
    pub waiting_days: Option<u32>,
}

/// What a new key and a deletion start with when the request leaves them out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
pub struct KmsDefaults {
    /// Days between a new key's automatic rotations. `null`: new keys rotate by hand only.
    pub rotation_days: Option<u32>,
    /// Days a scheduled deletion waits, 7 to 30.
    pub deletion_days: u32,
}

/// Each field is optional; a field left out keeps its value.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct KmsDefaultsUpdate {
    /// 1 to 3650 days; `0`: new keys rotate by hand only.
    #[serde(default)]
    pub rotation_days: Option<u32>,
    /// 7 to 30 days.
    #[serde(default)]
    pub deletion_days: Option<u32>,
}

/// One version of a key. Never the version's material.
#[derive(Debug, Serialize, ToSchema)]
pub struct KmsKeyVersion {
    pub version: u32,
    /// Below the key's `min_version`.
    pub retired: bool,
    /// An asymmetric version has a public key (`GET .../public-key`).
    pub has_public_key: bool,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub created_at: OffsetDateTime,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct KmsKeyVersionList {
    pub items: Vec<KmsKeyVersion>,
}

/// The public key of one version of an asymmetric key. Public: share it freely.
#[derive(Debug, Serialize, ToSchema)]
pub struct KmsPublicKey {
    pub key_id: Uuid,
    pub version: u32,
    pub spec: String,
    /// The raw public key (X-Wing 1216 bytes; ML-DSA-65 1952; ML-DSA-87 2592; Ed25519 32; Ed25519+ML-DSA-65 the
    /// Ed25519 key then the ML-DSA-65 key), or a DER SubjectPublicKeyInfo for ECDSA P-256 (91 bytes) and RSA 3072
    /// (422 bytes). Standard base64.
    #[schema(content_encoding = "base64")]
    pub public_key: String,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct KmsVerifyRequest {
    /// The signed message, standard base64 (up to 64 KiB).
    #[schema(content_encoding = "base64")]
    pub message: String,
    /// The signature token the gateway's `sign` returned, standard base64.
    #[schema(content_encoding = "base64")]
    pub signature: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct KmsVerifyResult {
    pub valid: bool,
    /// The key version the signature names.
    pub key_version: u32,
}

/// An agent's right to use a key.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct KmsGrant {
    pub id: Uuid,
    pub key_id: Uuid,
    pub agent_id: Uuid,
    /// Operations from the key's list (`encrypt`, `decrypt`, `generate_data_key`, `re_encrypt`, `sign`, `verify`,
    /// `generate_mac`, `verify_mac`).
    pub operations: Vec<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub expires_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub created_at: OffsetDateTime,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct KmsGrantList {
    pub items: Vec<KmsGrant>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewKmsGrant {
    pub agent_id: Uuid,
    pub operations: Vec<String>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub expires_at: Option<OffsetDateTime>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct KmsGrantUpdate {
    #[serde(default)]
    pub operations: Option<Vec<String>>,
    /// A new expiry. Leave out to keep it; `clear_expiry` removes it.
    #[serde(default, with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub expires_at: Option<OffsetDateTime>,
    #[serde(default)]
    pub clear_expiry: bool,
}

// ---- checks ----

fn spec_of(s: &str) -> Result<KeySpec, ApiError> {
    KeySpec::parse(s).ok_or_else(|| {
        let names = KeySpec::ALL.map(KeySpec::as_str).join(", ");
        ApiError::validation(format!("`spec` must be one of {names}"))
    })
}

fn check_name(name: &str) -> Result<String, ApiError> {
    let ok = !name.is_empty()
        && name.len() <= MAX_NAME_CHARS
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if ok {
        Ok(name.to_owned())
    } else {
        Err(ApiError::validation(
            "`name` must be 1 to 100 of A-Z a-z 0-9 . _ -, starting with a letter or digit",
        ))
    }
}

fn check_description(d: &str) -> Result<(), ApiError> {
    if d.chars().count() > MAX_DESCRIPTION_CHARS {
        return Err(ApiError::validation(
            "`description` must be at most 500 characters",
        ));
    }
    Ok(())
}

fn check_rotation(days: u32) -> Result<(), ApiError> {
    if !(1..=MAX_ROTATION_DAYS).contains(&days) {
        return Err(ApiError::validation(
            "`rotation_days` must be 1 to 3650 (or 0 to turn rotation off)",
        ));
    }
    Ok(())
}

/// The operations of a grant, checked against the key's spec, sorted and without repeats.
fn check_operations(spec: KeySpec, ops: &[String]) -> Result<Vec<Operation>, ApiError> {
    if ops.is_empty() {
        return Err(ApiError::validation("`operations` must name at least one"));
    }
    let mut out = Vec::with_capacity(ops.len());
    for o in ops {
        let op = Operation::parse(o).ok_or_else(|| {
            ApiError::validation(format!("`operations` has an unknown operation: {o:?}"))
        })?;
        if !spec.supports(op) {
            return Err(ApiError::validation(format!(
                "a {} key does not support `{}`",
                spec.as_str(),
                op.as_str()
            )));
        }
        out.push(op);
    }
    out.sort();
    out.dedup();
    Ok(out)
}

fn op_strings(ops: &[Operation]) -> Vec<String> {
    ops.iter().map(|o| o.as_str().to_owned()).collect()
}

fn usage_str(u: Usage) -> &'static str {
    match u {
        Usage::EncryptDecrypt => "encrypt_decrypt",
        Usage::Mac => "mac",
        Usage::SignVerify => "sign_verify",
    }
}

fn b64(field: &str, s: &str) -> Result<Vec<u8>, ApiError> {
    B64.decode(s)
        .map_err(|_| ApiError::validation(format!("`{field}` must be standard base64")))
}

/// Viewers of the project see its keys.
/// Also `404` for a project that is not in the workspace: an owner's role covers every project without naming one.
async fn require_viewer(
    c: &mut PgConnection,
    access: &Access,
    project_id: Uuid,
) -> Result<(), ApiError> {
    project_exists(c, project_id).await?;
    access.require(c, project_id, ProjectRole::Viewer).await?;
    Ok(())
}

/// Those who manage the project change its keys: workspace owners and admins, the project's admins.
async fn require_manager(
    c: &mut PgConnection,
    access: &Access,
    project_id: Uuid,
) -> Result<(), ApiError> {
    project_exists(c, project_id).await?;
    policy::require_project_manager(c, access, project_id, |scope| {
        policy::not_a_project_manager(scope, project_id, "manage this project's keys")
    })
    .await?;
    Ok(())
}

// ---- rows ----

const KEY_COLS: &str = "id, project_id, name, description, spec, state, primary_version, min_version, \
                        rotation_days, next_rotation_at, deletion_at, created_at, updated_at";

fn u32_col(r: &PgRow, col: &str) -> sql::Result<u32> {
    let v: i32 = r.try_get(col)?;
    u32::try_from(v).map_err(|e| sql::Error::Decode(e.into()))
}

fn opt_utc(r: &PgRow, col: &str) -> sql::Result<Option<OffsetDateTime>> {
    Ok(r.try_get::<Option<OffsetDateTime>, _>(col)?
        .map(|t| t.to_offset(time::UtcOffset::UTC)))
}

fn key_row(r: &PgRow) -> sql::Result<KmsKey> {
    let spec_text: String = r.try_get("spec")?;
    let spec = KeySpec::parse(&spec_text)
        .ok_or_else(|| sql::Error::Decode(format!("unknown kms spec {spec_text}").into()))?;
    let rotation: Option<i32> = r.try_get("rotation_days")?;
    Ok(KmsKey {
        id: r.try_get("id")?,
        project_id: r.try_get("project_id")?,
        name: r.try_get("name")?,
        description: r.try_get("description")?,
        spec: spec_text,
        usage: usage_str(spec.usage()).to_owned(),
        operations: op_strings(spec.operations()),
        state: r.try_get("state")?,
        primary_version: u32_col(r, "primary_version")?,
        min_version: u32_col(r, "min_version")?,
        rotation_days: rotation.and_then(|d| u32::try_from(d).ok()),
        next_rotation_at: opt_utc(r, "next_rotation_at")?,
        deletion_at: opt_utc(r, "deletion_at")?,
        created_at: utc(r, "created_at")?,
        updated_at: utc(r, "updated_at")?,
    })
}

/// The key, locked for change when `lock`. `404` when it does not exist in the bound org.
async fn read_key(c: &mut PgConnection, key_id: Uuid, lock: bool) -> Result<KmsKey, ApiError> {
    let q = format!(
        "SELECT {KEY_COLS} FROM kms_keys WHERE id = $1{}",
        if lock { " FOR UPDATE" } else { "" }
    );
    let row = sql::query(sqlx_core::sql_str::AssertSqlSafe(q))
        .bind(key_id)
        .fetch_optional(&mut *c)
        .await?;
    super::one(row, key_row)
}

/// A key's public id (`kms_...`). Its tokens name [`ls_kms::token_key_id`] of it.
async fn key_public_id(c: &mut PgConnection, key_id: Uuid) -> Result<String, ApiError> {
    sql::query_scalar::<_, String>("SELECT public_id FROM kms_keys WHERE id = $1")
        .bind(key_id)
        .fetch_optional(&mut *c)
        .await?
        .ok_or_else(ApiError::not_found)
}

/// The ids a key's tokens may name: the one made from its public id, and its uuid for tokens
/// made before tokens stopped carrying it.
fn token_ids(key_id: Uuid, public_id: &str) -> [[u8; 16]; 2] {
    [ls_kms::token_key_id(public_id), *key_id.as_bytes()]
}

fn grant_row(r: &PgRow) -> sql::Result<KmsGrant> {
    Ok(KmsGrant {
        id: r.try_get("id")?,
        key_id: r.try_get("key_id")?,
        agent_id: r.try_get("agent_id")?,
        operations: r.try_get("operations")?,
        expires_at: opt_utc(r, "expires_at")?,
        created_at: utc(r, "created_at")?,
    })
}

const GRANT_COLS: &str = "id, key_id, agent_id, operations, expires_at, created_at";

fn spec_of_key(k: &KmsKey) -> Result<KeySpec, ApiError> {
    KeySpec::parse(&k.spec).ok_or_else(|| ApiError::bare(Kind::Internal))
}

/// Whether the key serves operations now.
fn usable(k: &KmsKey) -> bool {
    k.state == "enabled"
}

// ---- audit ----

fn key_attrs(k: &KmsKey) -> Attrs {
    let mut a = Attrs::new()
        .id(attr::PROJECT_ID, k.project_id)
        .id(attr::KMS_KEY_ID, k.id);
    if let Ok(t) = Text::parse(&k.spec) {
        a = a.text(attr::SPEC, t);
    }
    a
}

fn key_event(
    code: Code,
    actor: Actor,
    org_id: Uuid,
    k: &KmsKey,
    extra: impl FnOnce(Attrs) -> Attrs,
) -> Event {
    let attrs = extra(key_attrs(k));
    Event {
        kind: code,
        actor,
        target: Some(Target::Org(org_id)),
        outcome: outcome::OK,
        attrs,
    }
}

fn grant_event(code: Code, actor: Actor, k: &KmsKey, g: &KmsGrant) -> Event {
    let mut attrs = key_attrs(k).id(attr::KMS_GRANT_ID, g.id);
    if let Ok(t) = Text::parse(&g.operations.join(",")) {
        attrs = attrs.text(attr::OPERATIONS, t);
    }
    Event {
        kind: code,
        actor,
        target: Some(Target::Agent(g.agent_id)),
        outcome: outcome::OK,
        attrs,
    }
}

// ---- versions ----

/// The binding a version's seed is wrapped under: org, key, version, `dek-wrap`. Key ids are uuidv7 and never
/// shared with a secret, so a wrapped seed cannot be passed off as a secret's data key or the other way round.
pub fn seed_binding(org_id: Uuid, key_id: Uuid, version: u32) -> Binding {
    Binding {
        org_id: *org_id.as_bytes(),
        secret_id: *key_id.as_bytes(),
        version,
        purpose: Purpose::DekWrap,
    }
}

/// Make version `version` of a key: a fresh seed, its public key (asymmetric specs), the seed wrapped by the key
/// service. An RSA version also keeps its private key, encrypted under the seed. The seed and the private key are
/// dropped (zeroized) before this returns.
async fn make_version(
    c: &mut PgConnection,
    kms: &dyn DekWrapper,
    org_id: Uuid,
    key_id: Uuid,
    spec: KeySpec,
    version: u32,
) -> Result<(), ApiError> {
    // Off the runtime's threads: finding an RSA key's primes takes a few hundred milliseconds of CPU.
    let material = tokio::task::spawn_blocking(move || KeyMaterial::generate(spec))
        .await
        .map_err(|_| ApiError::bare(Kind::Internal))?
        .map_err(|_| ApiError::bare(Kind::Internal))?;
    let public_key = material.public_key();
    let sealed_private_key = material.sealed_private_key().map(<[u8]>::to_vec);
    let seed = SecretKey32::from_bytes(*material.seed().expose());
    drop(material);
    let dek = DataKey::from_parts(KeyId(*key_id.as_bytes()), seed);
    let wrapped = kms.wrap(&dek, &seed_binding(org_id, key_id, version)).await;
    drop(dek);
    let wrapped: WrappedDek = wrapped.map_err(super::versions::kms_error)?;
    let wrap_key_id = wrapped.key_id().to_string();
    let stored = i32::try_from(version).map_err(|_| ApiError::bare(Kind::Internal))?;
    sql::query(
        "INSERT INTO kms_key_versions (org_id, key_id, version, wrapped_key, wrap_key_id, public_key, sealed_private_key) \
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(org_id)
    .bind(key_id)
    .bind(stored)
    .bind(wrapped.into_bytes())
    .bind(wrap_key_id)
    .bind(public_key)
    .bind(sealed_private_key)
    .execute(&mut *c)
    .await?;
    Ok(())
}

/// Give a locked key its next version and make it primary; the rotation schedule starts again.
async fn rotate_locked(
    c: &mut PgConnection,
    kms: &dyn DekWrapper,
    org_id: Uuid,
    k: &KmsKey,
) -> Result<KmsKey, ApiError> {
    let spec = spec_of_key(k)?;
    let next = k
        .primary_version
        .checked_add(1)
        .ok_or_else(|| ApiError::conflict("this key has no more versions"))?;
    make_version(c, kms, org_id, k.id, spec, next).await?;
    sql::query(
        "UPDATE kms_keys SET primary_version = $2, updated_at = now(), \
           next_rotation_at = CASE WHEN rotation_days IS NULL THEN NULL \
                                   ELSE now() + make_interval(days => rotation_days) END \
         WHERE id = $1",
    )
    .bind(k.id)
    .bind(i32::try_from(next).map_err(|_| ApiError::bare(Kind::Internal))?)
    .execute(&mut *c)
    .await?;
    read_key(c, k.id, false).await
}

fn wrapper(state: &AppState) -> Result<std::sync::Arc<dyn DekWrapper>, ApiError> {
    state.kms().cloned().ok_or_else(|| {
        ApiError::new(
            Kind::Unavailable,
            "key storage is not configured (no key service)",
        )
    })
}

// ---- keys ----

#[utoipa::path(
    post,
    path = "/v1/kms/keys",
    operation_id = "create_kms_key",
    tag = "kms",
    summary = "Create a key in a project (those who manage the project)",
    description = "Makes version 1 at once. Without `rotation_days` the key takes the workspace's default rotation. Every spec is available on every plan; a plan may limit how many keys a workspace keeps.",
    request_body = NewKmsKey,
    responses(
        (status = 201, description = "Created", body = KmsKey),
        CreateErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn create_key(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiJson(input): ApiJson<NewKmsKey>,
) -> Result<Response, ApiError> {
    let name = check_name(&input.name)?;
    check_description(&input.description)?;
    let spec = match input.spec.as_deref() {
        Some(s) => spec_of(s)?,
        None => KeySpec::Aes256Gcm,
    };
    if let Some(d) = input.rotation_days.filter(|d| *d != 0) {
        check_rotation(d)?;
    }
    let kms = wrapper(&state)?;
    let org_id = org.org_id;
    let actor = org.actor();
    let me = org.user;
    let access = state.access(org);
    let key = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                require_manager(c, &access, input.project_id).await?;
                plans::room(c, org_id, Counted::KmsKeys).await?;
                let rotation = match input.rotation_days {
                    Some(0) => None,
                    Some(d) => Some(d as i32),
                    None => defaults(c, org_id).await?.rotation_days.map(|d| d as i32),
                };
                let id: Uuid = sql::query_scalar(
                    "INSERT INTO kms_keys (org_id, project_id, name, description, spec, rotation_days, \
                       next_rotation_at, created_by) \
                     VALUES ($1, $2, $3, $4, $5, $6, \
                       CASE WHEN $6::int IS NULL THEN NULL ELSE now() + make_interval(days => $6::int) END, $7) \
                     RETURNING id",
                )
                .bind(org_id)
                .bind(input.project_id)
                .bind(&name)
                .bind(&input.description)
                .bind(spec.as_str())
                .bind(rotation)
                .bind(me)
                .fetch_one(&mut *c)
                .await
                .map_err(name_conflict)?;
                make_version(c, kms.as_ref(), org_id, id, spec, 1).await?;
                let key = read_key(c, id, false).await?;
                crate::audit::append(
                    c,
                    org_id,
                    &key_event(kind::KMS_KEY_CREATED, actor, org_id, &key, |a| a),
                )
                .await?;
                Ok::<_, ApiError>(key)
            })
        })
        .await?;
    tracing::info!(kms_key_id = %key.id, kms.spec = %key.spec, "kms key created");
    Ok(created(format!("/v1/kms/keys/{}", key.id), key))
}

// ---- defaults ----

/// The bound workspace's KMS defaults.
async fn defaults(c: &mut PgConnection, org_id: Uuid) -> Result<KmsDefaults, sql::Error> {
    read_defaults(c, org_id, false).await
}

/// The defaults, with the workspace's row locked when `lock`: a change reads and writes both fields, so two
/// changes at once must not each write back the other's old value.
async fn read_defaults(
    c: &mut PgConnection,
    org_id: Uuid,
    lock: bool,
) -> Result<KmsDefaults, sql::Error> {
    let q = if lock {
        "SELECT kms_rotation_days, kms_deletion_days FROM orgs WHERE id = $1 FOR UPDATE"
    } else {
        "SELECT kms_rotation_days, kms_deletion_days FROM orgs WHERE id = $1"
    };
    let row: Option<(Option<i32>, i32)> = sql::query_as(q).bind(org_id).fetch_optional(c).await?;
    let (rotation, deletion) = row.unwrap_or((Some(90), MAX_DELETION_DAYS as i32));
    Ok(KmsDefaults {
        rotation_days: rotation.and_then(|d| u32::try_from(d).ok()),
        deletion_days: u32::try_from(deletion).unwrap_or(MAX_DELETION_DAYS),
    })
}

#[utoipa::path(
    get,
    path = "/v1/kms/defaults",
    operation_id = "get_kms_defaults",
    tag = "kms",
    summary = "The rotation a new key starts with and how long a deletion waits",
    responses(
        (status = 200, description = "OK", body = KmsDefaults),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn get_defaults(
    State(state): State<AppState>,
    org: OrgBinding,
) -> Result<Json<KmsDefaults>, ApiError> {
    let org_id = org.org_id;
    let d = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move { defaults(c, org_id).await })
        })
        .await?;
    Ok(Json(d))
}

#[utoipa::path(
    put,
    path = "/v1/kms/defaults",
    operation_id = "set_kms_defaults",
    tag = "kms",
    summary = "Set the rotation a new key starts with and how long a deletion waits (workspace owners and admins)",
    description = "Each field is optional. The defaults apply to keys made and deletions scheduled from now on, when the request leaves them out; existing keys keep their schedules.",
    request_body = KmsDefaultsUpdate,
    responses(
        (status = 200, description = "OK", body = KmsDefaults),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn set_defaults(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiJson(input): ApiJson<KmsDefaultsUpdate>,
) -> Result<Json<KmsDefaults>, ApiError> {
    org.require(Permission::WorkspaceSettings)?;
    if let Some(d) = input.rotation_days.filter(|d| *d != 0) {
        check_rotation(d)?;
    }
    if input
        .deletion_days
        .is_some_and(|d| !(MIN_DELETION_DAYS..=MAX_DELETION_DAYS).contains(&d))
    {
        return Err(ApiError::validation("`deletion_days` must be 7 to 30"));
    }
    let org_id = org.org_id;
    let actor = org.actor();
    let d = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let before = read_defaults(c, org_id, true).await?;
                let after = KmsDefaults {
                    rotation_days: input
                        .rotation_days
                        .map_or(before.rotation_days, |d| (d != 0).then_some(d)),
                    deletion_days: input.deletion_days.unwrap_or(before.deletion_days),
                };
                if before == after {
                    return Ok::<_, ApiError>(after);
                }
                sql::query(
                    "UPDATE orgs SET kms_rotation_days = $2, kms_deletion_days = $3 WHERE id = $1",
                )
                .bind(org_id)
                .bind(after.rotation_days.map(|d| d as i32))
                .bind(after.deletion_days as i32)
                .execute(&mut *c)
                .await?;
                let event = Event {
                    kind: kind::KMS_DEFAULTS_CHANGED,
                    actor,
                    target: Some(Target::Org(org_id)),
                    outcome: outcome::OK,
                    attrs: Attrs::new()
                        .int(
                            attr::ROTATION_DAYS,
                            i64::from(after.rotation_days.unwrap_or(0)),
                        )
                        .int(attr::DAYS, i64::from(after.deletion_days)),
                };
                crate::audit::append(c, org_id, &event).await?;
                Ok(after)
            })
        })
        .await?;
    Ok(Json(d))
}

fn name_conflict(e: sql::Error) -> ApiError {
    let unique = e
        .as_database_error()
        .is_some_and(|d| d.kind() == sqlx_core::error::ErrorKind::UniqueViolation);
    if unique {
        ApiError::new(Kind::Conflict, "a key with this name exists in the project")
    } else {
        e.into()
    }
}

#[utoipa::path(
    get,
    path = "/v1/projects/{project_id}/kms/keys",
    operation_id = "list_kms_keys",
    tag = "kms",
    summary = "A project's keys (the project's viewers)",
    params(("project_id" = Uuid, Path, description = "Project id")),
    responses(
        (status = 200, description = "By name", body = KmsKeyList),
        ListErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn list_keys(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(project_id): ApiPath<Uuid>,
) -> Result<Json<KmsKeyList>, ApiError> {
    let access = state.access(org);
    let (items, truncated) = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                require_viewer(c, &access, project_id).await?;
                let mut rows = sql::query(sqlx_core::sql_str::AssertSqlSafe(format!(
                    "SELECT {KEY_COLS} FROM kms_keys WHERE project_id = $1 \
                     ORDER BY lower(name), id LIMIT {}",
                    MAX_LIST + 1
                )))
                .bind(project_id)
                .fetch_all(&mut *c)
                .await?;
                let truncated = super::cap(&mut rows, MAX_LIST);
                let items = rows.iter().map(key_row).collect::<sql::Result<Vec<_>>>()?;
                Ok::<_, ApiError>((items, truncated))
            })
        })
        .await?;
    Ok(Json(KmsKeyList { items, truncated }))
}

#[utoipa::path(
    get,
    path = "/v1/kms/keys/{key_id}",
    operation_id = "get_kms_key",
    tag = "kms",
    summary = "One key (the project's viewers)",
    params(("key_id" = Uuid, Path, description = "Key id")),
    responses(
        (status = 200, description = "The key", body = KmsKey),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn get_key(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(key_id): ApiPath<Uuid>,
) -> Result<Json<KmsKey>, ApiError> {
    let access = state.access(org);
    let key = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let key = read_key(c, key_id, false).await?;
                require_viewer(c, &access, key.project_id).await?;
                Ok::<_, ApiError>(key)
            })
        })
        .await?;
    Ok(Json(key))
}

#[utoipa::path(
    patch,
    path = "/v1/kms/keys/{key_id}",
    operation_id = "update_kms_key",
    tag = "kms",
    summary = "Change a key's description, turn it off or on, set its rotation schedule or retire old versions (those who manage the project)",
    params(("key_id" = Uuid, Path, description = "Key id")),
    request_body = KmsKeyUpdate,
    responses(
        (status = 200, description = "Changed", body = KmsKey),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn update_key(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(key_id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<KmsKeyUpdate>,
) -> Result<Json<KmsKey>, ApiError> {
    if let Some(d) = &input.description {
        check_description(d)?;
    }
    if let Some(d) = input.rotation_days.filter(|d| *d != 0) {
        check_rotation(d)?;
    }
    let org_id = org.org_id;
    let actor = org.actor();
    let access = state.access(org);
    let key = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let before = read_key(c, key_id, true).await?;
                require_manager(c, &access, before.project_id).await?;
                if input.enabled.is_some() && before.state == "pending_deletion" {
                    return Err(ApiError::conflict(
                        "the key is pending deletion; cancel the deletion first",
                    ));
                }
                if let Some(m) = input.min_version
                    && (m < before.min_version || m > before.primary_version)
                {
                    return Err(ApiError::validation(format!(
                        "`min_version` must be {} to {}: retired versions stay retired",
                        before.min_version, before.primary_version
                    )));
                }
                let state_to = input
                    .enabled
                    .map(|on| if on { "enabled" } else { "disabled" });
                let rotation: Option<Option<i32>> =
                    input.rotation_days.map(|d| (d != 0).then_some(d as i32));
                sql::query(
                    "UPDATE kms_keys SET \
                       description = coalesce($2, description), \
                       state = coalesce($3, state), \
                       min_version = coalesce($4, min_version), \
                       rotation_days = CASE WHEN $5 THEN $6::int ELSE rotation_days END, \
                       next_rotation_at = CASE WHEN NOT $5 THEN next_rotation_at \
                                               WHEN $6::int IS NULL THEN NULL \
                                               ELSE now() + make_interval(days => $6::int) END, \
                       updated_at = now() \
                     WHERE id = $1",
                )
                .bind(key_id)
                .bind(input.description.as_deref())
                .bind(state_to)
                .bind(input.min_version.map(|m| m as i32))
                .bind(rotation.is_some())
                .bind(rotation.flatten())
                .execute(&mut *c)
                .await?;
                let key = read_key(c, key_id, false).await?;
                let state_changed = (key.state != before.state)
                    .then(|| Text::parse(&key.state).ok())
                    .flatten();
                let retired_to = (key.min_version != before.min_version).then_some(key.min_version);
                let extra = move |mut a: Attrs| {
                    if let Some(t) = state_changed {
                        a = a.text(attr::STATE, t);
                    }
                    if let Some(m) = retired_to {
                        a = a.int(attr::VERSION, i64::from(m));
                    }
                    a
                };
                crate::audit::append(
                    c,
                    org_id,
                    &key_event(kind::KMS_KEY_CHANGED, actor, org_id, &key, extra),
                )
                .await?;
                Ok::<_, ApiError>(key)
            })
        })
        .await?;
    Ok(Json(key))
}

#[utoipa::path(
    post,
    path = "/v1/kms/keys/{key_id}/rotate",
    operation_id = "rotate_kms_key",
    tag = "kms",
    summary = "Give a key a new version now (those who manage the project)",
    description = "The new version encrypts and signs from now on; older versions keep decrypting and verifying until retired with `min_version`.",
    params(("key_id" = Uuid, Path, description = "Key id")),
    responses(
        (status = 200, description = "Rotated", body = KmsKey),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn rotate_key(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(key_id): ApiPath<Uuid>,
) -> Result<Json<KmsKey>, ApiError> {
    let kms = wrapper(&state)?;
    let org_id = org.org_id;
    let actor = org.actor();
    let access = state.access(org);
    let key = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let before = read_key(c, key_id, true).await?;
                require_manager(c, &access, before.project_id).await?;
                if before.state == "pending_deletion" {
                    return Err(ApiError::conflict("the key is pending deletion"));
                }
                let key = rotate_locked(c, kms.as_ref(), org_id, &before).await?;
                crate::audit::append(
                    c,
                    org_id,
                    &key_event(kind::KMS_KEY_ROTATED, actor, org_id, &key, |a| {
                        a.int(attr::VERSION, i64::from(key.primary_version))
                    }),
                )
                .await?;
                Ok::<_, ApiError>(key)
            })
        })
        .await?;
    Ok(Json(key))
}

#[utoipa::path(
    post,
    path = "/v1/kms/keys/{key_id}/deletion",
    operation_id = "schedule_kms_key_deletion",
    tag = "kms",
    summary = "Schedule a key's deletion (those who manage the project)",
    description = "The key stops working at once. Until the date (7 to 30 days out; the workspace's default wait when left out) the deletion can be cancelled; after it, nothing the key encrypted can be read again.",
    params(("key_id" = Uuid, Path, description = "Key id")),
    request_body = KmsKeyDeletion,
    responses(
        (status = 200, description = "Scheduled", body = KmsKey),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn schedule_deletion(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(key_id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<KmsKeyDeletion>,
) -> Result<Json<KmsKey>, ApiError> {
    if input
        .waiting_days
        .is_some_and(|d| !(MIN_DELETION_DAYS..=MAX_DELETION_DAYS).contains(&d))
    {
        return Err(ApiError::validation("`waiting_days` must be 7 to 30"));
    }
    let org_id = org.org_id;
    let actor = org.actor();
    let access = state.access(org);
    let key = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let before = read_key(c, key_id, true).await?;
                require_manager(c, &access, before.project_id).await?;
                if before.state == "pending_deletion" {
                    return Err(ApiError::conflict("the key is already pending deletion"));
                }
                let days = match input.waiting_days {
                    Some(d) => d,
                    None => defaults(c, org_id).await?.deletion_days,
                };
                sql::query(
                    "UPDATE kms_keys SET state = 'pending_deletion', \
                       deletion_at = now() + make_interval(days => $2), updated_at = now() \
                     WHERE id = $1",
                )
                .bind(key_id)
                .bind(days as i32)
                .execute(&mut *c)
                .await?;
                let key = read_key(c, key_id, false).await?;
                crate::audit::append(
                    c,
                    org_id,
                    &key_event(kind::KMS_KEY_DELETION_SCHEDULED, actor, org_id, &key, |a| {
                        a.int(attr::DAYS, i64::from(days))
                    }),
                )
                .await?;
                Ok::<_, ApiError>(key)
            })
        })
        .await?;
    Ok(Json(key))
}

#[utoipa::path(
    delete,
    path = "/v1/kms/keys/{key_id}/deletion",
    operation_id = "cancel_kms_key_deletion",
    tag = "kms",
    summary = "Take back a key's scheduled deletion before its date (those who manage the project)",
    description = "The key comes back turned off (`disabled`); turn it on with `PATCH`.",
    params(("key_id" = Uuid, Path, description = "Key id")),
    responses(
        (status = 200, description = "Cancelled", body = KmsKey),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn cancel_deletion(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(key_id): ApiPath<Uuid>,
) -> Result<Json<KmsKey>, ApiError> {
    let org_id = org.org_id;
    let actor = org.actor();
    let access = state.access(org);
    let key = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let before = read_key(c, key_id, true).await?;
                require_manager(c, &access, before.project_id).await?;
                let n = sql::query(concat!(
                    "UPDATE kms_keys SET state = 'disabled', deletion_at = NULL, updated_at = now() \
                     WHERE id = $1 AND state = 'pending_deletion' AND ",
                    key_exists!()
                ))
                .bind(key_id)
                .execute(&mut *c)
                .await?
                .rows_affected();
                if n == 0 {
                    return Err(ApiError::conflict(
                        "the key is not pending deletion, or its deletion date has passed",
                    ));
                }
                let key = read_key(c, key_id, false).await?;
                crate::audit::append(
                    c,
                    org_id,
                    &key_event(
                        kind::KMS_KEY_DELETION_CANCELLED,
                        actor,
                        org_id,
                        &key,
                        |a| a,
                    ),
                )
                .await?;
                Ok::<_, ApiError>(key)
            })
        })
        .await?;
    Ok(Json(key))
}

// ---- versions and public operations ----

#[utoipa::path(
    get,
    path = "/v1/kms/keys/{key_id}/versions",
    operation_id = "list_kms_key_versions",
    tag = "kms",
    summary = "A key's versions, newest first (the project's viewers)",
    params(("key_id" = Uuid, Path, description = "Key id")),
    responses(
        (status = 200, description = "Newest first", body = KmsKeyVersionList),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn list_versions(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(key_id): ApiPath<Uuid>,
) -> Result<Json<KmsKeyVersionList>, ApiError> {
    let access = state.access(org);
    let items = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let key = read_key(c, key_id, false).await?;
                require_viewer(c, &access, key.project_id).await?;
                let rows = sql::query(
                    "SELECT version, public_key IS NOT NULL AS has_public_key, created_at \
                     FROM kms_key_versions WHERE key_id = $1 ORDER BY version DESC",
                )
                .bind(key_id)
                .fetch_all(&mut *c)
                .await?;
                rows.iter()
                    .map(|r| {
                        let version = u32_col(r, "version")?;
                        Ok(KmsKeyVersion {
                            version,
                            retired: version < key.min_version,
                            has_public_key: r.try_get("has_public_key")?,
                            created_at: utc(r, "created_at")?,
                        })
                    })
                    .collect::<sql::Result<Vec<_>>>()
                    .map_err(ApiError::from)
            })
        })
        .await?;
    Ok(Json(KmsKeyVersionList { items }))
}

/// The key and the public key of one of its versions (`None` when the version has none or does not exist).
async fn public_key_of(
    c: &mut PgConnection,
    access: &Access,
    key_id: Uuid,
    version: Option<u32>,
) -> Result<(KmsKey, u32, Option<Vec<u8>>), ApiError> {
    let key = read_key(c, key_id, false).await?;
    require_viewer(c, access, key.project_id).await?;
    let v = version.unwrap_or(key.primary_version);
    let stored = i32::try_from(v).map_err(|_| ApiError::not_found())?;
    let pk: Option<Option<Vec<u8>>> = sql::query_scalar(
        "SELECT public_key FROM kms_key_versions WHERE key_id = $1 AND version = $2",
    )
    .bind(key_id)
    .bind(stored)
    .fetch_optional(&mut *c)
    .await?;
    Ok((key, v, pk.flatten()))
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct PublicKeyParams {
    /// The version; the primary version when left out.
    #[serde(default)]
    pub version: Option<u32>,
}

#[utoipa::path(
    get,
    path = "/v1/kms/keys/{key_id}/public-key",
    operation_id = "get_kms_public_key",
    tag = "kms",
    summary = "The public key of an asymmetric key's version (the project's viewers)",
    description = "Encrypt to an `x-wing` key, or check an `ml-dsa`/`ed25519` signature, anywhere with this and no call to Locksmith.",
    params(("key_id" = Uuid, Path, description = "Key id"), PublicKeyParams),
    responses(
        (status = 200, description = "The public key", body = KmsPublicKey),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn public_key(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(key_id): ApiPath<Uuid>,
    ApiQuery(params): ApiQuery<PublicKeyParams>,
) -> Result<Json<KmsPublicKey>, ApiError> {
    let access = state.access(org);
    let out = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move { public_key_of(c, &access, key_id, params.version).await })
        })
        .await?;
    let (key, version, pk) = out;
    let pk = pk.ok_or_else(ApiError::not_found)?;
    Ok(Json(KmsPublicKey {
        key_id: key.id,
        version,
        spec: key.spec,
        public_key: B64.encode(pk),
    }))
}

#[utoipa::path(
    post,
    path = "/v1/kms/keys/{key_id}/verify",
    operation_id = "verify_kms_signature",
    tag = "kms",
    summary = "Check a signature made with a key (the project's viewers)",
    description = "Uses only the public key of the version the signature names, so a person may check what an agent signed. A retired version or a key pending deletion still verifies: verifying needs no secret.",
    params(("key_id" = Uuid, Path, description = "Key id")),
    request_body = KmsVerifyRequest,
    responses(
        (status = 200, description = "Whether it holds", body = KmsVerifyResult),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn verify(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(key_id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<KmsVerifyRequest>,
) -> Result<Json<KmsVerifyResult>, ApiError> {
    let message = b64("message", &input.message)?;
    let token = b64("signature", &input.signature)?;
    let header = ls_kms::TokenHeader::parse(&token)
        .map_err(|_| ApiError::validation("`signature` is not a Locksmith signature token"))?;
    let access = state.access(org);
    let (key, pk, public_id) = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let (key, _, pk) =
                    public_key_of(c, &access, key_id, Some(header.key_version)).await?;
                let public_id = key_public_id(c, key_id).await?;
                Ok::<_, ApiError>((key, pk, public_id))
            })
        })
        .await?;
    let spec = spec_of_key(&key)?;
    if spec.usage() != Usage::SignVerify {
        return Err(ApiError::unprocessable("this key does not sign"));
    }
    let result = ls_kms::verify_token(
        &token_ids(key.id, &public_id),
        spec,
        |_| pk.clone(),
        &message,
        &token,
    );
    match result {
        Ok(valid) => Ok(Json(KmsVerifyResult {
            valid,
            key_version: header.key_version,
        })),
        Err(ls_kms::KmsError::TooLarge) => {
            Err(ApiError::validation("`message` must be at most 64 KiB"))
        }
        Err(ls_kms::KmsError::WrongKey) => Err(ApiError::unprocessable(
            "the signature was not made with this key",
        )),
        Err(ls_kms::KmsError::VersionUnavailable) => Err(ApiError::unprocessable(
            "the signature names a version this key does not have",
        )),
        Err(_) => Ok(Json(KmsVerifyResult {
            valid: false,
            key_version: header.key_version,
        })),
    }
}

// ---- grants ----

#[utoipa::path(
    get,
    path = "/v1/kms/keys/{key_id}/grants",
    operation_id = "list_kms_grants",
    tag = "kms",
    summary = "The agents that may use a key (the project's viewers)",
    params(("key_id" = Uuid, Path, description = "Key id")),
    responses(
        (status = 200, description = "Oldest first", body = KmsGrantList),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn list_grants(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(key_id): ApiPath<Uuid>,
) -> Result<Json<KmsGrantList>, ApiError> {
    let access = state.access(org);
    let items = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let key = read_key(c, key_id, false).await?;
                require_viewer(c, &access, key.project_id).await?;
                let rows = sql::query(sqlx_core::sql_str::AssertSqlSafe(format!(
                    "SELECT {GRANT_COLS} FROM kms_key_grants WHERE key_id = $1 ORDER BY created_at, id"
                )))
                .bind(key_id)
                .fetch_all(&mut *c)
                .await?;
                rows.iter()
                    .map(grant_row)
                    .collect::<sql::Result<Vec<_>>>()
                    .map_err(ApiError::from)
            })
        })
        .await?;
    Ok(Json(KmsGrantList { items }))
}

#[utoipa::path(
    post,
    path = "/v1/kms/keys/{key_id}/grants",
    operation_id = "create_kms_grant",
    tag = "kms",
    summary = "Let an agent use a key for some operations (those who manage the project)",
    description = "The agent uses the key through the gateway and never receives it. One grant per agent and key; change it with `PATCH`.",
    params(("key_id" = Uuid, Path, description = "Key id")),
    request_body = NewKmsGrant,
    responses(
        (status = 201, description = "Given", body = KmsGrant),
        CreateErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn create_grant(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(key_id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<NewKmsGrant>,
) -> Result<Response, ApiError> {
    if input
        .expires_at
        .is_some_and(|t| t <= OffsetDateTime::now_utc())
    {
        return Err(ApiError::validation("`expires_at` must be in the future"));
    }
    let binder = org;
    let org_id = org.org_id;
    let actor = org.actor();
    let me = org.user;
    let access = state.access(org);
    let grant = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let key = read_key(c, key_id, false).await?;
                require_manager(c, &access, key.project_id).await?;
                let ops = op_strings(&check_operations(spec_of_key(&key)?, &input.operations)?);
                let people = crate::agent_rights::agent_people(c, input.agent_id)
                    .await?
                    .ok_or_else(|| ApiError::unprocessable("no such agent in this workspace"))?;
                crate::agent_rights::may_grant_to(&binder, &people)?;
                let row = sql::query(sqlx_core::sql_str::AssertSqlSafe(format!(
                    "INSERT INTO kms_key_grants (org_id, key_id, agent_id, operations, expires_at, created_by) \
                     VALUES ($1, $2, $3, $4, $5, $6) RETURNING {GRANT_COLS}"
                )))
                .bind(org_id)
                .bind(key_id)
                .bind(input.agent_id)
                .bind(&ops)
                .bind(input.expires_at)
                .bind(me)
                .fetch_one(&mut *c)
                .await
                .map_err(|e| {
                    let unique = e
                        .as_database_error()
                        .is_some_and(|d| d.kind() == sqlx_core::error::ErrorKind::UniqueViolation);
                    if unique {
                        ApiError::conflict("this agent already has a grant on this key; change it instead")
                    } else {
                        e.into()
                    }
                })?;
                let grant = grant_row(&row)?;
                crate::audit::append(
                    c,
                    org_id,
                    &grant_event(kind::KMS_GRANT_GIVEN, actor, &key, &grant),
                )
                .await?;
                Ok::<_, ApiError>(grant)
            })
        })
        .await?;
    Ok(created(
        format!("/v1/kms/keys/{key_id}/grants/{}", grant.id),
        grant,
    ))
}

#[utoipa::path(
    patch,
    path = "/v1/kms/keys/{key_id}/grants/{grant_id}",
    operation_id = "update_kms_grant",
    tag = "kms",
    summary = "Change what an agent may do with a key, or until when (those who manage the project)",
    params(
        ("key_id" = Uuid, Path, description = "Key id"),
        ("grant_id" = Uuid, Path, description = "Grant id"),
    ),
    request_body = KmsGrantUpdate,
    responses(
        (status = 200, description = "Changed", body = KmsGrant),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn update_grant(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath((key_id, grant_id)): ApiPath<(Uuid, Uuid)>,
    ApiJson(input): ApiJson<KmsGrantUpdate>,
) -> Result<Json<KmsGrant>, ApiError> {
    if input.clear_expiry && input.expires_at.is_some() {
        return Err(ApiError::validation(
            "send `expires_at` or `clear_expiry`, not both",
        ));
    }
    if input
        .expires_at
        .is_some_and(|t| t <= OffsetDateTime::now_utc())
    {
        return Err(ApiError::validation("`expires_at` must be in the future"));
    }
    let binder = org;
    let org_id = org.org_id;
    let actor = org.actor();
    let access = state.access(org);
    let grant = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let key = read_key(c, key_id, false).await?;
                require_manager(c, &access, key.project_id).await?;
                let ops = match &input.operations {
                    Some(o) => Some(op_strings(&check_operations(spec_of_key(&key)?, o)?)),
                    None => None,
                };
                let agent: Option<Uuid> = sql::query_scalar(
                    "SELECT agent_id FROM kms_key_grants WHERE id = $1 AND key_id = $2 FOR UPDATE",
                )
                .bind(grant_id)
                .bind(key_id)
                .fetch_optional(&mut *c)
                .await?;
                let agent = agent.ok_or_else(ApiError::not_found)?;
                if let Some(people) = crate::agent_rights::agent_people(c, agent).await? {
                    crate::agent_rights::may_grant_to(&binder, &people)?;
                }
                let row = sql::query(sqlx_core::sql_str::AssertSqlSafe(format!(
                    "UPDATE kms_key_grants SET operations = coalesce($2, operations), \
                       expires_at = CASE WHEN $4 THEN NULL ELSE coalesce($3, expires_at) END \
                     WHERE id = $1 RETURNING {GRANT_COLS}"
                )))
                .bind(grant_id)
                .bind(ops)
                .bind(input.expires_at)
                .bind(input.clear_expiry)
                .fetch_one(&mut *c)
                .await?;
                let grant = grant_row(&row)?;
                crate::audit::append(
                    c,
                    org_id,
                    &grant_event(kind::KMS_GRANT_CHANGED, actor, &key, &grant),
                )
                .await?;
                Ok::<_, ApiError>(grant)
            })
        })
        .await?;
    Ok(Json(grant))
}

#[utoipa::path(
    delete,
    path = "/v1/kms/keys/{key_id}/grants/{grant_id}",
    operation_id = "delete_kms_grant",
    tag = "kms",
    summary = "Stop an agent using a key (those who manage the project)",
    params(
        ("key_id" = Uuid, Path, description = "Key id"),
        ("grant_id" = Uuid, Path, description = "Grant id"),
    ),
    responses(
        (status = 204, description = "Removed"),
        super::responses::DeleteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn delete_grant(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath((key_id, grant_id)): ApiPath<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let org_id = org.org_id;
    let actor = org.actor();
    let access = state.access(org);
    state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let key = read_key(c, key_id, false).await?;
                require_manager(c, &access, key.project_id).await?;
                let row = sql::query(sqlx_core::sql_str::AssertSqlSafe(format!(
                    "DELETE FROM kms_key_grants WHERE id = $1 AND key_id = $2 RETURNING {GRANT_COLS}"
                )))
                .bind(grant_id)
                .bind(key_id)
                .fetch_optional(&mut *c)
                .await?;
                let grant = super::one(row, grant_row)?;
                crate::audit::append(
                    c,
                    org_id,
                    &grant_event(kind::KMS_GRANT_REMOVED, actor, &key, &grant),
                )
                .await?;
                Ok::<_, ApiError>(StatusCode::NO_CONTENT)
            })
        })
        .await
}

// ---- internal: the gateway ----

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct MaterialParams {
    /// The agent asking. Its grant decides `operations`.
    pub agent_id: Uuid,
    /// The version a ciphertext, signature or MAC names, when the operation reads one. The answer
    /// carries the primary version and this one (when it is still live), never the whole history.
    #[serde(default)]
    pub version: Option<u32>,
}

/// One version's wrapped seed, for the gateway to unwrap. Never the seed.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct KmsVersionMaterial {
    pub version: u32,
    /// The key service key that wrapped it, e.g. `gateway:v1`.
    pub wrap_key_id: String,
    /// A0-7 `dek-wrap` blob of the seed (binding: org, key id, version, `dek-wrap`), standard base64.
    #[schema(content_encoding = "base64")]
    pub wrapped_key: String,
    /// `rsa-3072` only: the version's private key, encrypted under the seed (AES-256-GCM), standard base64. Useless
    /// without the seed, which only the gateway unwraps.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(content_encoding = "base64")]
    pub sealed_private_key: Option<String>,
}

/// What the gateway needs to run an agent's operation on a key.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct KmsKeyMaterial {
    pub key_id: Uuid,
    /// The key's public id (`kms_...`), the id agents are given. New tokens name
    /// `ls_kms::token_key_id` of it, never `key_id`.
    pub public_id: String,
    pub project_id: Uuid,
    pub spec: String,
    /// `enabled`, `disabled` or `pending_deletion`. Only `enabled` carries versions.
    pub state: String,
    pub primary_version: u32,
    pub min_version: u32,
    /// What the agent's grant allows now: empty without a live grant.
    pub operations: Vec<String>,
    /// The workspace used all the key operations its plan allows this month: the gateway refuses
    /// the operation (`429 operations_limit`), and no versions come.
    #[serde(default)]
    pub operations_limit_reached: bool,
    /// The primary version and the asked `version` when it lies in `min_version..=primary_version`;
    /// empty unless the key is enabled and the agent has a live grant.
    pub versions: Vec<KmsVersionMaterial>,
}

#[utoipa::path(
    get,
    path = "/internal/v1/kms/keys/{key_id}/material",
    operation_id = "get_internal_kms_key_material",
    tag = "internal",
    summary = "A key's wrapped versions and an agent's grant on it (gateway only; never a key)",
    description = "Rotates a key whose schedule is due first, so a scheduled rotation needs no job. Versions come only when the key is enabled and the agent holds an unexpired grant.",
    params(
        ("key_id" = String, Path, description = "The key's public id (`kms_...`), or its uuid"),
        MaterialParams,
        ("X-Locksmith-Org" = Uuid, Header, description = "The org the agent belongs to"),
    ),
    responses(
        (status = 200, description = "The key's state, the agent's operations and the wrapped versions", body = KmsKeyMaterial),
        InternalReadErrors,
    ),
    security(("service_token" = []))
)]
pub async fn internal_material(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
    ApiPath(key): ApiPath<String>,
    ApiQuery(params): ApiQuery<MaterialParams>,
) -> Result<Json<KmsKeyMaterial>, ApiError> {
    let kms = state.kms().cloned();
    let org_id = org.org_id;
    let (out, hold_changed) = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                // Agents are given the public id; the uuid still works for older callers. Inside
                // the bound org, so another org's key is a plain `404`.
                let key_id = match Uuid::parse_str(&key) {
                    Ok(id) => id,
                    Err(_) => crate::public_id::Kind::KmsKey.resolve(c, &key).await?,
                };
                material_for(
                    c,
                    kms.as_deref(),
                    org_id,
                    key_id,
                    params.agent_id,
                    params.version,
                )
                .await
            })
        })
        .await?;
    if hold_changed {
        state.forget_holds(org_id);
    }
    Ok(Json(out))
}

/// The workspace hold the monthly operations limit places. It stops [`OPS_STOP`], which
/// [`material_for`] checks: while any live hold stops it, agents get no key material. Placed when a
/// counted use reaches the plan's limit, lifted when the month's count is under it again (a new
/// month, or a plan with a higher limit or none).
pub const OPS_HOLD: &str = "kms.ops";
/// The stop the KMS checks. Any hold may name it: an admin or a security quarantine can pause key
/// operations the same way.
pub const OPS_STOP: &str = "kms_ops";
const OPS_HOLD_REASON: &str = "This workspace used every key operation its plan allows this month. \
     Agents' key operations start again when the monthly count resets, or on a plan with a higher limit.";

/// The plan's monthly KMS operations limit, `None` when it has none.
async fn ops_limit(c: &mut PgConnection, org_id: Uuid) -> Result<Option<i64>, ApiError> {
    Ok(crate::plans::read(c, org_id)
        .await?
        .limits
        .get(ls_entitlements::Limit::KmsOperationsPerMonth))
}

/// Bring the [`OPS_HOLD`] hold in line with the month's count: placed while the limit is reached, lifted once it is
/// not. Answers whether it changed (so the caller clears the holds cache after its transaction commits) and whether
/// any live hold stops key operations ([`OPS_STOP`]) once it ran, from one read of the holds. With no limit on the
/// plan the month's count is not read.
async fn ops_hold(
    c: &mut PgConnection,
    org_id: Uuid,
    limit: Option<i64>,
) -> Result<(bool, bool), ApiError> {
    let reached = match limit {
        Some(max) => crate::plans::kms_operations_this_month(c).await? >= max,
        None => false,
    };
    let holds = crate::holds::active(c, org_id).await?;
    let held = holds.0.iter().any(|h| h.key == OPS_HOLD);
    let others_stop = holds
        .0
        .iter()
        .any(|h| h.key != OPS_HOLD && h.stops.iter().any(|s| s == OPS_STOP));
    match (reached, held) {
        (true, false) => {
            let changed = crate::holds::place(
                c,
                org_id,
                OPS_HOLD,
                &[OPS_STOP],
                OPS_HOLD_REASON,
                crate::audit::KMS_LIMIT_ACTOR,
            )
            .await?;
            Ok((changed, true))
        }
        (false, true) => {
            let changed =
                crate::holds::lift(c, org_id, OPS_HOLD, crate::audit::KMS_LIMIT_ACTOR).await?;
            Ok((changed, others_stop))
        }
        _ => Ok((false, held || others_stop)),
    }
}

/// The material an agent may use on a key, rotating it first when its schedule is due. Inside the bound org.
///
/// Ordinary reads take no row lock, so concurrent uses of one key do not queue. Only when a
/// scheduled rotation is due is the key read again `FOR UPDATE` and checked again, so a rotation
/// happens once however many requests see it due.
pub async fn material_for(
    c: &mut PgConnection,
    kms: Option<&dyn DekWrapper>,
    org_id: Uuid,
    key_id: Uuid,
    agent_id: Uuid,
    version: Option<u32>,
) -> Result<(KmsKeyMaterial, bool), ApiError> {
    let due = |k: &KmsKey| {
        usable(k)
            && k.next_rotation_at
                .is_some_and(|t| t <= OffsetDateTime::now_utc())
    };
    let mut key = read_key(c, key_id, false).await?;
    if due(&key)
        && let Some(kms) = kms
    {
        let locked = read_key(c, key_id, true).await?;
        key = locked;
        if due(&key) {
            key = rotate_locked(c, kms, org_id, &key).await?;
            crate::audit::append(
                c,
                org_id,
                &key_event(
                    kind::KMS_KEY_ROTATED,
                    crate::audit::KMS_ROTATION_ACTOR,
                    org_id,
                    &key,
                    |a| a.int(attr::VERSION, i64::from(key.primary_version)),
                ),
            )
            .await?;
        }
    }
    let ops: Option<Vec<String>> = sql::query_scalar(
        "SELECT operations FROM kms_key_grants \
         WHERE key_id = $1 AND agent_id = $2 AND (expires_at IS NULL OR expires_at > now())",
    )
    .bind(key_id)
    .bind(agent_id)
    .fetch_optional(&mut *c)
    .await?;
    let operations = ops.unwrap_or_default();
    // The limit is a workspace hold: bring it in line with the count (a new month lifts it), then
    // refuse while any live hold stops key operations.
    let limit = ops_limit(c, org_id).await?;
    let (hold_changed, stopped) = ops_hold(c, org_id, limit).await?;
    let operations_limit_reached = usable(&key) && !operations.is_empty() && stopped;
    let versions = if usable(&key) && !operations.is_empty() && !operations_limit_reached {
        let rows = sql::query(
            "SELECT version, wrap_key_id, wrapped_key, sealed_private_key FROM kms_key_versions \
             WHERE key_id = $1 AND (version = $3 OR (version = $4 AND version BETWEEN $2 AND $3)) \
             ORDER BY version",
        )
        .bind(key_id)
        .bind(key.min_version as i32)
        .bind(key.primary_version as i32)
        .bind(version.and_then(|v| i32::try_from(v).ok()).unwrap_or(-1))
        .fetch_all(&mut *c)
        .await?;
        rows.iter()
            .map(|r| {
                Ok(KmsVersionMaterial {
                    version: u32_col(r, "version")?,
                    wrap_key_id: r.try_get("wrap_key_id")?,
                    wrapped_key: B64.encode(r.try_get::<Vec<u8>, _>("wrapped_key")?),
                    sealed_private_key: r
                        .try_get::<Option<Vec<u8>>, _>("sealed_private_key")?
                        .map(|b| B64.encode(b)),
                })
            })
            .collect::<sql::Result<Vec<_>>>()?
    } else {
        Vec::new()
    };
    let public_id = key_public_id(c, key.id).await?;
    Ok((
        KmsKeyMaterial {
            key_id: key.id,
            public_id,
            project_id: key.project_id,
            spec: key.spec,
            state: key.state,
            primary_version: key.primary_version,
            min_version: key.min_version,
            operations,
            operations_limit_reached,
            versions,
        },
        hold_changed,
    ))
}

/// Why the gateway refused or failed an operation. A closed list, so the ledger holds no free text.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, ToSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum KmsUseReason {
    /// The agent has no live grant on the key.
    NoGrant,
    /// The grant does not include the operation.
    OperationNotAllowed,
    /// The key is turned off.
    KeyDisabled,
    /// The key is pending deletion, or deleted.
    KeyPendingDeletion,
    /// The token names a retired version.
    VersionRetired,
    /// The input was malformed, too large or for another key.
    BadInput,
    /// A ciphertext or MAC failed its integrity check.
    Integrity,
    /// The key service could not unwrap the key.
    KeyService,
    /// The workspace used all the key operations its plan allows this month.
    OperationsLimit,
}

impl KmsUseReason {
    fn code(self) -> Code {
        match self {
            Self::NoGrant => Code::new("no_grant"),
            Self::OperationNotAllowed => Code::new("operation_not_allowed"),
            Self::KeyDisabled => Code::new("key_disabled"),
            Self::KeyPendingDeletion => Code::new("key_pending_deletion"),
            Self::VersionRetired => Code::new("version_retired"),
            Self::BadInput => Code::new("bad_input"),
            Self::Integrity => Code::new("integrity"),
            Self::KeyService => Code::new("key_service"),
            Self::OperationsLimit => Code::new("operations_limit"),
        }
    }
}

/// `ok`, `denied` or `error`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, ToSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum KmsUseOutcome {
    Ok,
    Denied,
    Error,
}

/// One use of a key by an agent, as the gateway saw it. Ids and codes only.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewKmsUse {
    pub agent_id: Uuid,
    pub key_id: Uuid,
    /// One of the eight operations.
    pub operation: String,
    pub outcome: KmsUseOutcome,
    /// The key version used, when one was.
    #[serde(default)]
    pub key_version: Option<u32>,
    /// Required unless the outcome is `ok`.
    #[serde(default)]
    pub reason: Option<KmsUseReason>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct KmsUseRecorded {
    pub id: Uuid,
    pub seq: u64,
}

#[utoipa::path(
    post,
    path = "/internal/v1/kms/events",
    operation_id = "append_kms_use",
    tag = "internal",
    summary = "Record an agent's use of a key (gateway only)",
    description = "Appends `kms.used` with the agent as actor. The gateway records each operation before it answers, and answers `503` when this fails: no use goes unrecorded.",
    params(("X-Locksmith-Org" = Uuid, Header, description = "The org the agent belongs to")),
    request_body = NewKmsUse,
    responses(
        (status = 201, description = "Appended", body = KmsUseRecorded),
        InternalWriteErrors,
    ),
    security(("service_token" = []))
)]
pub async fn internal_use(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
    ApiJson(input): ApiJson<NewKmsUse>,
) -> Result<(StatusCode, Json<KmsUseRecorded>), ApiError> {
    let op = Operation::parse(&input.operation)
        .ok_or_else(|| ApiError::validation("`operation` is not a KMS operation"))?;
    let (out, reason) = match (input.outcome, input.reason) {
        (KmsUseOutcome::Ok, None) => (outcome::OK, None),
        (KmsUseOutcome::Ok, Some(_)) => {
            return Err(ApiError::validation("an `ok` use takes no `reason`"));
        }
        (_, None) => return Err(ApiError::validation("`reason` is required")),
        (KmsUseOutcome::Denied, Some(r)) => (outcome::DENIED, Some(r)),
        (KmsUseOutcome::Error, Some(r)) => (outcome::ERROR, Some(r)),
    };
    let counts = input.outcome == KmsUseOutcome::Ok;
    let org_id = org.org_id;
    let (a, hold_changed) = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                let project: Option<Uuid> =
                    sql::query_scalar("SELECT project_id FROM kms_keys WHERE id = $1")
                        .bind(input.key_id)
                        .fetch_optional(&mut *c)
                        .await?;
                let mut attrs = Attrs::new().id(attr::KMS_KEY_ID, input.key_id);
                if let Some(p) = project {
                    attrs = attrs.id(attr::PROJECT_ID, p);
                }
                if let Ok(t) = Text::parse(op.as_str()) {
                    attrs = attrs.text(attr::OPERATION, t);
                }
                if let Some(v) = input.key_version {
                    attrs = attrs.int(attr::VERSION, i64::from(v));
                }
                if let Some(r) = reason {
                    attrs = attrs.code(attr::REASON, r.code());
                }
                let event = Event {
                    kind: kind::KMS_USED,
                    actor: Actor::Agent(input.agent_id),
                    target: Some(Target::Agent(input.agent_id)),
                    outcome: out,
                    attrs,
                };
                let a = crate::audit::append(c, org_id, &event).await?;
                let mut hold_changed = false;
                if counts {
                    crate::plans::count_kms_operation(c, org_id).await?;
                    // With no limit there is nothing to place; a hold left from a lower plan is lifted by the
                    // next operation's own check ([`material_for`]).
                    if let Some(limit) = ops_limit(c, org_id).await? {
                        hold_changed = ops_hold(c, org_id, Some(limit)).await?.0;
                    }
                }
                Ok::<_, ApiError>((a, hold_changed))
            })
        })
        .await?;
    if hold_changed {
        state.forget_holds(org_id);
    }
    Ok((
        StatusCode::CREATED,
        Json(KmsUseRecorded {
            id: a.id,
            seq: a.seq,
        }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_follow_the_table_rule() {
        for ok in ["a", "Z9", "signing-key.v2", "x_y"] {
            assert!(check_name(ok).is_ok(), "{ok}");
        }
        for bad in ["", ".a", "-a", "a b", "é", &"a".repeat(101)] {
            assert!(check_name(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn grant_operations_must_fit_the_spec() {
        let ops = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert_eq!(
            check_operations(KeySpec::Aes256Gcm, &ops(&["decrypt", "encrypt", "encrypt"])).unwrap(),
            vec![Operation::Encrypt, Operation::Decrypt]
        );
        assert!(check_operations(KeySpec::Aes256Gcm, &ops(&["sign"])).is_err());
        assert!(check_operations(KeySpec::MlDsa65, &ops(&["sign", "verify"])).is_ok());
        assert!(check_operations(KeySpec::HmacSha256, &ops(&["encrypt"])).is_err());
        assert!(check_operations(KeySpec::XWing, &ops(&[])).is_err());
        assert!(check_operations(KeySpec::XWing, &ops(&["nope"])).is_err());
    }

    #[test]
    fn operation_names_match_the_migration() {
        let sql = include_str!("../../migrations/0073_kms_keys.sql");
        for op in Operation::ALL {
            assert!(
                sql.contains(&format!("'{}'", op.as_str())),
                "{}",
                op.as_str()
            );
        }
        // The key types a key may have, as the last migration that adds one lists them.
        let sql = include_str!("../../migrations/0142_kms_rsa_ecdsa.sql");
        for spec in KeySpec::ALL {
            assert!(
                sql.contains(&format!("'{}'", spec.as_str())),
                "{}",
                spec.as_str()
            );
        }
    }

    #[test]
    fn seed_bindings_are_per_key_and_version() {
        let (org, k1, k2) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
        let a = seed_binding(org, k1, 1);
        assert_eq!(a.purpose, Purpose::DekWrap);
        assert_ne!(a.secret_id, seed_binding(org, k2, 1).secret_id);
        assert_ne!(a.version, seed_binding(org, k1, 2).version);
    }

    #[test]
    fn use_reasons_are_codes() {
        for r in [
            KmsUseReason::NoGrant,
            KmsUseReason::OperationNotAllowed,
            KmsUseReason::KeyDisabled,
            KmsUseReason::KeyPendingDeletion,
            KmsUseReason::VersionRetired,
            KmsUseReason::BadInput,
            KmsUseReason::Integrity,
            KmsUseReason::KeyService,
            KmsUseReason::OperationsLimit,
        ] {
            let _ = r.code();
        }
    }
}
