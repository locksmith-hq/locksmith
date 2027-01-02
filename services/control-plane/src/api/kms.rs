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

/// Whether a row of `kms_keys` is still a key: one past its deletion date is gone for good, though its row says
/// `pending_deletion`. The one place that says so, for every query that has to know.
macro_rules! key_exists {
    () => {
        "(state <> 'pending_deletion' OR deletion_at > now())"
    };
}

mod gateway;
mod grants;
mod lifecycle;
mod shapes;
mod versions;

pub use gateway::*;
pub use grants::*;
pub use lifecycle::*;
pub use shapes::*;
pub use versions::*;

const MAX_NAME_CHARS: usize = 100;
const MAX_DESCRIPTION_CHARS: usize = 500;
const MIN_DELETION_DAYS: u32 = 7;
const MAX_DELETION_DAYS: u32 = 30;
const MAX_ROTATION_DAYS: u32 = 3650;
/// Most keys one list returns. A plan limits keys long before this.
const MAX_LIST: i64 = 1000;

pub(crate) use key_exists;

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

#[cfg(test)]
mod tests;
