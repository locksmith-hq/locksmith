//! Secret sharing by link (owner decision 2026-12-06).
//!
//! A share hands one value to someone outside the workspace through a link that expires and counts its views. The
//! link carries a 32-byte link key after `#`, which no server sees; this API stores only the key's public half, a
//! hash of a lookup derived from it, the value's ciphertext and its data key sealed with HPKE to the link key. See
//! `ls_envelope::share` for the crypto and migration 0048 for the table.
//!
//! - A pasted value: the browser seals it and sends both blobs. Any member may share one.
//! - A saved secret: its current version is shared as stored. Only those who manage the project (workspace owners
//!   and admins, the project's admins) may, and a production secret needs `confirm_production`. This API cannot
//!   open the version's data key, so the gateway seals it to the link ([`crate::share_rewrap`]); until it has, the
//!   share does not open, and if it cannot, the share is revoked and the request answers `503`.
//! - Every project has its own Secret sharing page: `GET /v1/shares?project_id=` lists that project's links (saved
//!   secrets of the project, and values pasted on its page). Workspace owners and admins see and revoke every link,
//!   a project's admins every link of that project, anyone else their own.
//! - Revoking drops the data key sealed to the link (`wrapped_dek`), so the link can never open again.
//! - The maker picks how long a link lives (a minute to five years, or no expiration) and how often it opens (1 to
//!   999 views, or no view limit). A link stops at whichever limit it reaches first, and when it is revoked.
//! - A plan may allow less: a shorter life, fewer views, and so many open links at once (`403 plan-limit`).
//! - `POST /v1/shares/open` is the link's page: no sign-in, the lookup only. It counts a view and returns the
//!   blobs, or `404` for every share that is unknown, expired, used up or revoked.
//!
//! Nothing here logs or records the label, the lookup, the link key or the value. The ledger gets `share.created`,
//! `share.opened` and `share.revoked`.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD};
use ls_entitlements::Limit;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::{Duration, OffsetDateTime};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::extract::{ApiJson, ApiPath, ApiQuery};
use super::responses::{CreateErrors, DeleteErrors, ListErrors};
use super::{created, utc, utc_opt};
use crate::app::AppState;
use crate::audit::{self, ShareFacts};
use crate::auth::{OrgBinding, ServiceOrgBinding};
use crate::authz::Permission;
use crate::db::sql::{self, PgRow, Row};
use crate::plans::{self, Counted};
use crate::policy;
use crate::problem::{ApiError, Kind};
use crate::project_access::Access;
use crate::share_rewrap::{LINK_PUBLIC_KEY_LEN, LINK_WRAP_LEN};

/// How long a link may live, when it expires: one minute to five years.
const MIN_TTL_SECS: i64 = 60;
const MAX_TTL_SECS: i64 = 5 * 365 * 86_400;
const MAX_VIEWS: i32 = 999;
const MAX_LABEL_CHARS: usize = 200;
/// A0-7 header(20) + nonce(12) + tag(16) around an empty payload.
const MIN_PAYLOAD: usize = 48;
const MAX_CIPHERTEXT_CHARS: usize = 100_000;
/// How long the gateway has to seal a new share's data key.
const REWRAP_WINDOW_SECS: i64 = 60;

/// One share link, as its maker and the workspace's owners and admins see it. Never the link, its key or the value.
#[derive(Debug, Serialize, ToSchema)]
pub struct Share {
    pub id: Uuid,
    /// What it is, in the maker's words.
    pub label: String,
    /// `secret` for a saved secret, `value` for a pasted value.
    #[schema(example = "secret")]
    pub kind: String,
    pub project_id: Option<Uuid>,
    pub environment_id: Option<Uuid>,
    pub secret_id: Option<Uuid>,
    /// The saved secret's name (a pasted value has none).
    pub secret_name: Option<String>,
    /// The version shared (1 for a pasted value).
    pub version: i32,
    /// Public id of the user who made it; null once they are no longer a member of the workspace.
    pub created_by: Option<String>,
    pub created_by_email: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub created_at: OffsetDateTime,
    /// When the link stops opening; null when it has no expiration.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime, required = true)]
    pub expires_at: Option<OffsetDateTime>,
    pub views: i32,
    /// How many times it can be opened; null when it has no view limit.
    #[schema(required = true)]
    pub max_views: Option<i32>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub revoked_at: Option<OffsetDateTime>,
    /// `active`, `expired`, `used` (no views left), `revoked`, `preparing` (its key is being sealed) or `failed` (that
    /// never finished, so the link opens nothing).
    #[schema(example = "active")]
    pub state: String,
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ShareFilter {
    /// Only this project's links: its saved secrets', and values pasted on its page.
    pub project_id: Option<Uuid>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ShareList {
    pub items: Vec<Share>,
}

/// A pasted value, sealed in the browser to the link key: version 1, bound to `(org, bind_id)`.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PastedValue {
    /// The 16 bytes the browser bound the value to (fresh random bytes), base64url: opaque sealing data, not an id.
    pub bind_ref: String,
    /// A0-7 `secret-payload` blob, base64.
    #[schema(max_length = 100000)]
    pub ciphertext: String,
    /// The data key sealed with HPKE to the link key (alg_id 3, 100 bytes), base64.
    #[schema(max_length = 200)]
    pub wrapped_dek: String,
    /// The project whose Secret sharing page made it, so it is listed there. The caller must be able to open it.
    #[serde(default)]
    pub project_id: Option<Uuid>,
}

/// A saved secret: its current version is shared.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SharedSecret {
    pub project_id: Uuid,
    pub environment_id: Uuid,
    pub secret_id: Uuid,
    /// Must be `true` for a secret in a production environment: the person confirmed they share production.
    #[serde(default)]
    pub confirm_production: bool,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewShare {
    /// What it is, for the list (at most 200 characters). Not shown to whoever opens the link.
    pub label: String,
    /// How long the link lives, in seconds: 60 to 157680000 (five years). `null`: no expiration.
    #[serde(deserialize_with = "Option::deserialize")]
    #[schema(required = true, minimum = 60, maximum = 157_680_000)]
    pub expires_in_seconds: Option<i64>,
    /// How many times it can be opened, 1 to 999. `null`: no view limit.
    #[serde(deserialize_with = "Option::deserialize")]
    #[schema(required = true, minimum = 1, maximum = 999)]
    pub max_views: Option<i32>,
    /// The lookup the link's page will send: base64url (no padding) of 32 bytes, a hash of the link key.
    pub lookup: String,
    /// The link key's X-Wing public half, base64 (1216 bytes).
    pub link_public_key: String,
    /// A pasted value. Exactly one of `pasted` and `secret`.
    #[serde(default)]
    pub pasted: Option<PastedValue>,
    /// A saved secret. Exactly one of `pasted` and `secret`.
    #[serde(default)]
    pub secret: Option<SharedSecret>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct OpenShare {
    /// The lookup the link's page derived from the link key: base64url (no padding) of 32 bytes.
    pub lookup: String,
}

/// What the link's page needs to open the value with the link key. Ciphertext and a sealed key only.
#[derive(Debug, Serialize, ToSchema)]
pub struct OpenedShare {
    pub label: String,
    /// What the envelope is bound to (opaque sealing data: base64url of 16 bytes each), and its version.
    pub org_ref: String,
    pub bind_ref: String,
    pub version: i32,
    #[schema(content_encoding = "base64")]
    pub ciphertext: String,
    #[schema(content_encoding = "base64")]
    pub wrapped_dek: String,
    /// Null when the link has no expiration.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime, required = true)]
    pub expires_at: Option<OffsetDateTime>,
    /// Views left after this one; null when the link has no view limit.
    #[schema(required = true)]
    pub views_left: Option<i32>,
}

/// What the gateway needs to seal a saved secret's data key to a link. Ids and a public key only.
#[derive(Debug, Serialize, ToSchema)]
pub struct ShareRewrapTarget {
    pub share_id: Uuid,
    pub secret_id: Uuid,
    pub version: u32,
    /// The link key's X-Wing public half, base64.
    pub link_public_key: String,
}

fn lookup_hash(lookup: &str) -> Option<[u8; 32]> {
    let raw = URL_SAFE_NO_PAD.decode(lookup.as_bytes()).ok()?;
    (raw.len() == 32).then(|| Sha256::digest(&raw).into())
}

fn fixed32(b64: &str) -> Option<Vec<u8>> {
    B64.decode(b64.as_bytes())
        .ok()
        .filter(|b| b.len() == LINK_PUBLIC_KEY_LEN)
}

fn is_hpke_wrap(b: &[u8]) -> bool {
    b.len() == LINK_WRAP_LEN && b[..4] == [0x4c, 0x53, 1, 4]
}

/// The checks a body passes before anything is read.
fn check(input: &NewShare) -> Result<([u8; 32], Vec<u8>), ApiError> {
    let label = input.label.trim();
    if label.is_empty() || label.chars().count() > MAX_LABEL_CHARS {
        return Err(ApiError::validation("`label` must be 1 to 200 characters"));
    }
    if input
        .expires_in_seconds
        .is_some_and(|t| !(MIN_TTL_SECS..=MAX_TTL_SECS).contains(&t))
    {
        return Err(ApiError::validation(
            "`expires_in_seconds` must be 60 to 157680000 (five years), or null for no expiration",
        ));
    }
    if input
        .max_views
        .is_some_and(|v| !(1..=MAX_VIEWS).contains(&v))
    {
        return Err(ApiError::validation(
            "`max_views` must be 1 to 999, or null for no view limit",
        ));
    }
    let hash = lookup_hash(&input.lookup)
        .ok_or_else(|| ApiError::validation("`lookup` is not 32 bytes of base64url"))?;
    let public = fixed32(&input.link_public_key)
        .ok_or_else(|| ApiError::validation("`link_public_key` is not 32 bytes of base64"))?;
    if input.pasted.is_some() == input.secret.is_some() {
        return Err(ApiError::validation(
            "give exactly one of `pasted` and `secret`",
        ));
    }
    Ok((hash, public))
}

/// What the workspace's plan says about a new link: how long it lives, how often it opens, and how many are open. A
/// link that exists keeps the limits it was made with.
async fn plan_allows(
    c: &mut sql::PgConnection,
    org_id: Uuid,
    expires_in: Option<Duration>,
    max_views: Option<i32>,
) -> Result<(), ApiError> {
    let days = expires_in.map(|d| (d.whole_seconds() + 86_399) / 86_400);
    plans::within(c, org_id, Limit::ShareLinkDays, days).await?;
    plans::within(c, org_id, Limit::ShareLinkViews, max_views.map(i64::from)).await?;
    plans::room(c, org_id, Counted::ShareLinks).await
}

fn state_of(row: &PgRow, now: OffsetDateTime) -> sql::Result<String> {
    let revoked: Option<OffsetDateTime> = row.try_get("revoked_at")?;
    let wrapped: bool = row.try_get("has_key")?;
    let views: i32 = row.try_get("views")?;
    let max: Option<i32> = row.try_get("max_views")?;
    let expires = utc_opt(row, "expires_at")?;
    Ok(if revoked.is_some() {
        "revoked"
    } else if !wrapped {
        // Its key is not there yet. The gateway seals one only within the window, so later it never opens.
        if utc(row, "created_at")? > now - time::Duration::seconds(REWRAP_WINDOW_SECS) {
            "preparing"
        } else {
            "failed"
        }
    } else if expires.is_some_and(|t| t <= now) {
        "expired"
    } else if max.is_some_and(|m| views >= m) {
        "used"
    } else {
        "active"
    }
    .to_owned())
}

macro_rules! share_cols {
    () => {
        "sh.id, sh.label, sh.project_id, sh.environment_id, sh.secret_id, s.name AS secret_name, sh.version, \
         u.public_id AS created_by_public_id, u.email AS created_by_email, sh.created_at, sh.expires_at, sh.views, sh.max_views, \
         sh.revoked_at, sh.wrapped_dek IS NOT NULL AS has_key \
         FROM secret_shares sh \
         LEFT JOIN secrets s ON s.org_id = sh.org_id AND s.id = sh.secret_id \
         LEFT JOIN memberships m ON m.org_id = sh.org_id AND m.user_id = sh.created_by \
         LEFT JOIN users u ON u.id = m.user_id"
    };
}

fn from_row(r: &PgRow, now: OffsetDateTime) -> sql::Result<Share> {
    let secret_id: Option<Uuid> = r.try_get("secret_id")?;
    Ok(Share {
        id: r.try_get("id")?,
        label: r.try_get("label")?,
        kind: if secret_id.is_some() {
            "secret"
        } else {
            "value"
        }
        .to_owned(),
        project_id: r.try_get("project_id")?,
        environment_id: r.try_get("environment_id")?,
        secret_id,
        secret_name: r.try_get("secret_name")?,
        version: r.try_get("version")?,
        created_by: r.try_get("created_by_public_id")?,
        created_by_email: r.try_get("created_by_email")?,
        created_at: utc(r, "created_at")?,
        expires_at: utc_opt(r, "expires_at")?,
        views: r.try_get("views")?,
        max_views: r.try_get("max_views")?,
        revoked_at: r
            .try_get::<Option<OffsetDateTime>, _>("revoked_at")?
            .map(|t| t.to_offset(time::UtcOffset::UTC)),
        state: state_of(r, now)?,
    })
}

/// Workspace owners and admins (and the dev header) see and revoke every share.
fn sees_all(org: &OrgBinding) -> bool {
    org.has(Permission::SharesManage)
}

/// The projects whose every share the caller sees and revokes: those they manage (a project admin). Anyone sees and
/// revokes their own shares.
async fn managed_projects(
    c: &mut sql::PgConnection,
    access: &Access,
) -> Result<Vec<Uuid>, ApiError> {
    let caller = access.caller();
    let scope = access.scope(c).await?;
    Ok(scope
        .projects
        .keys()
        .copied()
        .filter(|p| policy::manages_production(&caller, &scope, *p))
        .collect())
}

#[utoipa::path(
    get,
    path = "/v1/shares",
    operation_id = "list_shares",
    tag = "shares",
    summary = "Share links: every one for workspace owners and admins, a project's for its admins, your own for anyone else",
    params(ShareFilter),
    responses(
        (status = 200, description = "Newest first", body = ShareList),
        ListErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn list(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiQuery(filter): ApiQuery<ShareFilter>,
) -> Result<Json<ShareList>, ApiError> {
    let all = sees_all(&org);
    let me = org.user;
    let access = state.access(org);
    let items = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                if let Some(p) = filter.project_id {
                    access.require_open(c, p).await?;
                }
                let managed = managed_projects(c, &access).await?;
                let rows = sql::query(concat!(
                    "SELECT ",
                    share_cols!(),
                    " WHERE ($1 OR sh.created_by = $2 OR sh.project_id = ANY($3)) \
                       AND ($4::uuid IS NULL OR sh.project_id = $4) \
                     ORDER BY sh.created_at DESC LIMIT 200"
                ))
                .bind(all)
                .bind(me)
                .bind(&managed)
                .bind(filter.project_id)
                .fetch_all(&mut *c)
                .await?;
                let now = OffsetDateTime::now_utc();
                rows.iter()
                    .map(|r| from_row(r, now))
                    .collect::<sql::Result<Vec<_>>>()
                    .map_err(ApiError::from)
            })
        })
        .await?;
    Ok(Json(ShareList { items }))
}

#[utoipa::path(
    post,
    path = "/v1/shares",
    operation_id = "create_share",
    tag = "shares",
    summary = "Make a share link for a pasted value or a saved secret (a saved one: workspace owners and admins, project admins)",
    request_body = NewShare,
    responses(
        (status = 201, description = "Created. The link is the caller's: it is never returned.", body = Share),
        CreateErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn create(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiJson(input): ApiJson<NewShare>,
) -> Result<Response, ApiError> {
    let (hash, public) = check(&input)?;
    let label = input.label.trim().to_owned();
    let expires_in = input.expires_in_seconds.map(Duration::seconds);
    let max_views = input.max_views;
    let org_id = org.org_id;
    let actor = org.actor();
    let me = org.user;

    if let Some(v) = input.pasted {
        if v.ciphertext.len() > MAX_CIPHERTEXT_CHARS {
            return Err(ApiError::validation("`ciphertext` is too long"));
        }
        let ciphertext = B64
            .decode(v.ciphertext.as_bytes())
            .ok()
            .filter(|b| b.len() >= MIN_PAYLOAD && b[..4] == [0x4c, 0x53, 1, 1])
            .ok_or_else(|| ApiError::validation("`ciphertext` is not a sealed payload"))?;
        let wrapped = B64
            .decode(v.wrapped_dek.as_bytes())
            .ok()
            .filter(|b| is_hpke_wrap(b))
            .ok_or_else(|| ApiError::validation("`wrapped_dek` is not an HPKE-sealed data key"))?;
        let bind_id = crate::public_id::from_ref(&v.bind_ref)
            .ok_or_else(|| ApiError::validation("`bind_ref` must be 16 bytes in base64url"))?;
        let project = v.project_id;
        let access = state.access(org);
        let share = state
            .db()
            .with_org(org, move |c| {
                Box::pin(async move {
                    if let Some(p) = project {
                        access.require_open(c, p).await?;
                    }
                    plan_allows(c, org_id, expires_in, max_views).await?;
                    let id: Uuid = sql::query_scalar(
                        "INSERT INTO secret_shares (org_id, lookup_hash, label, bind_id, version, \
                             link_public_key, ciphertext, wrapped_dek, max_views, expires_at, created_by, project_id) \
                         VALUES ($1, $2, $3, $4, 1, $5, $6, $7, $8, now() + $9::interval, $10, $11) \
                         ON CONFLICT (lookup_hash) DO NOTHING RETURNING id",
                    )
                    .bind(org_id)
                    .bind(hash.as_slice())
                    .bind(&label)
                    .bind(bind_id)
                    .bind(&public)
                    .bind(&ciphertext)
                    .bind(&wrapped)
                    .bind(max_views)
                    .bind(expires_in)
                    .bind(me)
                    .bind(project)
                    .fetch_optional(&mut *c)
                    .await?
                    .ok_or_else(|| ApiError::conflict("that link is already in use; make a new one"))?;
                    let share = read_one(c, id).await?;
                    let facts = ShareFacts {
                        org_id,
                        share_id: id,
                        saved: None,
                        project,
                    };
                    audit::append(c, org_id, &audit::share_created(actor, &facts, share.expires_at))
                        .await?;
                    Ok::<_, ApiError>(share)
                })
            })
            .await?;
        return Ok(created(format!("/v1/shares/{}", share.id), share));
    }

    let Some(target) = input.secret else {
        return Err(ApiError::validation(
            "give exactly one of `pasted` and `secret`",
        ));
    };
    let Some(rewrap) = state.share_rewrap().cloned() else {
        return Err(ApiError::new(
            Kind::Unavailable,
            "Sharing a saved secret needs the gateway, and this server is not connected to one.",
        ));
    };
    let actor = org.actor();
    let access = state.access(org);
    // 1. The pending share: the version's ciphertext as stored, no data key yet.
    let (id, facts) = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let reach = access.require_open(c, target.project_id).await?;
                if !policy::manages_production(&access.caller(), &reach.scope, target.project_id) {
                    return Err(ApiError::new(
                        Kind::PolicyDenied,
                        "Only the workspace owner or the project's admin shares a saved secret.",
                    ));
                }
                let f = policy::secret_facts(c, target.project_id, target.environment_id, target.secret_id)
                    .await?
                    .ok_or_else(ApiError::not_found)?;
                if f.production && !target.confirm_production {
                    return Err(ApiError::validation(
                        "this secret is in production: confirm it (`confirm_production`) to share it",
                    ));
                }
                // Security watch: sharing a decoy names who tried; the gateway then refuses its material.
                if crate::security::decoy::is_decoy(c, target.secret_id).await? {
                    crate::security::decoy::trip(
                        c,
                        org_id,
                        actor,
                        target.secret_id,
                        ls_audit::kind::SHARE_CREATED,
                        crate::security::decoy::Touch::Direct,
                    )
                    .await?;
                }
                plan_allows(c, org_id, expires_in, max_views).await?;
                let row = sql::query(
                    "SELECT version, ciphertext FROM secret_versions \
                     WHERE secret_id = $1 ORDER BY version DESC LIMIT 1",
                )
                .bind(target.secret_id)
                .fetch_optional(&mut *c)
                .await?
                .ok_or_else(|| ApiError::unprocessable("this secret has no value yet"))?;
                let version: i32 = row.try_get("version")?;
                let ciphertext: Vec<u8> = row.try_get("ciphertext")?;
                let id: Uuid = sql::query_scalar(
                    "INSERT INTO secret_shares (org_id, lookup_hash, label, project_id, environment_id, secret_id, \
                         bind_id, version, link_public_key, ciphertext, max_views, expires_at, created_by) \
                     VALUES ($1, $2, $3, $4, $5, $6, $6, $7, $8, $9, $10, now() + $11::interval, $12) \
                     ON CONFLICT (lookup_hash) DO NOTHING RETURNING id",
                )
                .bind(org_id)
                .bind(hash.as_slice())
                .bind(&label)
                .bind(target.project_id)
                .bind(target.environment_id)
                .bind(target.secret_id)
                .bind(version)
                .bind(&public)
                .bind(&ciphertext)
                .bind(max_views)
                .bind(expires_in)
                .bind(me)
                .fetch_optional(&mut *c)
                .await?
                .ok_or_else(|| ApiError::conflict("that link is already in use; make a new one"))?;
                let facts = ShareFacts {
                    org_id,
                    share_id: id,
                    saved: Some((target.project_id, target.environment_id, target.secret_id, version)),
                    project: Some(target.project_id),
                };
                Ok::<_, ApiError>((id, facts))
            })
        })
        .await?;

    // 2. The gateway seals the version's data key to the link (it reads the share back from us).
    let sealed = rewrap.rewrap(org_id, id).await;
    let wrapped = match sealed {
        Ok(w) => w,
        Err(e) => {
            tracing::warn!(reason = e.reason(), share_id = %id, "share rewrap failed");
            state
                .db()
                .with_org(org_id, move |c| {
                    Box::pin(async move {
                        sql::query("UPDATE secret_shares SET revoked_at = now() WHERE id = $1")
                            .bind(id)
                            .execute(c)
                            .await?;
                        Ok::<_, ApiError>(())
                    })
                })
                .await?;
            return Err(ApiError::new(
                Kind::Unavailable,
                "Locksmith could not prepare this link. Nothing was shared; try again.",
            ));
        }
    };

    // 3. The share opens from now on.
    let share = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                let n = sql::query(
                    "UPDATE secret_shares SET wrapped_dek = $2 \
                     WHERE id = $1 AND wrapped_dek IS NULL AND revoked_at IS NULL",
                )
                .bind(id)
                .bind(&wrapped)
                .execute(&mut *c)
                .await?
                .rows_affected();
                if n == 0 {
                    return Err(ApiError::conflict(
                        "this link was revoked while it was made",
                    ));
                }
                let share = read_one(c, id).await?;
                audit::append(
                    c,
                    org_id,
                    &audit::share_created(actor, &facts, share.expires_at),
                )
                .await?;
                Ok::<_, ApiError>(share)
            })
        })
        .await?;
    Ok(created(format!("/v1/shares/{}", share.id), share))
}

async fn read_one(c: &mut sql::PgConnection, id: Uuid) -> Result<Share, ApiError> {
    let row = sql::query(concat!("SELECT ", share_cols!(), " WHERE sh.id = $1"))
        .bind(id)
        .fetch_optional(&mut *c)
        .await?
        .ok_or_else(ApiError::not_found)?;
    Ok(from_row(&row, OffsetDateTime::now_utc())?)
}

#[utoipa::path(
    delete,
    path = "/v1/shares/{share_id}",
    operation_id = "revoke_share",
    tag = "shares",
    summary = "Revoke a share link at once and drop its key (its maker, a workspace owner or admin, or the project's admin)",
    params(("share_id" = Uuid, Path, description = "Share id")),
    responses(
        (status = 204, description = "Revoked; the link opens nothing from now on"),
        DeleteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn revoke(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(share_id): ApiPath<Uuid>,
) -> Result<StatusCode, ApiError> {
    let all = sees_all(&org);
    let me = org.user;
    let org_id = org.org_id;
    let actor = org.actor();
    let access = state.access(org);
    state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let managed = managed_projects(c, &access).await?;
                // The key sealed to the link goes with it: the link can never open again.
                let row = sql::query(
                    "UPDATE secret_shares SET revoked_at = coalesce(revoked_at, now()), wrapped_dek = NULL \
                     WHERE id = $1 AND ($2 OR created_by = $3 OR project_id = ANY($4)) \
                     RETURNING project_id, environment_id, secret_id, version",
                )
                .bind(share_id)
                .bind(all)
                .bind(me)
                .bind(&managed)
                .fetch_optional(&mut *c)
                .await?
                .ok_or_else(ApiError::not_found)?;
                let facts = facts_of(org_id, share_id, &row)?;
                audit::append(c, org_id, &audit::share_revoked(actor, &facts)).await?;
                Ok::<_, ApiError>(())
            })
        })
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

fn facts_of(org_id: Uuid, share_id: Uuid, r: &PgRow) -> sql::Result<ShareFacts> {
    let secret: Option<Uuid> = r.try_get("secret_id")?;
    let project: Option<Uuid> = r.try_get("project_id")?;
    let saved = match secret {
        Some(s) => Some((
            r.try_get::<Option<Uuid>, _>("project_id")?
                .unwrap_or_default(),
            r.try_get::<Option<Uuid>, _>("environment_id")?
                .unwrap_or_default(),
            s,
            r.try_get("version")?,
        )),
        None => None,
    };
    Ok(ShareFacts {
        org_id,
        share_id,
        saved,
        project,
    })
}

/// The links that still open, for the lookup hash bound as `$1`.
macro_rules! openable {
    () => {
        "lookup_hash = $1 AND revoked_at IS NULL AND wrapped_dek IS NOT NULL \
           AND (expires_at IS NULL OR expires_at > now()) \
           AND (max_views IS NULL OR views < max_views)"
    };
}

#[utoipa::path(
    post,
    path = "/v1/shares/open",
    operation_id = "open_share",
    tag = "shares",
    summary = "Open a share link: counts a view and returns the sealed value (no sign-in; the link key opens it)",
    request_body = OpenShare,
    responses(
        (status = 200, description = "The sealed value", body = OpenedShare),
        (status = 404, description = "Unknown, expired, used up or revoked: always the same answer"),
    ),
)]
pub async fn open(
    State(state): State<AppState>,
    ApiJson(input): ApiJson<OpenShare>,
) -> Result<Json<OpenedShare>, ApiError> {
    let hash = lookup_hash(&input.lookup).ok_or_else(ApiError::not_found)?;
    let opened = state
        .db()
        .without_org(move |c| {
            Box::pin(async move {
                sql::query("SELECT set_config('app.share_lookup', $1, true)")
                    .bind(hex::encode(hash))
                    .execute(&mut *c)
                    .await?;
                // The row lock makes the count exact: a second open waits here, then sees the new count.
                let row = sql::query(concat!(
                    "UPDATE secret_shares SET views = views + 1 WHERE ",
                    openable!(),
                    " RETURNING id, org_id, label, project_id, environment_id, secret_id, bind_id, version, \
                               ciphertext, wrapped_dek, expires_at, max_views - views AS views_left",
                ))
                .bind(hash.as_slice())
                .fetch_optional(&mut *c)
                .await?
                .ok_or_else(ApiError::not_found)?;
                let org_id: Uuid = row.try_get("org_id")?;
                let id: Uuid = row.try_get("id")?;
                let facts = facts_of(org_id, id, &row)?;
                let opened = OpenedShare {
                    label: row.try_get("label")?,
                    org_ref: crate::public_id::to_ref(org_id),
                    bind_ref: crate::public_id::to_ref(row.try_get("bind_id")?),
                    version: row.try_get("version")?,
                    ciphertext: B64.encode(row.try_get::<Vec<u8>, _>("ciphertext")?),
                    wrapped_dek: B64.encode(row.try_get::<Vec<u8>, _>("wrapped_dek")?),
                    expires_at: utc_opt(&row, "expires_at")?,
                    views_left: row.try_get("views_left")?,
                };
                // The ledger event belongs to the share's org: its chain is only writable from inside that org.
                super::bind_open_org(c, org_id).await?;
                audit::append(c, org_id, &audit::share_opened(&facts)).await?;
                Ok::<_, ApiError>(opened)
            })
        })
        .await?;
    Ok(Json(opened))
}

#[utoipa::path(
    post,
    path = "/v1/shares/check",
    operation_id = "check_share",
    tag = "shares",
    summary = "Whether a share link still opens, without counting a view (no sign-in)",
    request_body = OpenShare,
    responses(
        (status = 204, description = "The link opens"),
        (status = 404, description = "Unknown, expired, used up or revoked: always the same answer"),
    ),
)]
pub async fn check_link(
    State(state): State<AppState>,
    ApiJson(input): ApiJson<OpenShare>,
) -> Result<StatusCode, ApiError> {
    let hash = lookup_hash(&input.lookup).ok_or_else(ApiError::not_found)?;
    state
        .db()
        .without_org(move |c| {
            Box::pin(async move {
                sql::query("SELECT set_config('app.share_lookup', $1, true)")
                    .bind(hex::encode(hash))
                    .execute(&mut *c)
                    .await?;
                // It says only yes or no, never the label or the views left: a link preview or a mail scanner that
                // loads the page learns nothing about the secret, and uses no view.
                let org_id: Uuid = sql::query_scalar(concat!(
                    "SELECT org_id FROM secret_shares WHERE ",
                    openable!()
                ))
                .bind(hash.as_slice())
                .fetch_optional(&mut *c)
                .await?
                .ok_or_else(ApiError::not_found)?;
                super::bind_open_org(c, org_id).await
            })
        })
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    get,
    path = "/internal/v1/shares/{share_id}",
    operation_id = "get_share_rewrap_target",
    tag = "internal",
    summary = "A new share of a saved secret, for the gateway to seal its data key to the link (gateway only)",
    params(
        ("share_id" = Uuid, Path, description = "Share id"),
        ("X-Locksmith-Org" = Uuid, Header, description = "The org the gateway acts for"),
    ),
    responses(
        (status = 200, description = "The secret, its version and the link's public key", body = ShareRewrapTarget),
        (status = 404, description = "No such share waiting for its data key in this org"),
    ),
    security(("service_token" = []))
)]
pub async fn rewrap_target(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
    ApiPath(share_id): ApiPath<Uuid>,
) -> Result<Json<ShareRewrapTarget>, ApiError> {
    let org_id = org.org_id;
    let target = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                let row = sql::query(
                    "SELECT secret_id, version, link_public_key FROM secret_shares \
                     WHERE id = $1 AND org_id = $2 AND secret_id IS NOT NULL AND wrapped_dek IS NULL \
                       AND revoked_at IS NULL AND created_at > now() - make_interval(secs => $3)",
                )
                .bind(share_id)
                .bind(org_id)
                .bind(REWRAP_WINDOW_SECS as f64)
                .fetch_optional(c)
                .await?
                .ok_or_else(ApiError::not_found)?;
                let version: i32 = row.try_get("version")?;
                Ok::<_, ApiError>(ShareRewrapTarget {
                    share_id,
                    secret_id: row.try_get::<Option<Uuid>, _>("secret_id")?.unwrap_or_default(),
                    version: u32::try_from(version).map_err(|_| ApiError::not_found())?,
                    link_public_key: B64.encode(row.try_get::<Vec<u8>, _>("link_public_key")?),
                })
            })
        })
        .await?;
    tracing::info!(share_id = %share_id, "share rewrap target served");
    Ok(Json(target))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input() -> NewShare {
        NewShare {
            label: "Staging DB for Sam".into(),
            expires_in_seconds: Some(86_400),
            max_views: Some(1),
            lookup: URL_SAFE_NO_PAD.encode([7u8; 32]),
            link_public_key: B64.encode([9u8; 1216]),
            pasted: None,
            secret: Some(SharedSecret {
                project_id: Uuid::nil(),
                environment_id: Uuid::nil(),
                secret_id: Uuid::nil(),
                confirm_production: false,
            }),
        }
    }

    #[test]
    fn a_well_formed_body_passes_and_the_lookup_is_hashed() {
        let (hash, public) = check(&input()).unwrap();
        assert_eq!(hash, <[u8; 32]>::from(Sha256::digest([7u8; 32])));
        assert_eq!(public, vec![9u8; 1216]);
    }

    #[test]
    fn any_lifetime_and_view_limit_in_range_passes_and_null_means_none() {
        for (ttl, views) in [
            (Some(60), Some(1)),
            (Some(5_400), Some(999)),
            (Some(MAX_TTL_SECS), Some(42)),
            (None, Some(3)),
            (Some(3_600), None),
            (None, None),
        ] {
            let mut i = input();
            i.expires_in_seconds = ttl;
            i.max_views = views;
            assert!(check(&i).is_ok(), "{ttl:?} {views:?}");
        }
    }

    #[test]
    fn both_limits_must_be_sent_even_when_null() {
        let body = serde_json::json!({
            "label": "x",
            "lookup": URL_SAFE_NO_PAD.encode([7u8; 32]),
            "link_public_key": B64.encode([9u8; 1216]),
        });
        let mut with_nulls = body.clone();
        with_nulls["expires_in_seconds"] = serde_json::Value::Null;
        with_nulls["max_views"] = serde_json::Value::Null;
        assert!(serde_json::from_value::<NewShare>(with_nulls).is_ok());
        let mut missing_ttl = body.clone();
        missing_ttl["max_views"] = serde_json::json!(1);
        assert!(serde_json::from_value::<NewShare>(missing_ttl).is_err());
        let mut missing_views = body;
        missing_views["expires_in_seconds"] = serde_json::json!(3600);
        assert!(serde_json::from_value::<NewShare>(missing_views).is_err());
    }

    #[test]
    fn bad_bodies_are_refused() {
        let bad: [fn(&mut NewShare); 11] = [
            |i| i.label = "  ".into(),
            |i| i.label = "x".repeat(201),
            |i| i.expires_in_seconds = Some(59),
            |i| i.expires_in_seconds = Some(MAX_TTL_SECS + 1),
            |i| i.expires_in_seconds = Some(-3600),
            |i| i.max_views = Some(0),
            |i| i.max_views = Some(1000),
            |i| i.lookup = "short".into(),
            |i| i.link_public_key = B64.encode([1u8; 31]),
            |i| i.secret = None,
            |i| {
                i.pasted = Some(PastedValue {
                    bind_ref: crate::public_id::to_ref(Uuid::nil()),
                    ciphertext: String::new(),
                    wrapped_dek: String::new(),
                    project_id: None,
                })
            },
        ];
        for f in bad {
            let mut i = input();
            f(&mut i);
            assert!(check(&i).is_err());
        }
    }
}
