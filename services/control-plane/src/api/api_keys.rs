//! API keys of the signed-in user ([`crate::api_keys`]), and the workspace's rules for them.
//!
//! * `GET /v1/api-keys`: the user's keys; `?all=true` everyone's, for whoever may manage them.
//! * `POST /v1/api-keys`: make one. Its text is in this answer and in no other.
//! * `GET /v1/api-keys/current`: the key the request came with.
//! * `POST /v1/api-keys/{api_key_id}/replace`: a new key with the same access; the old one ends now, in a day or in a week.
//! * `DELETE /v1/api-keys/{api_key_id}`: end one at once.
//! * `POST /v1/api-keys/revoke`: whoever finds a key can end it, without signing in.
//! * `GET` and `PUT /v1/api-keys/settings`: whether users may have keys, and the longest a new one lasts.
//!
//! A key is made only in the console by a user who entered a code just now: never with a key, and never with the token
//! `smith login` keeps on a laptop, which an agent there could use.

use std::collections::{BTreeMap, BTreeSet};

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::agents::{allowed_cidrs, no_store};
use super::extract::{ApiJson, ApiPath, ApiQuery, SecretJson};
use super::responses::{CreateErrors, DeleteErrors, ListErrors, ReadErrors, WriteErrors};
use super::{Page, PageParams, Paged, all, created, one, utc, utc_opt, validate_name};
use crate::api_keys::{self, KeyInput, KeyOwner, NewKey, Stored};
use crate::app::AppState;
use crate::audit;
use crate::auth::{HumanSession, OrgBinding};
use crate::authz::Permission;
use crate::authz::key_access::Access;
use crate::caller::Caller;
use crate::db::sql::{self, PgConnection, PgRow, Row as _};
use crate::problem::{ApiError, Kind};
use crate::{hub_connections, hub_limits, second_step};

/// The longest lives a workspace may allow.
pub const MAX_DAYS_PRESETS: [i32; 5] = [30, 60, 90, 180, 365];
/// How long a key lasts when the user does not say.
pub const DEFAULT_DAYS: i32 = 90;
/// Keys one user may have at a time in one workspace, on every plan. One that was replaced does not count.
pub const MAX_LIVE: i64 = 10;
const MAX_PROJECTS: usize = 100;
/// Hours a replaced key may go on working.
const OVERLAPS: [i64; 3] = [0, 24, 168];

/// Whether a key works.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ApiKeyState {
    Active,
    Expired,
    Revoked,
}

/// An API key, without its text.
#[derive(Debug, Serialize, ToSchema)]
pub struct ApiKey {
    pub id: Uuid,
    /// The user it acts as. Absent for a service account's key.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_id: Option<Uuid>,
    /// The service account it acts as. Absent for a user's key.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<String>, example = "svc_4Hq2Lm8Xw1Zt9B")]
    pub service_account_id: Option<Uuid>,
    pub name: String,
    /// What the key starts with: `lsuk_` for a user's, `lssk_` for a service account's.
    pub prefix: &'static str,
    /// Its last four characters.
    pub last4: String,
    /// The most it may do in each area, by area name; an area left out is closed to it. A service account's key has the
    /// access of its account.
    pub access: BTreeMap<String, String>,
    /// It works in every project its user opens, new ones included.
    pub all_projects: bool,
    /// The projects it works in when `all_projects` is false.
    pub project_ids: Vec<Uuid>,
    /// The addresses it may be used from; empty for any.
    pub allowed_cidrs: Vec<String>,
    /// A service account's key may read, in production environments too, the secrets its account was given. Always
    /// `false` for a user's key, which reads no secret anywhere.
    pub reads_production: bool,
    pub state: ApiKeyState,
    /// The key that takes its place, when it was replaced.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replaced_by: Option<Uuid>,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub expires_at: OffsetDateTime,
    /// When it was last used, to the minute. Absent for one that never was.
    #[serde(
        with = "time::serde::rfc3339::option",
        skip_serializing_if = "Option::is_none"
    )]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub last_used_at: Option<OffsetDateTime>,
    /// The address it was last used from.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_used_ip: Option<String>,
}

/// The answer that shows a key, once. No `Debug`.
#[derive(Serialize, ToSchema)]
pub struct CreatedApiKey {
    pub api_key: ApiKey,
    /// The key itself. Shown only in this answer; only its SHA-256 is stored, so it cannot be read back.
    #[schema(value_type = String, format = Password, read_only)]
    pub key: NewKey,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewApiKey {
    pub name: String,
    /// Area to level (`none`, `view`, `change`, and `change_only` for `secrets`). At most `change` for `projects`,
    /// `secrets` and `agent_access`, and `view` for the other areas.
    pub access: BTreeMap<String, String>,
    /// Every project the user opens, new ones included. The areas that cover the whole workspace need it.
    #[serde(default)]
    pub all_projects: bool,
    /// The projects the key works in, when not in all.
    #[serde(default)]
    pub project_ids: Vec<Uuid>,
    /// The addresses it may be used from, as IP addresses or CIDR ranges; empty for any. At most 20.
    #[serde(default)]
    pub allowed_cidrs: Vec<String>,
    /// Days until it ends, 1 to the workspace's `max_days`. 90 when left out, or `max_days` when that is less.
    #[serde(default)]
    pub expires_in_days: Option<i32>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ReplaceApiKey {
    /// Hours the old key goes on working: 0, 24 or 168.
    #[serde(default)]
    pub overlap_hours: i64,
    /// Days until the new key ends, 1 to the workspace's `max_days`. Left out, it lasts as long as the old one did.
    #[serde(default)]
    pub expires_in_days: Option<i32>,
}

/// A key somebody found. No `Debug`.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct FoundApiKey {
    /// The whole key.
    #[schema(value_type = String, format = Password, write_only)]
    pub key: KeyInput,
}

/// The workspace's rules for its users' API keys.
#[derive(Debug, Serialize, ToSchema)]
pub struct ApiKeySettings {
    /// Users may make keys, and the ones they have work.
    pub enabled: bool,
    /// The longest a new key may last, in days.
    pub max_days: i32,
    /// The values `max_days` may have.
    pub max_days_presets: [i32; 5],
    /// Keys one user may have at a time.
    pub max_per_user: i64,
    /// For each of `max_days_presets`, how many keys that work now `shorten_existing` would make end sooner. Empty for
    /// who may not set the rules.
    pub outlasting: Vec<Outlasting>,
}

/// Keys that would last longer than a limit allows.
#[derive(Debug, Serialize, ToSchema)]
pub struct Outlasting {
    pub max_days: i32,
    pub keys: i64,
}

/// What `orgs` says of its users' API keys.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Rules {
    enabled: bool,
    max_days: i32,
}

/// Service accounts' keys: whether users may have keys is not about them, and they may last a year.
pub(super) const SERVICE_MAX_DAYS: i32 = 365;
const SERVICE_RULES: Rules = Rules {
    enabled: true,
    max_days: SERVICE_MAX_DAYS,
};

/// Each field is optional; a field left out keeps its value.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewApiKeySettings {
    /// `false` stops every user's key at once, until it is `true` again.
    #[serde(default)]
    pub enabled: Option<bool>,
    /// 30, 60, 90, 180 or 365, for keys made from now on. It never makes a key last longer.
    #[serde(default)]
    pub max_days: Option<i32>,
    /// Also make the keys that outlast `max_days` end that many days after they were made, but no sooner than 7 days
    /// from now. Each user whose key ends sooner is told. Left out, keys made already keep their end.
    #[serde(default)]
    pub shorten_existing: bool,
}

#[derive(Debug, Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct ApiKeyParams {
    /// Every user's keys instead of only your own (owners and admins).
    #[serde(default)]
    all: bool,
    /// Page size, 1 to 100 (default 50).
    limit: Option<u32>,
    /// Opaque cursor: the `next` value of the previous page.
    cursor: Option<String>,
}

macro_rules! key_cols {
    () => {
        "k.id, k.user_id, k.service_account_id, k.name, k.last4, coalesce(s.access, k.access)::text AS access, \
         coalesce(s.all_projects, k.all_projects) AS all_projects, \
         CASE WHEN s.id IS NULL \
           THEN ARRAY(SELECT p.project_id FROM api_key_projects p WHERE p.org_id = k.org_id AND p.api_key_id = k.id \
                      ORDER BY p.project_id) \
           ELSE ARRAY(SELECT p.project_id FROM service_account_projects p WHERE p.org_id = s.org_id \
                      AND p.service_account_id = s.id ORDER BY p.project_id) END AS project_ids, \
         coalesce(k.allowed_cidrs::text[], '{}') AS allowed_cidrs, k.reads_production, k.created_at, k.expires_at, k.last_used_at, \
         k.last_used_ip, k.replaced_by, k.revoked_at IS NOT NULL AS revoked, k.expires_at <= now() AS expired \
         FROM api_keys k LEFT JOIN service_accounts s ON s.org_id = k.org_id AND s.id = k.service_account_id"
    };
}

fn from_row(r: &PgRow) -> sql::Result<ApiKey> {
    let access: String = r.try_get("access")?;
    let levels = hub_connections::levels_from(&serde_json::from_str(&access).unwrap_or_default());
    let state = match (r.try_get("revoked")?, r.try_get("expired")?) {
        (true, _) => ApiKeyState::Revoked,
        (false, true) => ApiKeyState::Expired,
        (false, false) => ApiKeyState::Active,
    };
    let owner = KeyOwner::of(r)?;
    let (user_id, service_account_id) = owner.columns();
    Ok(ApiKey {
        id: r.try_get("id")?,
        user_id,
        service_account_id,
        name: r.try_get("name")?,
        prefix: owner.prefix(),
        last4: r.try_get("last4")?,
        access: levels
            .iter()
            .map(|(a, l)| (a.as_str().to_owned(), l.as_str().to_owned()))
            .collect(),
        all_projects: r.try_get("all_projects")?,
        project_ids: r.try_get("project_ids")?,
        allowed_cidrs: r.try_get("allowed_cidrs")?,
        reads_production: r.try_get("reads_production")?,
        state,
        replaced_by: r.try_get("replaced_by")?,
        created_at: utc(r, "created_at")?,
        expires_at: utc(r, "expires_at")?,
        last_used_at: utc_opt(r, "last_used_at")?,
        last_used_ip: r.try_get("last_used_ip")?,
    })
}

async fn read(c: &mut PgConnection, id: Uuid) -> Result<ApiKey, ApiError> {
    let row = sql::query(concat!("SELECT ", key_cols!(), " WHERE k.id = $1"))
        .bind(id)
        .fetch_optional(c)
        .await?;
    one(row, from_row)
}

async fn settings(c: &mut PgConnection, org_id: Uuid) -> Result<Rules, ApiError> {
    let (enabled, max_days): (bool, i32) =
        sql::query_as("SELECT user_api_keys, user_api_key_max_days FROM orgs WHERE id = $1")
            .bind(org_id)
            .fetch_one(c)
            .await?;
    Ok(Rules { enabled, max_days })
}

/// The end `api_keys` rows get under a limit of `$2` days: a week from now at the soonest.
const SHORTENED: &str =
    "greatest(created_at + make_interval(days => $2), now() + interval '7 days')";

/// The rules as `org` may see them.
async fn shown(
    c: &mut PgConnection,
    org: OrgBinding,
    rules: Rules,
) -> Result<ApiKeySettings, ApiError> {
    let mut outlasting = Vec::new();
    if org.has(Permission::ApiKeysManage) {
        for max_days in MAX_DAYS_PRESETS {
            let keys = sql::query_scalar(sqlx_core::sql_str::AssertSqlSafe(format!(
                "SELECT count(*) FROM api_keys WHERE org_id = $1 AND user_id IS NOT NULL AND revoked_at IS NULL AND expires_at > {SHORTENED}"
            )))
            .bind(org.org_id)
            .bind(max_days)
            .fetch_one(&mut *c)
            .await?;
            outlasting.push(Outlasting { max_days, keys });
        }
    }
    Ok(ApiKeySettings {
        enabled: rules.enabled,
        max_days: rules.max_days,
        max_days_presets: MAX_DAYS_PRESETS,
        max_per_user: MAX_LIVE,
        outlasting,
    })
}

/// Makes the keys that outlast `max_days` end sooner, and writes each to the ledger, which tells its user. That is also
/// the reminder for the days a key has left ([`remind_due`]).
async fn shorten(c: &mut PgConnection, org: OrgBinding, max_days: i32) -> Result<(), ApiError> {
    let ended: Vec<(Uuid, Uuid, i64)> = sql::query_as(sqlx_core::sql_str::AssertSqlSafe(format!(
        "UPDATE api_keys SET expires_at = {SHORTENED}, reminded_days = CASE \
           WHEN {SHORTENED} <= now() + interval '7 days' THEN 7 \
           WHEN {SHORTENED} <= now() + interval '30 days' THEN 30 END \
         WHERE org_id = $1 AND user_id IS NOT NULL AND revoked_at IS NULL AND expires_at > {SHORTENED} \
         RETURNING id, user_id, ceil(extract(epoch FROM expires_at - now()) / 86400)::bigint"
    )))
    .bind(org.org_id)
    .bind(max_days)
    .fetch_all(&mut *c)
    .await?;
    for (key, user, days_left) in ended {
        let event = audit::api_key_shortened(org.actor(), org.org_id, key, user, days_left);
        audit::append(c, org.org_id, &event).await?;
    }
    Ok(())
}

/// Writes `api_key.ending` 30, 7 and 1 days before a key of the bound org ends, each once, so the fan-out tells its user,
/// or for a service account's key the owners and admins. Run before each fan-out pass. Not told: a key made to last no
/// longer than that, one already replaced, and a user's key while the workspace has them turned off.
pub(crate) async fn remind_due(c: &mut PgConnection, org_id: Uuid) -> Result<(), sql::Error> {
    let due: Vec<(Uuid, Option<Uuid>, Option<Uuid>, i64)> = sql::query_as(
        "UPDATE api_keys k SET reminded_days = r.days \
         FROM (SELECT x.id, min(d.days) AS days FROM api_keys x \
                 JOIN (VALUES (30), (7), (1)) AS d (days) \
                   ON x.expires_at <= now() + make_interval(days => d.days) \
               WHERE x.org_id = $1 AND x.revoked_at IS NULL AND x.replaced_by IS NULL AND x.expires_at > now() \
               GROUP BY x.id) r \
         WHERE k.org_id = $1 AND k.id = r.id AND (k.reminded_days IS NULL OR k.reminded_days > r.days) \
           AND k.expires_at > k.created_at + make_interval(days => r.days, hours => 1) \
           AND (k.user_id IS NULL OR (SELECT user_api_keys FROM orgs WHERE id = $1)) \
         RETURNING k.id, k.user_id, k.service_account_id, \
                   greatest(1, ceil(extract(epoch FROM k.expires_at - now()) / 86400))::bigint",
    )
    .bind(org_id)
    .fetch_all(&mut *c)
    .await?;
    for (key, user, account, days_left) in due {
        let Some(owner) = user
            .map(KeyOwner::User)
            .or(account.map(KeyOwner::ServiceAccount))
        else {
            continue;
        };
        let event = audit::api_key_ending(org_id, owner, key, days_left);
        audit::append(&mut *c, org_id, &event).await?;
    }
    Ok(())
}

/// `GET /v1/api-keys`: the caller's keys, or everyone's.
#[utoipa::path(
    get,
    path = "/v1/api-keys",
    operation_id = "list_api_keys",
    tag = "api-keys",
    summary = "List API keys",
    description = "Your own keys in this workspace, oldest first, or with `all=true` those of every user and service account (owners and admins). One that ended stays for 90 days. The keys themselves are never shown again.",
    params(ApiKeyParams),
    responses((status = 200, description = "A page of keys", body = Paged<ApiKey>), ListErrors),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn list(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiQuery(q): ApiQuery<ApiKeyParams>,
) -> Result<Json<Paged<ApiKey>>, ApiError> {
    let of = if q.all {
        org.require(Permission::ApiKeysManage)?;
        None
    } else {
        Some(org.user.ok_or_else(ApiError::unauthenticated)?)
    };
    let page = PageParams::of(q.limit, q.cursor).resolve()?;
    let keys = page_of(&state, org, page, of.map(KeyOwner::User)).await?;
    Ok(Json(keys))
}

/// The keys of `owner`, or all of the workspace's.
pub(super) async fn page_of(
    state: &AppState,
    org: OrgBinding,
    page: Page,
    owner: Option<KeyOwner>,
) -> Result<Paged<ApiKey>, ApiError> {
    let (user, account) = owner.map_or((None, None), KeyOwner::columns);
    let rows = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let rows = sql::query(concat!(
                    "SELECT ",
                    key_cols!(),
                    " WHERE ($1::uuid IS NULL OR k.id > $1) \
                       AND CASE WHEN $4 THEN k.service_account_id = $3 \
                                ELSE $3 IS NULL OR k.user_id = $3 END \
                       AND least(k.revoked_at, k.expires_at) > now() - interval '90 days' ORDER BY k.id LIMIT $2"
                ))
                .bind(page.after)
                .bind(page.fetch())
                .bind(user.or(account))
                .bind(account.is_some())
                .fetch_all(c)
                .await?;
                all(&rows, from_row)
            })
        })
        .await?;
    Ok(Paged::new(rows, page, |k| k.id))
}

/// `GET /v1/api-keys/current`: the key this request came with.
#[utoipa::path(
    get,
    path = "/v1/api-keys/current",
    operation_id = "get_current_api_key",
    tag = "api-keys",
    summary = "Get the API key in use",
    description = "The key the request came with: who it acts as, what it may do and when it ends. `404` for a request without one.",
    responses((status = 200, description = "OK", body = ApiKey), ReadErrors),
    security(("bearer" = []))
)]
pub async fn current(
    State(state): State<AppState>,
    org: OrgBinding,
) -> Result<Json<ApiKey>, ApiError> {
    let key = org.held.key().ok_or_else(ApiError::not_found)?;
    let key = state
        .db()
        .with_org(org, move |c| Box::pin(async move { read(c, key.id).await }))
        .await?;
    Ok(Json(key))
}

pub(super) const MAKE_IN_CONSOLE: &str =
    "API keys are made in the console. Sign in there to make one.";

/// What a new key is made with.
pub(super) struct Making {
    pub id: Uuid,
    pub name: String,
    /// `None` for a service account's key, which has its account's.
    pub access: Option<Access>,
    pub project_ids: Vec<Uuid>,
    pub cidrs: Option<Vec<String>>,
    /// Only for a service account's key.
    pub reads_production: bool,
    pub lasts: Duration,
}

pub(super) async fn insert(
    c: &mut PgConnection,
    org: OrgBinding,
    owner: KeyOwner,
    stored: Stored,
    m: Making,
) -> Result<ApiKey, ApiError> {
    let (user, account) = owner.columns();
    // Two requests at once may not both take the last place.
    sql::query(
        "SELECT pg_advisory_xact_lock(hashtextextended('api_keys:' || $1::text || ':' || $2::text, 0))",
    )
    .bind(org.org_id)
    .bind(user.or(account))
    .execute(&mut *c)
    .await?;
    let live: i64 = sql::query_scalar(
        "SELECT count(*) FROM api_keys WHERE org_id = $1 AND (user_id = $2 OR service_account_id = $3) \
         AND revoked_at IS NULL AND replaced_by IS NULL AND expires_at > now()",
    )
    .bind(org.org_id)
    .bind(user)
    .bind(account)
    .fetch_one(&mut *c)
    .await?;
    if live >= MAX_LIVE {
        return Err(ApiError::new(
            Kind::Conflict,
            match owner {
                KeyOwner::User(_) => {
                    "You have 10 API keys in this workspace, the most a user may have. Revoke one you do not use."
                }
                KeyOwner::ServiceAccount(_) => {
                    "This service account has 10 API keys, the most it may have. Revoke one it does not use."
                }
            },
        ));
    }
    sql::query(
        "INSERT INTO api_keys (id, org_id, user_id, name, token_hash, last4, access, all_projects, allowed_cidrs, expires_at, \
           service_account_id, reads_production) \
         VALUES ($1, $2, $3, $4, $5, $6, $7::text::jsonb, $8, $9::text[]::cidr[], now() + make_interval(secs => $10), $11, $12)",
    )
    .bind(m.id)
    .bind(org.org_id)
    .bind(user)
    .bind(m.name)
    .bind(stored.hash.as_slice())
    .bind(stored.last4)
    .bind(
        m.access
            .as_ref()
            .map_or_else(|| "{}".to_owned(), |a| hub_connections::levels_json(&a.levels).to_string()),
    )
    .bind(m.access.as_ref().is_some_and(|a| a.all_projects))
    .bind(m.cidrs)
    .bind(m.lasts.as_seconds_f64())
    .bind(account)
    .bind(m.reads_production)
    .execute(&mut *c)
    .await
    .map_err(|e| match e.as_database_error().and_then(|d| d.code()) {
        Some(code) if code == "22P02" => ApiError::validation(
            "`allowed_cidrs` ranges must have their host bits zero (`203.0.113.0/24`)",
        ),
        _ => ApiError::from(e),
    })?;
    sql::query(
        "INSERT INTO api_key_projects (org_id, api_key_id, project_id) SELECT $1, $2, unnest($3::uuid[])",
    )
    .bind(org.org_id)
    .bind(m.id)
    .bind(m.project_ids)
    .execute(&mut *c)
    .await?;
    read(c, m.id).await
}

const OFF: &str = "API keys of users are turned off in this workspace.";

/// `POST /v1/api-keys`: make a key.
#[utoipa::path(
    post,
    path = "/v1/api-keys",
    operation_id = "create_api_key",
    tag = "api-keys",
    summary = "Create an API key",
    description = "The key calls this API as you, in this workspace, with less than you may do: it never reads a secret's value, gives access, manages users or makes keys. Made in the console only, and needs a code entered in the last 10 minutes (`403` step-up-required). You are emailed. `409` when you have 10.",
    request_body = NewApiKey,
    responses(
        (status = 201, description = "Created. `key` is shown only here.", body = CreatedApiKey,
            headers(("Location" = String, description = "URL of the new key"),
                    ("Cache-Control" = String, description = "`no-store`"))),
        CreateErrors,
    ),
    security(("bearer" = []))
)]
pub async fn create(
    State(state): State<AppState>,
    org: OrgBinding,
    s: HumanSession,
    from: Caller,
    ApiJson(input): ApiJson<NewApiKey>,
) -> Result<Response, ApiError> {
    second_step::from_console(&state, &s, MAKE_IN_CONSOLE)?;
    validate_name(&input.name)?;
    let levels = hub_limits::from_json(&serde_json::json!(input.access), true)?;
    let access = Access {
        levels,
        all_projects: input.all_projects,
        agents: false,
    };
    access.check()?;
    let projects: BTreeSet<Uuid> = input.project_ids.into_iter().collect();
    if access.all_projects != projects.is_empty() || projects.len() > MAX_PROJECTS {
        return Err(ApiError::validation(
            "give the key every project (`all_projects`) or 1 to 100 `project_ids`",
        ));
    }
    let cidrs = allowed_cidrs(&input.allowed_cidrs)?;
    second_step::require_step_up(&state, &s).await?;
    let (key, stored) = NewKey::generate(org.org_id, api_keys::USER_PREFIX)?;
    let (user, name, days) = (
        s.user_id,
        input.name.trim().to_owned(),
        input.expires_in_days,
    );
    let projects_of = state.access(org);
    let api_key = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let rules = settings(c, org.org_id).await?;
                if !rules.enabled {
                    return Err(ApiError::new(Kind::Forbidden, OFF));
                }
                let lasts = lasting(
                    days.unwrap_or(DEFAULT_DAYS.min(rules.max_days)),
                    rules.max_days,
                )?;
                for project in &projects {
                    projects_of.require_open(c, *project).await?;
                }
                let making = Making {
                    id: Uuid::now_v7(),
                    name,
                    access: Some(access),
                    project_ids: projects.into_iter().collect(),
                    cidrs,
                    reads_production: false,
                    lasts,
                };
                let owner = KeyOwner::User(user);
                let made = insert(c, org, owner, stored, making).await?;
                let event = audit::api_key_created(
                    org.actor(),
                    org.org_id,
                    owner,
                    made.id,
                    made.expires_at,
                    made.reads_production,
                );
                audit::append(c, org.org_id, &event).await?;
                Ok(made)
            })
        })
        .await?;
    tracing::info!(org_id = %org.org_id, user_id = %user, api_key_id = %api_key.id, "API key created");
    api_keys::tell(
        &state,
        user,
        api_keys::News::Made,
        &api_key.name,
        &api_key.last4,
        &from,
    )
    .await;
    Ok(no_store(created(
        format!("/v1/api-keys/{}", api_key.id),
        CreatedApiKey { api_key, key },
    )))
}

/// How long a key of `days` days lasts, in a workspace that allows `max`.
pub(super) fn lasting(days: i32, max: i32) -> Result<Duration, ApiError> {
    if days < 1 || days > max {
        return Err(ApiError::validation(format!(
            "`expires_in_days` must be 1 to {max}"
        )));
    }
    Ok(Duration::days(i64::from(days)))
}

/// `POST /v1/api-keys/{api_key_id}/replace`: a new key in place of an old one.
#[utoipa::path(
    post,
    path = "/v1/api-keys/{api_key_id}/replace",
    operation_id = "replace_api_key",
    tag = "api-keys",
    summary = "Replace an API key",
    description = "Makes a key with the same name and access as one of yours, or for owners and admins as a service account's, for `expires_in_days` or as long as the old one lasted. The old one ends now, or after `overlap_hours` so that you can change it where it is used. Made in the console only, and needs a code entered in the last 10 minutes (`403` step-up-required). `409` for a key that was revoked or replaced.",
    params(("api_key_id" = Uuid, Path, description = "API key id")),
    request_body = ReplaceApiKey,
    responses(
        (status = 201, description = "Created. `key` is shown only here.", body = CreatedApiKey,
            headers(("Location" = String, description = "URL of the new key"),
                    ("Cache-Control" = String, description = "`no-store`"))),
        WriteErrors,
    ),
    security(("bearer" = []))
)]
pub async fn replace(
    State(state): State<AppState>,
    org: OrgBinding,
    s: HumanSession,
    from: Caller,
    ApiPath(old): ApiPath<Uuid>,
    ApiJson(input): ApiJson<ReplaceApiKey>,
) -> Result<Response, ApiError> {
    second_step::from_console(&state, &s, MAKE_IN_CONSOLE)?;
    if !OVERLAPS.contains(&input.overlap_hours) {
        return Err(ApiError::validation("`overlap_hours` must be 0, 24 or 168"));
    }
    second_step::require_step_up(&state, &s).await?;
    let user = s.user_id;
    let owner = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move { owner_of(c, &org, old).await })
        })
        .await?;
    // Nobody replaces another user's key, whatever they may manage: they would get to act as that user.
    if matches!(owner, KeyOwner::User(id) if id != user) {
        return Err(ApiError::not_found());
    }
    let (key, stored) = NewKey::generate(org.org_id, owner.prefix())?;
    let api_key = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let rules = match owner {
                    KeyOwner::User(_) => settings(c, org.org_id).await?,
                    KeyOwner::ServiceAccount(_) => SERVICE_RULES,
                };
                if !rules.enabled {
                    return Err(ApiError::new(Kind::Forbidden, OFF));
                }
                sql::query("SELECT 1 FROM api_keys WHERE id = $1 FOR UPDATE")
                    .bind(old)
                    .fetch_optional(&mut *c)
                    .await?
                    .ok_or_else(ApiError::not_found)?;
                let before = read(c, old).await?;
                if before.state == ApiKeyState::Revoked || before.replaced_by.is_some() {
                    return Err(ApiError::new(
                        Kind::Conflict,
                        "This API key was revoked or replaced. Create a new one.",
                    ));
                }
                let lasts = match input.expires_in_days {
                    Some(days) => lasting(days, rules.max_days)?,
                    None => (before.expires_at - before.created_at)
                        .min(Duration::days(i64::from(rules.max_days))),
                };
                let id = Uuid::now_v7();
                // First, so that the old key's place is free for the new one.
                sql::query(
                    "UPDATE api_keys SET replaced_by = $2, \
                       expires_at = least(expires_at, now() + make_interval(hours => $3::int)), \
                       revoked_at = CASE WHEN $3 = 0 THEN now() END WHERE id = $1",
                )
                .bind(old)
                .bind(id)
                .bind(input.overlap_hours)
                .execute(&mut *c)
                .await?;
                let (access, project_ids) = match owner {
                    KeyOwner::User(_) => {
                        let access = Access {
                            levels: hub_limits::from_json(
                                &serde_json::json!(before.access),
                                false,
                            )?,
                            all_projects: before.all_projects,
                            agents: false,
                        };
                        (Some(access), before.project_ids)
                    }
                    KeyOwner::ServiceAccount(_) => (None, Vec::new()),
                };
                let making = Making {
                    id,
                    name: before.name,
                    access,
                    project_ids,
                    cidrs: (!before.allowed_cidrs.is_empty()).then_some(before.allowed_cidrs),
                    reads_production: before.reads_production,
                    lasts,
                };
                let made = insert(c, org, owner, stored, making).await?;
                let event = audit::api_key_replaced(org.actor(), org.org_id, owner, old, made.id);
                audit::append(c, org.org_id, &event).await?;
                Ok(made)
            })
        })
        .await?;
    tracing::info!(org_id = %org.org_id, user_id = %user, api_key_id = %api_key.id, "API key replaced");
    api_keys::tell(
        &state,
        user,
        match owner {
            KeyOwner::User(_) => api_keys::News::Made,
            KeyOwner::ServiceAccount(_) => api_keys::News::ServiceMade,
        },
        &api_key.name,
        &api_key.last4,
        &from,
    )
    .await;
    Ok(no_store(created(
        format!("/v1/api-keys/{}", api_key.id),
        CreatedApiKey { api_key, key },
    )))
}

/// Whose key `id` is, for a caller who owns it or may manage it: a user's with `api_keys.manage`, a service account's
/// with `service_accounts.manage`. Any other key is not there.
async fn owner_of(c: &mut PgConnection, org: &OrgBinding, id: Uuid) -> Result<KeyOwner, ApiError> {
    let row = sql::query("SELECT user_id, service_account_id FROM api_keys WHERE id = $1")
        .bind(id)
        .fetch_optional(c)
        .await?;
    let owner = one(row, KeyOwner::of)?;
    let may = match owner {
        KeyOwner::User(user) => org.user == Some(user) || org.has(Permission::ApiKeysManage),
        KeyOwner::ServiceAccount(_) => org.has(Permission::ServiceAccountsManage),
    };
    if may {
        Ok(owner)
    } else {
        Err(ApiError::not_found())
    }
}

/// `DELETE /v1/api-keys/{api_key_id}`: end a key at once.
#[utoipa::path(
    delete,
    path = "/v1/api-keys/{api_key_id}",
    operation_id = "revoke_api_key",
    tag = "api-keys",
    summary = "Revoke an API key",
    description = "The next request with it is refused. Your own key, or for owners and admins any user's or service account's. Revoking one that ended already changes nothing.",
    params(("api_key_id" = Uuid, Path, description = "API key id")),
    responses((status = 204, description = "Revoked"), DeleteErrors),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn revoke(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<StatusCode, ApiError> {
    state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let owner = owner_of(c, &org, id).await?;
                if api_keys::end(c, id).await? {
                    let event = audit::api_key_revoked(org.actor(), org.org_id, owner, id);
                    audit::append(c, org.org_id, &event).await?;
                }
                Ok::<_, ApiError>(())
            })
        })
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /v1/api-keys/revoke`: end a key somebody found.
#[utoipa::path(
    post,
    path = "/v1/api-keys/revoke",
    operation_id = "revoke_found_api_key",
    tag = "api-keys",
    summary = "Revoke an API key you found",
    description = "For anyone who comes across a key where it should not be: needs no sign-in, only the key. It stops working at once and its user is emailed, or the owners and admins for a service account's. The answer is the same for a key that never worked.",
    request_body = FoundApiKey,
    responses((status = 204, description = "If it was a key, it no longer works"), CreateErrors),
)]
pub async fn revoke_found(
    State(state): State<AppState>,
    from: Caller,
    SecretJson(input): SecretJson<FoundApiKey>,
) -> Result<StatusCode, ApiError> {
    if let Some(key) = input.key.parse()
        && let Some(ended) = api_keys::end_found(&state, key).await?
    {
        tracing::info!(org_id = %key.org_id, api_key_id = %ended.id, "found API key revoked");
        api_keys::tell_found(&state, key.org_id, &ended, &from).await;
    }
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /v1/api-keys/settings`: the workspace's rules for users' keys.
#[utoipa::path(
    get,
    path = "/v1/api-keys/settings",
    operation_id = "get_api_key_settings",
    tag = "api-keys",
    summary = "Get the rules for users' API keys",
    responses((status = 200, description = "OK", body = ApiKeySettings), ReadErrors),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn get_settings(
    State(state): State<AppState>,
    org: OrgBinding,
) -> Result<Json<ApiKeySettings>, ApiError> {
    let found = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let rules = settings(c, org.org_id).await?;
                shown(c, org, rules).await
            })
        })
        .await?;
    Ok(Json(found))
}

/// `PUT /v1/api-keys/settings`: set the workspace's rules for users' keys.
#[utoipa::path(
    put,
    path = "/v1/api-keys/settings",
    operation_id = "set_api_key_settings",
    tag = "api-keys",
    summary = "Set the rules for users' API keys",
    description = "Owners and admins. Each field is optional. `enabled: false` stops every user's key at once and keeps them, so `true` brings them back. `max_days` applies to keys made from now on, and with `shorten_existing` to the ones that outlast it too: they end no sooner than 7 days from now, and their users are told.",
    request_body = NewApiKeySettings,
    responses((status = 200, description = "OK", body = ApiKeySettings), WriteErrors),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn set_settings(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiJson(input): ApiJson<NewApiKeySettings>,
) -> Result<Json<ApiKeySettings>, ApiError> {
    org.require(Permission::ApiKeysManage)?;
    if input
        .max_days
        .is_some_and(|d| !MAX_DAYS_PRESETS.contains(&d))
    {
        return Err(ApiError::validation(
            "`max_days` must be 30, 60, 90, 180 or 365",
        ));
    }
    let after = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let before = settings(c, org.org_id).await?;
                let after = Rules {
                    enabled: input.enabled.unwrap_or(before.enabled),
                    max_days: input.max_days.unwrap_or(before.max_days),
                };
                if after != before {
                    sql::query(
                        "UPDATE orgs SET user_api_keys = $2, user_api_key_max_days = $3 WHERE id = $1",
                    )
                    .bind(org.org_id)
                    .bind(after.enabled)
                    .bind(after.max_days)
                    .execute(&mut *c)
                    .await?;
                    let event = audit::api_key_settings_changed(
                        org.actor(),
                        org.org_id,
                        after.enabled,
                        i64::from(after.max_days),
                    );
                    audit::append(c, org.org_id, &event).await?;
                }
                if input.shorten_existing {
                    shorten(c, org, after.max_days).await?;
                }
                shown(c, org, after).await
            })
        })
        .await?;
    Ok(Json(after))
}
