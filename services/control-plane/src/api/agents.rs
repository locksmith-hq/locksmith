//! Agents, their relay grants, agent tokens and the signing JWKS (S4 design decisions 1, 2, 4).
//!
//! - `POST /v1/agents` registers an agent and returns its enrollment secret once; only the
//!   Argon2id hash is stored. `POST /v1/agents/{id}/enrollment-secret` replaces it (the old one
//!   stops working) and returns the new one once. No other response carries it.
//! - `POST /v1/agents/{id}/grants` grants relay use of one secret, optionally until an expiry.
//! - `POST /v1/agent-tokens` exchanges an enrollment secret for a 15-minute JWT (ML-DSA-44 + Ed25519) with
//!   audience `gateway`. `GET /.well-known/jwks.json` publishes the public key.
//!
//! Registration and grants are org-scoped through [`OrgBinding`] and the tenant helper, like
//! every `/v1` resource. No response carries a secret value.
//!
//! Every successful registration, rotation, delete, grant and revocation appends an event to the
//! org's audit ledger (S5) in the same transaction as the change, so neither commits without the
//! other. Events carry ids, a mode code and an expiry only, never a name, description or secret.

use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ls_agent_token::limits::Limits;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tracing::Instrument;
use utoipa::ToSchema;
use uuid::Uuid;

use super::extract::{ApiJson, ApiPath, ApiQuery, SecretJson};
use super::responses::{
    CreateErrors, DeleteErrors, ListErrors, ReadErrors, TokenErrors, WriteErrors,
};
use super::{
    CursorParams, Page, PageParams, Paged, all, created, deleted_or_404, exists_or_404, one, utc,
    validate_description, validate_name,
};
use crate::agent_rights;
use crate::agent_token::{AUDIENCE, AgentTokenSigner, JwkSet, MintedToken};
use crate::app::AppState;
use crate::audit;
use crate::auth::OrgBinding;
use crate::authz::Permission;

use crate::db::sql::{self, PgConnection, Row};
use crate::enrollment::{EnrollmentInput, EnrollmentSecret};
use crate::plans::{self, Counted};
use crate::policy::{self, PolicyKey};
use crate::problem::{ApiError, Kind};
use crate::project_access::{Caller, ProjectAccessSource, Reach};

macro_rules! agent_cols {
    () => {
        "id, name, description, kind, owner_user_id, expires_at, last_used_at, created_at, updated_at, \
         limits::text AS limits"
    };
}

/// Grant columns, from `agent_grants g` joined with `secrets s`.
macro_rules! grant_cols {
    () => {
        "g.id, g.agent_id, g.secret_id, s.name AS secret_name, g.mode, g.scope::text AS scope, g.expires_at, g.created_at, \
         g.limits::text AS limits"
    };
}

mod grants;
mod limits;
mod tokens;

pub use grants::*;
pub use limits::*;
pub use tokens::*;

/// A registered agent. Never carries its enrollment secret or the secret's hash.
#[derive(Debug, Serialize, ToSchema)]
pub struct Agent {
    pub id: Uuid,
    pub name: String,
    pub description: String,
    pub kind: AgentKind,
    /// The user a `user` agent acts for; `null` for the other kinds.
    pub owner_user_id: Option<Uuid>,
    /// The agent's absolute end: at or after it no token is minted and nothing renews it. `null`: none.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub expires_at: Option<OffsetDateTime>,
    /// The last gateway heartbeat for the agent (at most a minute old); `null` before its first use.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub last_used_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub updated_at: OffsetDateTime,
    /// Limits on everything the agent reaches (agent data model v2, V5); `null` for none.
    #[schema(value_type = Option<Limits>, required = true)]
    pub limits: Option<Limits>,
}

/// Whose agent it is (agent data model v2, DM-1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AgentKind {
    /// A user's agent, connected from the console; acts for `owner_user_id`.
    User,
    /// An agent identity: the workspace's own agent, with its own credential (an enrollment secret or a CI or
    /// cluster workload) and no user behind it.
    AgentIdentity,
    /// One agent of a trusted agent platform (workload authorization grant).
    Platform,
}

impl AgentKind {
    fn from_db(v: &str) -> Option<Self> {
        match v {
            "user" => Some(Self::User),
            "agent_identity" => Some(Self::AgentIdentity),
            "platform" => Some(Self::Platform),
            _ => None,
        }
    }
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewAgent {
    pub name: String,
    #[serde(default)]
    pub description: String,
    /// Optional absolute end, in the future. After it the agent can never get a token again.
    #[serde(default, with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub expires_at: Option<OffsetDateTime>,
    /// Optional IP allow-list for the enrollment secret: addresses or CIDR ranges (`203.0.113.0/24`, `2001:db8::/32`),
    /// at most 20. A token is minted only for a caller inside one of them. Kept when the secret is rotated.
    #[serde(default)]
    pub allowed_cidrs: Vec<String>,
    /// `false` registers the agent with no enrollment secret, for one that signs in another way (a CI or cloud
    /// identity). `POST /v1/agents/{agent_id}/enrollment-secret` can still make one later. `allowed_cidrs` limits the
    /// secret, so it cannot be set without one. The default is `true`.
    #[serde(default = "super::projects::yes")]
    pub with_enrollment_secret: bool,
}

/// At most this many entries in an IP allow-list.
const MAX_ALLOWED_CIDRS: usize = 20;

/// An IP allow-list entry, normalized: an address or `address/prefix`, the prefix within the address family.
fn cidr(entry: &str) -> Option<String> {
    let (addr, prefix) = match entry.trim().split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (entry.trim(), None),
    };
    let ip: std::net::IpAddr = addr.parse().ok()?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let bits = match prefix {
        Some(p) if p.bytes().all(|b| b.is_ascii_digit()) && !p.is_empty() && p.len() <= 3 => {
            p.parse::<u8>().ok()?
        }
        Some(_) => return None,
        None => max,
    };
    (bits <= max).then(|| format!("{ip}/{bits}"))
}

/// The allow-list, each entry normalized to `address/prefix`; `None` when empty.
pub(super) fn allowed_cidrs(entries: &[String]) -> Result<Option<Vec<String>>, ApiError> {
    if entries.is_empty() {
        return Ok(None);
    }
    if entries.len() > MAX_ALLOWED_CIDRS {
        return Err(ApiError::validation(
            "`allowed_cidrs` takes at most 20 entries",
        ));
    }
    entries
        .iter()
        .map(|e| {
            cidr(e).ok_or_else(|| {
                ApiError::validation("`allowed_cidrs` entries must be IP addresses or CIDR ranges")
            })
        })
        .collect::<Result<Vec<_>, _>>()
        .map(Some)
}

/// The response that shows an enrollment secret, once. No `Debug`.
#[derive(Serialize, ToSchema)]
pub struct AgentEnrollment {
    pub agent: Agent,
    /// Exchange at `POST /v1/agent-tokens`. Shown only in this response; only its Argon2id
    /// hash is stored, so it cannot be read back. Not a vault secret. Empty when the agent was registered with
    /// `with_enrollment_secret: false`.
    #[serde(serialize_with = "secret_or_empty")]
    #[schema(value_type = String, format = Password, read_only)]
    pub enrollment_secret: Option<EnrollmentSecret>,
}

/// Always a string, so a client that was built when every agent had a secret still reads the answer.
fn secret_or_empty<S: serde::Serializer>(
    secret: &Option<EnrollmentSecret>,
    s: S,
) -> Result<S::Ok, S::Error> {
    match secret {
        Some(secret) => secret.serialize(s),
        None => s.serialize_str(""),
    }
}

/// How a grant lets the agent use the secret.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum GrantMode {
    /// The gateway injects the secret into an upstream request; the agent never sees it.
    #[default]
    Relay,
    /// The gateway vends short-lived credentials limited by the grant's `scope`. Off unless the
    /// gateway binding also allows it.
    Delegate,
}

/// The allow-list a `delegate` grant carries: what the vended credentials may do.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct GrantScope {
    /// IAM actions, for example `s3:GetObject`.
    #[serde(default)]
    pub actions: Vec<String>,
    /// Resource ARNs the actions apply to.
    #[serde(default)]
    pub resources: Vec<String>,
    /// Upper bound on a credential's lifetime in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_duration_secs: Option<u32>,
}

impl GrantScope {
    /// A scope must name at least one action and one resource, and stay within sane bounds.
    pub(crate) fn validate(&self) -> Result<(), &'static str> {
        const MAX_ITEMS: usize = 64;
        const MAX_LEN: usize = 512;
        if self.actions.is_empty() || self.resources.is_empty() {
            return Err("scope needs at least one action and one resource");
        }
        if self.actions.len() > MAX_ITEMS || self.resources.len() > MAX_ITEMS {
            return Err("scope has too many entries");
        }
        let bad = |v: &String| v.is_empty() || v.len() > MAX_LEN || v.chars().any(char::is_control);
        if self.actions.iter().any(bad) || self.resources.iter().any(bad) {
            return Err("scope entries must be non-empty printable strings");
        }
        if matches!(self.max_duration_secs, Some(0)) {
            return Err("max_duration_secs must be positive");
        }
        Ok(())
    }
}

impl GrantMode {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            GrantMode::Relay => "relay",
            GrantMode::Delegate => "delegate",
        }
    }

    /// The mode as an audit code.
    pub(crate) fn audit_code(self) -> ls_audit::Code {
        match self {
            GrantMode::Relay => ls_audit::Code::new("relay"),
            GrantMode::Delegate => ls_audit::Code::new("delegate"),
        }
    }

    pub(crate) fn parse(s: &str) -> sql::Result<Self> {
        match s {
            "relay" => Ok(GrantMode::Relay),
            "delegate" => Ok(GrantMode::Delegate),
            other => Err(sql::Error::Decode(
                format!("unknown grant mode {other:?}").into(),
            )),
        }
    }
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewAgentGrant {
    /// The secret the agent may relay (same org).
    pub secret_id: Uuid,
    /// Defaults to `relay`.
    #[serde(default)]
    pub mode: GrantMode,
    /// Required for `delegate` (the allow-list), and refused for `relay`.
    #[serde(default)]
    pub scope: Option<GrantScope>,
    /// Optional expiry (RFC 3339, in the future). Omitted: none for a person's agent; six months
    /// for an agent identity while the workspace's `agent_identity_grants_expire` policy is on (GP-7).
    #[serde(default, with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub expires_at: Option<OffsetDateTime>,
}

/// A grant: the agent may use the named secret in `mode` until `expires_at`. Names and ids
/// only; never the value.
#[derive(Debug, Serialize, ToSchema)]
pub struct AgentGrant {
    pub id: Uuid,
    pub agent_id: Uuid,
    pub secret_id: Uuid,
    pub secret_name: String,
    pub mode: GrantMode,
    /// The allow-list of a `delegate` grant; `null` for `relay`.
    pub scope: Option<GrantScope>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub expires_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub created_at: OffsetDateTime,
    /// Limits on this grant (agent data model v2, V5); `null` for none. A key the agent gets from its person has
    /// none of its own: the agent's limits apply.
    #[schema(value_type = Option<Limits>, required = true)]
    pub limits: Option<Limits>,
}

/// Request body of a token exchange. No `Debug`.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AgentTokenRequest {
    /// The enrollment secret from `POST /v1/agents`.
    #[schema(value_type = String, format = Password, write_only)]
    pub enrollment_secret: EnrollmentInput,
}

/// A minted agent token (RFC 6749 section 5.1 shape). No `Debug`: the token is a bearer
/// credential for the gateway only.
#[derive(Serialize, ToSchema)]
pub struct AgentToken {
    /// JWT signed with ML-DSA-44 + Ed25519 (`ML-DSA-44-Ed25519`); claims `sub` (agent id), `org`, `aud` (`gateway`), `iat`, `exp`.
    #[schema(read_only)]
    pub access_token: String,
    /// Always `Bearer`.
    pub token_type: &'static str,
    /// Seconds until expiry (900).
    pub expires_in: u64,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub expires_at: OffsetDateTime,
}

/// A new secret or sign-in for the agent (`agent_new_secret`, migration 0117): the live one is revoked and a new one
/// starts, carrying its address allow-list. `oauth_days`: an MCP client's sign-in of that many days. Answers the new
/// credential's id; none for a platform agent or one that is gone.
pub(crate) async fn new_secret(
    c: &mut sqlx_postgres::PgConnection,
    agent_id: Uuid,
    hash: &str,
    oauth_days: Option<i32>,
) -> sql::Result<Option<Uuid>> {
    sql::query_scalar("SELECT agent_new_secret($1, $2, $3)")
        .bind(agent_id)
        .bind(hash)
        .bind(oauth_days)
        .fetch_one(c)
        .await
}

pub(crate) use grant_cols;

fn agent_from_row(r: &sql::PgRow) -> sql::Result<Agent> {
    Ok(Agent {
        id: r.try_get("id")?,
        name: r.try_get("name")?,
        description: r.try_get("description")?,
        kind: {
            let v: String = r.try_get("kind")?;
            AgentKind::from_db(&v)
                .ok_or_else(|| sql::Error::Decode(format!("unknown agent kind {v:?}").into()))?
        },
        owner_user_id: r.try_get("owner_user_id")?,
        expires_at: optional_utc(r, "expires_at")?,
        last_used_at: optional_utc(r, "last_used_at")?,
        created_at: utc(r, "created_at")?,
        updated_at: utc(r, "updated_at")?,
        limits: limits_from_row(r)?,
    })
}

pub(crate) fn optional_utc(row: &sql::PgRow, column: &str) -> sql::Result<Option<OffsetDateTime>> {
    Ok(row
        .try_get::<Option<OffsetDateTime>, _>(column)?
        .map(|t| t.to_offset(time::UtcOffset::UTC)))
}

/// The `scope` column as a [`GrantScope`], `None` for a relay grant.
/// The `limits` column, read as text.
pub(crate) fn limits_from_row(r: &sql::PgRow) -> sql::Result<Option<Limits>> {
    let v: Option<String> = r.try_get("limits")?;
    v.map(|t| serde_json::from_str(&t).map_err(|e| sql::Error::Decode(Box::new(e))))
        .transpose()
}

pub(crate) fn scope_from_row(r: &sql::PgRow) -> sql::Result<Option<GrantScope>> {
    let v: Option<String> = r.try_get("scope")?;
    v.map(|t| serde_json::from_str(&t).map_err(|e| sql::Error::Decode(Box::new(e))))
        .transpose()
}

pub(crate) fn grant_from_row(r: &sql::PgRow) -> sql::Result<AgentGrant> {
    Ok(AgentGrant {
        id: r.try_get("id")?,
        agent_id: r.try_get("agent_id")?,
        secret_id: r.try_get("secret_id")?,
        secret_name: r.try_get("secret_name")?,
        mode: GrantMode::parse(r.try_get::<&str, _>("mode")?)?,
        scope: scope_from_row(r)?,
        expires_at: optional_utc(r, "expires_at")?,
        created_at: utc(r, "created_at")?,
        limits: limits_from_row(r)?,
    })
}

/// `Cache-Control: no-store` (RFC 6749 section 5.1): responses carrying a credential must not be
/// cached by any intermediary.
pub(super) fn no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
        .headers_mut()
        .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    response
}

/// A new enrollment secret and its hash, made on a blocking thread (Argon2id is CPU-bound).
pub(super) async fn new_enrollment(
    org_id: Uuid,
    agent_id: Uuid,
) -> Result<(EnrollmentSecret, String), ApiError> {
    tokio::task::spawn_blocking(move || EnrollmentSecret::generate(org_id, agent_id))
        .await
        .map_err(|_| ApiError::bare(Kind::Internal))?
        .map_err(|_| ApiError::bare(Kind::Internal))
}

#[utoipa::path(
    post,
    path = "/v1/agents",
    operation_id = "create_agent",
    tag = "agents",
    summary = "Register an agent identity; returns its enrollment secret once. Workspace owners and admins.",
    request_body = NewAgent,
    responses(
        (status = 201, description = "Created. `enrollment_secret` is shown only here.", body = AgentEnrollment,
            headers(("Location" = String, description = "URL of the new agent"),
                    ("Cache-Control" = String, description = "`no-store`"))),
        CreateErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn create(
    State(state): State<AppState>,
    org: OrgBinding,
    input: Result<ApiJson<NewAgent>, ApiError>,
) -> Result<Response, ApiError> {
    agent_rights::require_enroller(&org)?;
    let ApiJson(input) = input?;
    let (agent, enrollment_secret) = register(&state, org, input).await?;
    Ok(no_store(created(
        format!("/v1/agents/{}", agent.id),
        AgentEnrollment {
            agent,
            enrollment_secret,
        },
    )))
}

/// Registers an agent identity as the caller: the agent, and its enrollment secret if the input asks for one.
pub(crate) async fn register(
    state: &AppState,
    org: OrgBinding,
    input: NewAgent,
) -> Result<(Agent, Option<EnrollmentSecret>), ApiError> {
    agent_rights::require_enroller(&org)?;
    validate_name(&input.name)?;
    validate_description(&input.description)?;
    if input
        .expires_at
        .is_some_and(|t| t <= OffsetDateTime::now_utc())
    {
        return Err(ApiError::validation("`expires_at` must be in the future"));
    }
    let cidrs = allowed_cidrs(&input.allowed_cidrs)?;
    if cidrs.is_some() && !input.with_enrollment_secret {
        return Err(ApiError::validation(
            "`allowed_cidrs` limits the enrollment secret, so it needs one",
        ));
    }
    let agent_id = Uuid::now_v7();
    let (secret, hash) = if input.with_enrollment_secret {
        let (secret, hash) = new_enrollment(org.org_id, agent_id).await?;
        (Some(secret), Some(hash))
    } else {
        (None, None)
    };
    let agent = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                plans::room(c, org.org_id, Counted::Agents).await?;
                let row = sql::query(concat!(
                    "INSERT INTO agents (id, org_id, name, description, created_by, kind, expires_at) \
                     VALUES ($1, $2, $3, $4, $5, 'agent_identity', $6) RETURNING ",
                    agent_cols!()
                ))
                .bind(agent_id)
                .bind(org.org_id)
                .bind(input.name)
                .bind(input.description)
                .bind(org.user)
                .bind(input.expires_at)
                .fetch_one(&mut *c)
                .await?;
                let agent = agent_from_row(&row)?;
                if let Some(hash) = &hash {
                    new_secret(c, agent_id, hash, None).await?;
                }
                if let Some(cidrs) = cidrs {
                    // On the secret credential just made. A range with host bits set is refused by the cast.
                    sql::query(
                        "UPDATE agent_credentials SET allowed_cidrs = $2::text[]::cidr[] \
                         WHERE agent_id = $1 AND revoked_at IS NULL",
                    )
                    .bind(agent_id)
                    .bind(cidrs)
                    .execute(&mut *c)
                    .await
                    .map_err(|e| match e.as_database_error().and_then(|d| d.code()) {
                        Some(code) if code == "22P02" => ApiError::validation(
                            "`allowed_cidrs` ranges must have their host bits zero (`203.0.113.0/24`)",
                        ),
                        _ => ApiError::from(e),
                    })?;
                }
                audit::append(
                    c,
                    org.org_id,
                    &audit::agent_created(org.actor(), agent_id),
                )
                .await?;
                Ok::<_, ApiError>(agent)
            })
        })
        .await?;
    tracing::info!(agent_id = %agent_id, "agent registered");
    Ok((agent, secret))
}

#[utoipa::path(
    get,
    path = "/v1/agents",
    operation_id = "list_agents",
    tag = "agents",
    summary = "List agents",
    params(PageParams),
    responses(
        (status = 200, description = "A page of agents", body = Paged<Agent>),
        ListErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn list(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiQuery(params): ApiQuery<PageParams>,
) -> Result<Json<Paged<Agent>>, ApiError> {
    let page: Page = params.resolve()?;
    let rows = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let rows = sql::query(concat!(
                    "SELECT ",
                    agent_cols!(),
                    // A removed member's agents end with their membership: left out of the list.
                    " FROM agents a WHERE ($1::uuid IS NULL OR id > $1) AND NOT ",
                    agent_rights::agent_person_left!(),
                    " ORDER BY id LIMIT $2"
                ))
                .bind(page.after)
                .bind(page.fetch())
                .fetch_all(c)
                .await?;
                all(&rows, agent_from_row)
            })
        })
        .await?;
    Ok(Json(Paged::new(rows, page, |a| a.id)))
}

#[utoipa::path(
    get,
    path = "/v1/agents/{agent_id}",
    operation_id = "get_agent",
    tag = "agents",
    summary = "Get an agent",
    params(("agent_id" = Uuid, Path, description = "Agent id")),
    responses(
        (status = 200, description = "OK", body = Agent),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn get_one(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(agent_id): ApiPath<Uuid>,
) -> Result<Json<Agent>, ApiError> {
    let agent = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let row = sql::query(concat!(
                    "SELECT ",
                    agent_cols!(),
                    // As in the list: a removed member's agent is gone with them (`404`).
                    " FROM agents a WHERE id = $1 AND NOT ",
                    agent_rights::agent_person_left!()
                ))
                .bind(agent_id)
                .fetch_optional(c)
                .await?;
                one(row, agent_from_row)
            })
        })
        .await?;
    Ok(Json(agent))
}

#[utoipa::path(
    delete,
    path = "/v1/agents/{agent_id}",
    operation_id = "delete_agent",
    tag = "agents",
    summary = "Delete an agent and revoke all its grants. Workspace owners and admins, or the user who connected it.",
    description = "Tokens already minted stay valid until they expire (at most 15 minutes), but every relay is refused because the agent has no grants.",
    params(("agent_id" = Uuid, Path, description = "Agent id")),
    responses(
        (status = 204, description = "Deleted"),
        DeleteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn delete(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(agent_id): ApiPath<Uuid>,
) -> Result<StatusCode, ApiError> {
    let status = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                agent_rights::require_agent_remover(c, &org, agent_id).await?;
                // The grants go with the agent (ON DELETE CASCADE); count them for the event.
                let grants: i64 =
                    sql::query_scalar("SELECT count(*) FROM agent_grants WHERE agent_id = $1")
                        .bind(agent_id)
                        .fetch_one(&mut *c)
                        .await?;
                let n = sql::query("DELETE FROM agents WHERE id = $1")
                    .bind(agent_id)
                    .execute(&mut *c)
                    .await?
                    .rows_affected();
                let status = deleted_or_404(n)?;
                // A person's agent that loses one grant keeps the ones it has from now on,
                // instead of following its person (and getting this one back).
                sql::query("UPDATE agent_profiles SET follows_person = false WHERE agent_id = $1")
                    .bind(agent_id)
                    .execute(&mut *c)
                    .await?;
                audit::append(
                    c,
                    org.org_id,
                    &audit::agent_deleted(org.actor(), agent_id, grants),
                )
                .await?;
                Ok::<_, ApiError>(status)
            })
        })
        .await?;
    tracing::info!(agent_id = %agent_id, "agent deleted");
    Ok(status)
}

#[utoipa::path(
    post,
    path = "/v1/agents/{agent_id}/enrollment-secret",
    operation_id = "rotate_agent_enrollment_secret",
    tag = "agents",
    summary = "Replace an agent's enrollment secret; returns the new one once. Workspace owners and admins, or the user who connected it.",
    description = "The previous enrollment secret stops working immediately. Tokens already minted stay valid until they expire.",
    params(("agent_id" = Uuid, Path, description = "Agent id")),
    responses(
        (status = 200, description = "The new enrollment secret, shown only here", body = AgentEnrollment,
            headers(("Cache-Control" = String, description = "`no-store`"))),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn rotate_enrollment(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(agent_id): ApiPath<Uuid>,
) -> Result<Response, ApiError> {
    let (secret, hash) = new_enrollment(org.org_id, agent_id).await?;
    let access = state.access(org);
    let agent = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let people = agent_rights::require_agent_remover(c, &org, agent_id).await?;
                if people.person.is_none() {
                    agent_rights::require_may_sign_in_as(c, &org, &access, agent_id).await?;
                }
                let row = sql::query(concat!(
                    "UPDATE agents SET updated_at = now() WHERE id = $1 RETURNING ",
                    agent_cols!()
                ))
                .bind(agent_id)
                .fetch_optional(&mut *c)
                .await?;
                let agent = one(row, agent_from_row)?;
                new_secret(c, agent_id, &hash, None).await?;
                audit::append(c, org.org_id, &audit::agent_rotated(org.actor(), agent_id)).await?;
                Ok::<_, ApiError>(agent)
            })
        })
        .await?;
    tracing::info!(agent_id = %agent_id, "agent enrollment secret rotated");
    Ok(no_store(
        Json(AgentEnrollment {
            agent,
            enrollment_secret: Some(secret),
        })
        .into_response(),
    ))
}
