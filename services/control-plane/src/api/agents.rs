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

macro_rules! agent_cols {
    () => {
        "id, name, description, kind, owner_user_id, expires_at, last_used_at, created_at, updated_at, \
         limits::text AS limits"
    };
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

/// Grant columns, from `agent_grants g` joined with `secrets s`.
macro_rules! grant_cols {
    () => {
        "g.id, g.agent_id, g.secret_id, s.name AS secret_name, g.mode, g.scope::text AS scope, g.expires_at, g.created_at, \
         g.limits::text AS limits"
    };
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

#[utoipa::path(
    post,
    path = "/v1/agents/{agent_id}/grants",
    operation_id = "create_agent_grant",
    tag = "agents",
    summary = "Grant an agent relay use of a secret",
    params(("agent_id" = Uuid, Path, description = "Agent id")),
    request_body = NewAgentGrant,
    responses(
        (status = 201, description = "Created", body = AgentGrant, headers(("Location" = String, description = "URL of the new grant"))),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn create_grant(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(agent_id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<NewAgentGrant>,
) -> Result<Response, ApiError> {
    if input
        .expires_at
        .is_some_and(|t| t <= OffsetDateTime::now_utc())
    {
        return Err(ApiError::validation("`expires_at` must be in the future"));
    }
    let scope_json = match (input.mode, input.scope.as_ref()) {
        (GrantMode::Relay, None) => None,
        (GrantMode::Relay, Some(_)) => {
            return Err(ApiError::validation(
                "`scope` is only for `delegate` grants",
            ));
        }
        (GrantMode::Delegate, None) => {
            return Err(ApiError::validation("a `delegate` grant needs a `scope`"));
        }
        (GrantMode::Delegate, Some(scope)) => {
            scope.validate().map_err(ApiError::validation)?;
            Some(
                serde_json::to_string(scope)
                    .map_err(|_| ApiError::validation("invalid `scope`"))?,
            )
        }
    };
    let access = state.access(org);
    let source = state.project_access();
    let grant = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                // Only to your own agent or an agent identity, unless you manage the workspace: a
                // person's agent never gets another person's access.
                let people = agent_rights::agent_people(c, agent_id)
                    .await?
                    .ok_or_else(ApiError::not_found)?;
                agent_rights::may_grant_to(&org, &people)?;
                let reach = access.reach(c).await?;
                check_give_secret(c, &reach, &access.caller(), input.secret_id).await?;
                policy::revoke_ended_with_giver(c, &source, org.org_id, agent_id).await?;
                let ends_with_giver = org.user.is_some()
                    && people.person.is_none()
                    && policy::rests_on_a_grant(
                        c,
                        &access.caller(),
                        &reach,
                        policy::Given::Key(input.secret_id),
                    )
                    .await?;
                let default_expiry =
                    input.expires_at.is_none() && agent_identity_expiry_applies(c, agent_id).await?;
                let row = sql::query(concat!(
                    "WITH g AS (INSERT INTO agent_grants (org_id, agent_id, project_id, environment_id, secret_id, mode, \
                       scope, expires_at, created_by, ends_with_giver, created_by_account) \
                     SELECT $1, $2, k.project_id, k.environment_id, k.id, $4, $5::text::jsonb, \
                       COALESCE($6, CASE WHEN $7 THEN now() + $8::interval END), $9, $10, $11 FROM secrets k WHERE k.id = $3 \
                     RETURNING *) \
                     SELECT ",
                    grant_cols!(),
                    " FROM g JOIN secrets s ON s.org_id = g.org_id AND s.id = g.secret_id"
                ))
                .bind(org.org_id)
                .bind(agent_id)
                .bind(input.secret_id)
                .bind(input.mode.as_str())
                .bind(scope_json)
                .bind(input.expires_at)
                .bind(default_expiry)
                .bind(policy::SERVICE_GRANT_LIFETIME)
                .bind(org.user)
                .bind(ends_with_giver)
                .bind(org.held.service_account())
                .fetch_one(&mut *c)
                .await
                .map_err(grant_conflict)?;
                let grant = grant_from_row(&row)?;
                let event = audit::grant_created(
                    org.actor(),
                    grant.id,
                    agent_id,
                    grant.secret_id,
                    grant.mode.audit_code(),
                    grant.expires_at,
                );
                audit::append(c, org.org_id, &event).await?;
                Ok::<_, ApiError>(grant)
            })
        })
        .await?;
    tracing::info!(agent_id = %agent_id, secret_id = %grant.secret_id, grant_id = %grant.id, "agent grant created");
    Ok(created(
        format!("/v1/agents/{agent_id}/grants/{}", grant.id),
        grant,
    ))
}

/// `Ok` when the caller may give an agent relay use of the secret: they see it and may use it themselves, and a
/// restricted or production secret only when they manage the project (GP-2, PK-3). `404` for a secret they do not
/// see, `403 policy-denied` for the rules, `403` otherwise.
pub(crate) async fn check_give_secret(
    c: &mut PgConnection,
    reach: &Reach,
    caller: &Caller,
    secret_id: Uuid,
) -> Result<(), ApiError> {
    let (project_id, environment_id, restricted, production): (Uuid, Uuid, bool, bool) =
        sql::query_as(
            "SELECT s.project_id, s.environment_id, s.restricted OR e.restricted, \
             e.production FROM secrets s \
             JOIN environments e ON e.org_id = s.org_id AND e.id = s.environment_id \
             WHERE s.id = $1",
        )
        .bind(secret_id)
        .fetch_optional(&mut *c)
        .await?
        .ok_or_else(ApiError::not_found)?;
    // You can only give what you may use yourself; production and restricted secrets
    // only by the workspace owner or the project's admin (GP-2, PK-3).
    let facts = policy::SecretFacts {
        project_id,
        environment_id,
        secret_id,
        restricted,
        production,
    };
    if !policy::may_see(reach, &facts) {
        return Err(ApiError::not_found());
    }
    // An MCP server's credential is reached through the server's rules. Only a server moved from an old binding
    // still asks for a relay grant on its secret.
    let server_secret: Option<bool> =
        sql::query_scalar("SELECT require_secret_grant FROM mcp_servers WHERE secret_id = $1")
            .bind(secret_id)
            .fetch_optional(&mut *c)
            .await?;
    if server_secret == Some(false) {
        return Err(ApiError::conflict(
            "the secret is an MCP server's credential: give access on the server's rules",
        ));
    }
    let manages = policy::manages_production(caller, &reach.scope, project_id);
    if restricted && !manages {
        return Err(policy::grant_managers_only());
    }
    if production && policy::enabled(c, PolicyKey::ProtectProduction).await? && !manages {
        return Err(policy::production_managers_only());
    }
    if !policy::may_use(c, caller, reach, &facts, &mut Default::default()).await? {
        return Err(ApiError::forbidden());
    }
    Ok(())
}

/// Whether a grant to this agent that names no expiry ends after six months: an agent identity while
/// `agent_identity_grants_expire` is on (GP-7).
pub(crate) async fn agent_identity_expiry_applies(
    c: &mut PgConnection,
    agent_id: Uuid,
) -> Result<bool, ApiError> {
    Ok(policy::agent_person(c, agent_id).await?.is_none()
        && policy::enabled(c, PolicyKey::AgentIdentityGrantsExpire).await?)
}

/// A duplicate grant is a `409` that says so (the generic message speaks of names).
fn grant_conflict(e: sql::Error) -> ApiError {
    let unique = e
        .as_database_error()
        .is_some_and(|d| d.kind() == sqlx_core::error::ErrorKind::UniqueViolation);
    if unique {
        ApiError::new(
            Kind::Conflict,
            "the agent already holds a grant for this secret and mode",
        )
    } else {
        e.into()
    }
}

/// An agent's grants on keys of `visible` projects (`None`: all), by id: its own, and for a person's agent what its
/// person may use.
async fn grants_of(
    c: &mut PgConnection,
    source: Arc<dyn ProjectAccessSource>,
    org_id: Uuid,
    visible: Option<&[Uuid]>,
    agent_id: Uuid,
) -> Result<Vec<AgentGrant>, ApiError> {
    let ended = policy::ended_with_giver(
        c,
        &source,
        org_id,
        policy::Passed {
            agents: Some(&[agent_id]),
            keys: None,
        },
    )
    .await?;
    let rows = sql::query(concat!(
        "SELECT ",
        grant_cols!(),
        " FROM agent_grants g JOIN secrets s ON s.org_id = g.org_id AND s.id = g.secret_id \
         WHERE g.agent_id = $1 AND g.id <> ALL($3) AND g.secret_id IS NOT NULL \
         AND ($2::uuid[] IS NULL OR s.project_id = ANY($2)) ORDER BY g.id"
    ))
    .bind(agent_id)
    .bind(visible)
    .bind(ended)
    .fetch_all(&mut *c)
    .await?;
    let mut grants = all(&rows, grant_from_row)?;
    // A person's agent shows what its person may use now (DM-3): its own keys only while its person may
    // use them, and, when it follows its person, every other key its person may use.
    if let Some((reach, follows)) = policy::person_reach(c, source, org_id, agent_id).await? {
        let usable: std::collections::BTreeSet<Uuid> = reach.iter().copied().collect();
        grants.retain(|g| usable.contains(&g.secret_id));
        if follows {
            // As in `agent_reach`: one that came from a request takes nothing away when it ends.
            let over: Vec<Uuid> = sql::query_scalar(
                "SELECT id FROM agent_grants WHERE agent_id = $1 AND request_id IS NOT NULL AND expires_at <= now()",
            )
            .bind(agent_id)
            .fetch_all(&mut *c)
            .await?;
            let relayed: std::collections::BTreeSet<Uuid> = grants
                .iter()
                .filter(|g| g.mode == GrantMode::Relay && !over.contains(&g.id))
                .map(|g| g.secret_id)
                .collect();
            let more: Vec<Uuid> = reach.into_iter().filter(|s| !relayed.contains(s)).collect();
            let named: Vec<(Uuid, String)> = sql::query_as(
                "SELECT s.id, s.name FROM secrets s WHERE s.id = ANY($1) \
                 AND ($2::uuid[] IS NULL OR s.project_id = ANY($2))",
            )
            .bind(&more)
            .bind(visible)
            .fetch_all(&mut *c)
            .await?;
            let now = OffsetDateTime::now_utc();
            grants.extend(
                named
                    .into_iter()
                    .map(|(secret_id, secret_name)| AgentGrant {
                        id: policy::computed_grant_id(agent_id, secret_id),
                        agent_id,
                        secret_id,
                        secret_name,
                        mode: GrantMode::Relay,
                        scope: None,
                        expires_at: None,
                        created_at: now,
                        limits: None,
                    }),
            );
        }
        // And the keys this agent alone was given, whatever its person may use.
        let given = sql::query(
            "SELECT g.id, g.agent_id, g.secret_id, s.name AS secret_name, 'relay' AS mode, NULL::text AS scope, \
               g.expires_at, g.created_at, NULL::text AS limits \
             FROM access_grants g JOIN secrets s ON s.org_id = g.org_id AND s.id = g.secret_id \
             WHERE g.agent_id = $1 AND ($2::uuid[] IS NULL OR s.project_id = ANY($2)) ORDER BY g.id",
        )
        .bind(agent_id)
        .bind(visible)
        .fetch_all(&mut *c)
        .await?;
        grants.extend(all(&given, grant_from_row)?);
    }
    grants.sort_by_key(|g| g.id);
    Ok(grants)
}

/// The most agents one answer of [`list_all_grants`] looks at.
const GRANT_AGENTS: i64 = 50;
/// The most grants in one answer. A person's agent has one for every key its person may use, so one agent of a large
/// workspace can take several answers.
const GRANT_ROWS: usize = 2000;

/// Where an answer of [`list_all_grants`] ended: base64url of the agent and the last of its grants that was sent.
fn grant_cursor(agent: Uuid, grant: Uuid) -> String {
    URL_SAFE_NO_PAD.encode([agent.into_bytes(), grant.into_bytes()].concat())
}

fn read_grant_cursor(cursor: &str) -> Option<(Uuid, Uuid)> {
    let bytes: [u8; 32] = URL_SAFE_NO_PAD.decode(cursor).ok()?.try_into().ok()?;
    let (agent, grant) = bytes.split_at(16);
    Some((Uuid::from_slice(agent).ok()?, Uuid::from_slice(grant).ok()?))
}

#[utoipa::path(
    get,
    path = "/v1/agent-grants",
    operation_id = "list_all_agent_grants",
    tag = "agents",
    summary = "List the grants of every agent (including expired ones)",
    description = "What `GET /v1/agents/{agent_id}/grants` answers for each agent of the agents list, up to 2000 grants at a time. A page can hold few grants or none and still have a next one.",
    params(CursorParams),
    responses(
        (status = 200, description = "The grants of some agents", body = Paged<AgentGrant>),
        ListErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn list_all_grants(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiQuery(params): ApiQuery<CursorParams>,
) -> Result<Json<Paged<AgentGrant>>, ApiError> {
    let from = params
        .cursor
        .as_deref()
        .map(|c| read_grant_cursor(c).ok_or_else(|| ApiError::validation("`cursor` is not valid")))
        .transpose()?;
    let source = state.project_access();
    let access = state.access(org);
    let page = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let agents: Vec<Uuid> = sql::query_scalar(concat!(
                    "SELECT id FROM agents a WHERE ($1::uuid IS NULL OR id >= $1) AND NOT ",
                    agent_rights::agent_person_left!(),
                    " ORDER BY id LIMIT $2"
                ))
                .bind(from.map(|(agent, _)| agent))
                .bind(GRANT_AGENTS)
                .fetch_all(&mut *c)
                .await?;
                let visible =
                    agent_rights::visible_projects(c, &org, &access, Permission::AgentsView)
                        .await?;
                let mut items = Vec::new();
                for agent in &agents {
                    let mut grants =
                        grants_of(c, source.clone(), org.org_id, visible.as_deref(), *agent)
                            .await?;
                    if let Some((_, sent)) = from.filter(|(at, _)| at == agent) {
                        grants.retain(|g| g.id > sent);
                    }
                    items.append(&mut grants);
                    if items.len() > GRANT_ROWS {
                        items.truncate(GRANT_ROWS);
                        let next = items.last().map(|g| grant_cursor(g.agent_id, g.id));
                        return Ok(Paged { items, next });
                    }
                }
                // A full group of agents: there may be more after its last one, all of whose grants are here.
                let next = agents
                    .last()
                    .filter(|_| agents.len() as i64 == GRANT_AGENTS)
                    .map(|last| grant_cursor(*last, Uuid::max()));
                Ok::<_, ApiError>(Paged { items, next })
            })
        })
        .await?;
    Ok(Json(page))
}

#[utoipa::path(
    get,
    path = "/v1/agents/{agent_id}/grants",
    operation_id = "list_agent_grants",
    tag = "agents",
    summary = "List an agent's grants (including expired ones)",
    description = "Grants on one key. A person's agent reaches only what its person may use now: its own grants while its person may use their keys, and, when it follows its person, relay use of every other key its person may use. Those are computed when read, never copied, and each is named by the key's own id; revoking one gives the agent the rest as grants of its own.",
    params(("agent_id" = Uuid, Path, description = "Agent id"), PageParams),
    responses(
        (status = 200, description = "A page of grants", body = Paged<AgentGrant>),
        ListErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn list_grants(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(agent_id): ApiPath<Uuid>,
    ApiQuery(params): ApiQuery<PageParams>,
) -> Result<Json<Paged<AgentGrant>>, ApiError> {
    let page: Page = params.resolve()?;
    let source = state.project_access();
    let access = state.access(org);
    let rows = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                exists_or_404(
                    &mut *c,
                    sql::query_scalar("SELECT 1 FROM agents WHERE id = $1").bind(agent_id),
                )
                .await?;
                // Only grants on secrets of projects the caller may open.
                let visible =
                    agent_rights::visible_projects(c, &org, &access, Permission::AgentsView)
                        .await?;
                let grants = grants_of(c, source, org.org_id, visible.as_deref(), agent_id).await?;
                let fetch = usize::try_from(page.fetch()).unwrap_or(usize::MAX);
                Ok::<_, ApiError>(
                    grants
                        .into_iter()
                        .filter(|g| page.after.is_none_or(|after| g.id > after))
                        .take(fetch)
                        .collect::<Vec<_>>(),
                )
            })
        })
        .await?;
    Ok(Json(Paged::new(rows, page, |g| g.id)))
}

#[utoipa::path(
    delete,
    path = "/v1/agents/{agent_id}/grants/{grant_id}",
    operation_id = "delete_agent_grant",
    tag = "agents",
    summary = "Revoke a grant",
    description = "The gateway caches grants for at most 10 seconds; the revocation takes effect within that window.",
    params(("agent_id" = Uuid, Path, description = "Agent id"), ("grant_id" = Uuid, Path, description = "Grant id")),
    responses(
        (status = 204, description = "Revoked"),
        DeleteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn delete_grant(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath((agent_id, grant_id)): ApiPath<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    revoke_grant_as(&state, org, org.actor(), agent_id, grant_id).await
}

/// Revoke a grant, attributing the `grant.revoked` event to `actor` (the console passes the
/// signed-in person; the MCP tool passes the verified person). Allowed for a workspace manager,
/// the agent's own people, and anyone who could have given the grant (developer or admin on the
/// secret's project; production only for those who manage it). A grant on a secret the caller
/// may not see is a `404`.
pub async fn revoke_grant_as(
    state: &AppState,
    org: OrgBinding,
    actor: ls_audit::Actor,
    agent_id: Uuid,
    grant_id: Uuid,
) -> Result<StatusCode, ApiError> {
    let access = state.access(org);
    let source = state.project_access();
    let status = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let own: Option<(Uuid, String, bool)> = sql::query_as(
                    "SELECT secret_id, mode, request_id IS NOT NULL FROM agent_grants \
                     WHERE id = $1 AND agent_id = $2 AND secret_id IS NOT NULL",
                )
                .bind(grant_id)
                .bind(agent_id)
                .fetch_optional(&mut *c)
                .await?;
                // A key this agent alone was given, whatever its person may use: nothing of its other access changes.
                if own.is_none() {
                    let alone: Option<i32> = sql::query_scalar(
                        "SELECT 1 FROM access_grants WHERE id = $1 AND agent_id = $2",
                    )
                    .bind(grant_id)
                    .bind(agent_id)
                    .fetch_optional(&mut *c)
                    .await?;
                    if alone.is_some() {
                        super::access_grants::remove_as(c, &org, &access, actor, grant_id).await?;
                        return Ok(StatusCode::NO_CONTENT);
                    }
                }
                // Not a grant of its own: a key a user's agent that follows its person gets from that person (DM-3).
                let secret_id = match &own {
                    Some((s, _, _)) => *s,
                    None => policy::person_reach(c, source.clone(), org.org_id, agent_id)
                        .await?
                        .filter(|(_, follows)| *follows)
                        .and_then(|(reach, _)| {
                            reach
                                .into_iter()
                                .find(|s| policy::computed_grant_id(agent_id, *s) == grant_id)
                        })
                        // Not a key that follows the person either.
                        .ok_or_else(ApiError::not_found)?,
                };
                if !org.has(Permission::AgentsStop) {
                    let could = agent_rights::could_give(c, &access, secret_id)
                        .await?
                        .ok_or_else(ApiError::not_found)?;
                    let own = agent_rights::agent_people(c, agent_id)
                        .await?
                        .is_some_and(|p| agent_rights::owns(&org, &p));
                    if !could && !own {
                        return Err(org.refused(Permission::AgentsStop, ApiError::forbidden()));
                    }
                }
                let status = if let Some((_, mode, asked)) = &own {
                    let n = sql::query("DELETE FROM agent_grants WHERE id = $1 AND agent_id = $2")
                        .bind(grant_id)
                        .bind(agent_id)
                        .execute(&mut *c)
                        .await?
                        .rows_affected();
                    let status = deleted_or_404(n)?;
                    // A person's agent that loses one grant keeps the ones it has from now on, instead of following
                    // its person (and getting this one back): every other key its person may use becomes its own. One
                    // that came from a request only added to that, so it goes alone.
                    if !asked {
                        policy::narrow_to_own_grants(
                            c,
                            source,
                            org.org_id,
                            agent_id,
                            (mode == "relay").then_some(secret_id),
                        )
                        .await?;
                        sql::query(
                            "UPDATE agent_profiles SET follows_person = false WHERE agent_id = $1",
                        )
                        .bind(agent_id)
                        .execute(&mut *c)
                        .await?;
                    }
                    status
                } else {
                    // It keeps every other key its person may use, as grants of its own from now on.
                    policy::narrow_to_own_grants(c, source, org.org_id, agent_id, Some(secret_id))
                        .await?;
                    StatusCode::NO_CONTENT
                };
                audit::append(
                    c,
                    org.org_id,
                    &audit::grant_revoked(actor, grant_id, agent_id),
                )
                .await?;
                Ok::<_, ApiError>(status)
            })
        })
        .await?;
    tracing::info!(agent_id = %agent_id, grant_id = %grant_id, "agent grant revoked");
    Ok(status)
}

/// Limits to set; `null` takes them off.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SetLimits {
    #[schema(value_type = Option<Limits>)]
    pub limits: Option<Limits>,
}

/// The document as stored, after the rules every document keeps.
pub(super) fn limits_json(limits: Option<&Limits>) -> Result<Option<String>, ApiError> {
    match limits {
        None => Ok(None),
        Some(l) => {
            l.validate().map_err(ApiError::validation)?;
            serde_json::to_string(l)
                .map(Some)
                .map_err(|_| ApiError::validation("invalid `limits`"))
        }
    }
}

#[utoipa::path(
    put,
    path = "/v1/agents/{agent_id}/limits",
    operation_id = "set_agent_limits",
    tag = "agents",
    summary = "Limit what an agent can do",
    description = "Rules on every call the agent relays, whatever grant it uses (its person's access included): by method, upstream host and path, each allows (optionally at most so many calls a second, minute or hour), waits for a person's approval or denies. The first matching rule decides; once there is a rule, a call that matches none is denied. The rules speak of HTTP calls: a version 2 document also says what holds for Git (`approve_delete` asks before a push that removes a branch or tag, or may drop commits), databases, cloud credentials and MCP servers, and a version 1 document with rules refuses these. `null` takes the limits off. Workspace owners and admins, and the agent's own users; limits an owner or admin set can be changed or taken off only by an owner or admin (`403`). The gateway applies a change within its grant cache (10 seconds); a rate is counted by each gateway on its own.",
    params(("agent_id" = Uuid, Path, description = "Agent id")),
    request_body = SetLimits,
    responses(
        (status = 200, description = "The agent with its limits", body = Agent),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn set_agent_limits(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(agent_id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<SetLimits>,
) -> Result<Json<Agent>, ApiError> {
    let stored = limits_json(input.limits.as_ref())?;
    let limits = input.limits;
    let rules = limits.as_ref().map(|l| l.rules.len());
    let agent = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let people = agent_rights::agent_people(c, agent_id)
                    .await?
                    .ok_or_else(ApiError::not_found)?;
                let by_admin: bool =
                    sql::query_scalar("SELECT limits_by_admin FROM agents WHERE id = $1 FOR UPDATE")
                        .bind(agent_id)
                        .fetch_optional(&mut *c)
                        .await?
                        .ok_or_else(ApiError::not_found)?;
                let admin = agent_rights::may_limit(&org, &people, by_admin)?;
                let row = sql::query(concat!(
                    "UPDATE agents SET limits = $2::text::jsonb, limits_by_admin = $3, updated_at = now() \
                     WHERE id = $1 RETURNING ",
                    agent_cols!()
                ))
                .bind(agent_id)
                .bind(stored)
                .bind(admin && rules.is_some())
                .fetch_optional(&mut *c)
                .await?
                .ok_or_else(ApiError::not_found)?;
                if admin && rules.is_some() {
                    super::agent_approvals::end_own_passes(c, agent_id, &people, org.user).await?;
                }
                let agent = agent_from_row(&row)?;
                audit::append(c, org.org_id, &audit::agent_limited(org.actor(), agent_id, limits.as_ref()))
                    .await?;
                Ok::<_, ApiError>(agent)
            })
        })
        .await?;
    tracing::info!(agent_id = %agent_id, rules = rules.unwrap_or(0), "agent limits set");
    Ok(Json(agent))
}

/// What a grant's limits answer: its id and the limits now on it.
#[derive(Debug, Serialize, ToSchema)]
pub struct GrantLimits {
    pub grant_id: Uuid,
    pub agent_id: Uuid,
    #[schema(value_type = Option<Limits>, required = true)]
    pub limits: Option<Limits>,
}

#[utoipa::path(
    put,
    path = "/v1/agents/{agent_id}/grants/{grant_id}/limits",
    operation_id = "set_agent_grant_limits",
    tag = "agents",
    summary = "Limit what an agent can do with one grant",
    description = "The same rules as an agent's limits, on one grant: a key, or a whole environment or project. Both the agent's and the grant's limits must allow a call. Limits an owner or admin set on a whole environment or project also hold for a key in it that the agent has a grant of its own on, unless an owner or admin set limits on that grant too. A key an agent gets from its person is no grant of its own: limit the agent instead (`404`). Workspace owners and admins, and the agent's own users; limits an owner or admin set can be changed or taken off only by an owner or admin (`403`).",
    params(("agent_id" = Uuid, Path, description = "Agent id"), ("grant_id" = Uuid, Path, description = "Grant id")),
    request_body = SetLimits,
    responses(
        (status = 200, description = "The grant's limits", body = GrantLimits),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn set_grant_limits(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath((agent_id, grant_id)): ApiPath<(Uuid, Uuid)>,
    ApiJson(input): ApiJson<SetLimits>,
) -> Result<Json<GrantLimits>, ApiError> {
    let stored = limits_json(input.limits.as_ref())?;
    let limits = input.limits;
    let rules = limits.as_ref().map(|l| l.rules.len());
    let limits = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let people = agent_rights::agent_people(c, agent_id)
                    .await?
                    .ok_or_else(ApiError::not_found)?;
                let by_admin: bool = sql::query_scalar(
                    "SELECT limits_by_admin FROM agent_grants WHERE id = $1 AND agent_id = $2 FOR UPDATE",
                )
                .bind(grant_id)
                .bind(agent_id)
                .fetch_optional(&mut *c)
                .await?
                .ok_or_else(ApiError::not_found)?;
                let admin = agent_rights::may_limit(&org, &people, by_admin)?;
                sql::query(
                    "UPDATE agent_grants SET limits = $3::text::jsonb, limits_by_admin = $4 \
                     WHERE id = $1 AND agent_id = $2",
                )
                .bind(grant_id)
                .bind(agent_id)
                .bind(stored)
                .bind(admin && rules.is_some())
                .execute(&mut *c)
                .await?;
                if admin && rules.is_some() {
                    super::agent_approvals::end_own_passes(c, agent_id, &people, org.user).await?;
                }
                audit::append(
                    c,
                    org.org_id,
                    &audit::grant_limited(org.actor(), grant_id, agent_id, limits.as_ref()),
                )
                .await?;
                Ok::<_, ApiError>(limits)
            })
        })
        .await?;
    tracing::info!(agent_id = %agent_id, grant_id = %grant_id, rules = rules.unwrap_or(0), "grant limits set");
    Ok(Json(GrantLimits {
        grant_id,
        agent_id,
        limits,
    }))
}

#[utoipa::path(
    post,
    path = "/v1/agent-tokens",
    operation_id = "create_agent_token",
    tag = "agents",
    summary = "Exchange an enrollment secret for a short-lived agent token",
    description = "Returns a JWT signed with ML-DSA-44 + Ed25519 (`ML-DSA-44-Ed25519`, post-quantum) valid for 15 minutes with audience `gateway`, verifiable with the keys at `/.well-known/jwks.json`. Any invalid, unknown or replaced enrollment secret is the same `401`.",
    request_body = AgentTokenRequest,
    responses(
        (status = 200, description = "A token", body = AgentToken,
            headers(("Cache-Control" = String, description = "`no-store`"))),
        TokenErrors,
    ),
)]
pub async fn mint_token(
    State(state): State<AppState>,
    from: crate::caller::Caller,
    SecretJson(input): SecretJson<AgentTokenRequest>,
) -> Result<Response, ApiError> {
    let span = tracing::info_span!(
        "mint_token",
        agent_id = tracing::field::Empty,
        org_id = tracing::field::Empty,
        outcome = tracing::field::Empty,
    );
    let minted = mint(&state, input, from.ip)
        .instrument(span.clone())
        .await
        .inspect_err(|outcome| {
            span.record("outcome", outcome.as_str());
            tracing::info!(parent: &span, outcome = outcome.as_str(), "agent token refused");
        })
        .map_err(Outcome::into_error)?;
    span.record("outcome", "ok");
    tracing::info!(parent: &span, aud = AUDIENCE, "agent token minted");
    Ok(no_store(
        Json(AgentToken {
            access_token: minted.token,
            token_type: "Bearer",
            expires_in: minted.ttl.as_secs(),
            expires_at: minted.expires_at,
        })
        .into_response(),
    ))
}

/// Why a token request was refused. Recorded on the span (never returned in the body): every
/// credential failure is the same `401`.
#[derive(Clone, Copy)]
pub(super) enum Outcome {
    NoSigningKey,
    Malformed,
    UnknownAgent,
    WrongSecret,
    /// A workspace hold stops agents ([`crate::holds`]).
    Held,
    /// The person who connected the agent is no longer a member of the workspace: their agents end with them.
    PersonLeft,
    /// The account of the person who connected the agent is suspended. Its secret stays good for once that is lifted.
    AccountSuspended,
    /// The MCP client's sign-in reached the workspace's sign-in length ([`super::agent_sign_in`]).
    SignInEnded,
    /// The agent passed its absolute end (`agents.expires_at`): nothing renews it.
    Expired,
    /// The caller's address is outside the credential's IP allow-list (`agent_credentials.allowed_cidrs`).
    AddressNotAllowed,
    /// The secret is right, but not for the OAuth client that presented it.
    WrongClient,
    Database(Kind),
    Internal,
}

impl Outcome {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Outcome::NoSigningKey => "no_signing_key",
            Outcome::Malformed => "malformed",
            Outcome::UnknownAgent => "unknown_agent",
            Outcome::WrongSecret => "wrong_secret",
            Outcome::Held => "workspace_held",
            Outcome::PersonLeft => "person_not_member",
            Outcome::AccountSuspended => "account_suspended",
            Outcome::SignInEnded => "sign_in_ended",
            Outcome::Expired => "agent_expired",
            Outcome::AddressNotAllowed => "address_not_allowed",
            Outcome::WrongClient => "wrong_client",
            Outcome::Database(_) => "database_error",
            Outcome::Internal => "internal_error",
        }
    }

    /// The secret itself was refused (malformed, unknown agent or replaced), not a failure of
    /// this service.
    pub(super) fn refused(self) -> bool {
        matches!(
            self,
            Outcome::Malformed
                | Outcome::UnknownAgent
                | Outcome::WrongSecret
                | Outcome::PersonLeft
                | Outcome::SignInEnded
                | Outcome::Expired
                | Outcome::AddressNotAllowed
                | Outcome::WrongClient
        )
    }

    pub(super) fn into_error(self) -> ApiError {
        match self {
            Outcome::NoSigningKey => {
                ApiError::new(Kind::Unavailable, "agent token signing is not configured")
            }
            Outcome::Malformed
            | Outcome::UnknownAgent
            | Outcome::WrongSecret
            | Outcome::PersonLeft
            | Outcome::SignInEnded
            | Outcome::Expired
            | Outcome::AddressNotAllowed
            | Outcome::WrongClient => ApiError::unauthenticated(),
            Outcome::Held => held_error(),
            Outcome::AccountSuspended => ApiError::account_suspended(),
            Outcome::Database(kind) => ApiError::bare(kind),
            Outcome::Internal => ApiError::bare(Kind::Internal),
        }
    }
}

/// Look the agent up in the org its secret names, verify the secret against the stored hash
/// (an unknown agent costs the same Argon2id work), then sign.
async fn mint(
    state: &AppState,
    input: AgentTokenRequest,
    ip: Option<String>,
) -> Result<MintedToken, Outcome> {
    mint_for(state, input.enrollment_secret, None, ip).await
}

/// `423 workspace-held` for a token refused because a workspace hold stops agents.
pub(super) fn held_error() -> ApiError {
    ApiError::new(
        Kind::WorkspaceHeld,
        "Agents are paused in this workspace, so they cannot sign in until it is resumed.",
    )
}

/// [`mint`] for an enrollment secret presented any other way (the OAuth refresh and client credentials grants).
///
/// `client` is the OAuth client the secret came with: it must be the public id of the secret's own agent, and the
/// secret one an owner made for it, not the refresh token of a user's sign-in.
///
/// `ip` is the caller's address as [`crate::caller::Caller`] resolves it, checked against the credential's IP
/// allow-list when it has one (no address: refused).
pub(super) async fn mint_for(
    state: &AppState,
    secret: crate::enrollment::EnrollmentInput,
    client: Option<String>,
    ip: Option<String>,
) -> Result<MintedToken, Outcome> {
    let signer = state.agent_signer().ok_or(Outcome::NoSigningKey)?;
    let presented = secret.parse().ok_or(Outcome::Malformed)?;
    drop(secret);
    let (org_id, agent_id) = (presented.org_id, presented.agent_id);
    let span = tracing::Span::current();
    span.record("agent_id", tracing::field::display(agent_id));
    span.record("org_id", tracing::field::display(org_id));

    // The agent's live enrollment secret or sign-in (agent data model v2, `agent_credentials`).
    // Ended: past its end, or an MCP client's sign-in idle past the workspace's limit (`orgs.agent_idle_days`).
    let row: Option<(String, bool, bool, Uuid, bool, bool)> = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                sql::query_as(
                    "SELECT cr.secret_hash, \
                       coalesce(cr.expires_at <= now(), false) \
                         OR (cr.kind = 'oauth' AND o.agent_idle_days IS NOT NULL \
                             AND coalesce(cr.last_used_at, cr.created_at) \
                                 < now() - make_interval(days => o.agent_idle_days)), \
                       coalesce(a.expires_at <= now(), false), cr.id, \
                       coalesce(cardinality(cr.allowed_cidrs), 0) = 0 \
                         OR coalesce($2::text::inet <<= ANY (cr.allowed_cidrs), false), \
                       $3::text IS NULL OR (a.public_id = $3 AND cr.kind = 'secret') \
                     FROM agent_credentials cr JOIN agents a ON a.id = cr.agent_id JOIN orgs o ON o.id = cr.org_id \
                     WHERE cr.agent_id = $1 AND cr.kind IN ('secret', 'oauth') AND cr.revoked_at IS NULL",
                )
                .bind(agent_id)
                .bind(ip)
                .bind(client)
                .fetch_optional(c)
                .await
            })
        })
        .await
        .map_err(|e| Outcome::Database(ApiError::from(e).kind))?;
    let ended = row.as_ref().is_some_and(|(_, ended, _, _, _, _)| *ended);
    let expired = row
        .as_ref()
        .is_some_and(|(_, _, expired, _, _, _)| *expired);
    let address_ok = row.as_ref().is_none_or(|(_, _, _, _, ok, _)| *ok);
    let client_ok = row.as_ref().is_none_or(|(_, _, _, _, _, ok)| *ok);
    let credential = row.as_ref().map(|(_, _, _, id, _, _)| *id);
    let hash = row.map(|(hash, _, _, _, _, _)| hash);
    let found = hash.is_some();
    let verified = tokio::task::spawn_blocking(move || match hash {
        Some(phc) => presented.verify(&phc),
        None => {
            presented.verify_against_dummy();
            false
        }
    })
    .await
    .map_err(|_| Outcome::Internal)?;
    if verified && !client_ok {
        return Err(Outcome::WrongClient);
    }
    if verified && expired {
        // Checked only once the secret is proven, like the sign-in length below.
        return Err(Outcome::Expired);
    }
    if verified && ended {
        // Checked only once the secret is proven, so a guess learns nothing about the agent.
        return Err(Outcome::SignInEnded);
    }
    if verified && !address_ok {
        return Err(Outcome::AddressNotAllowed);
    }
    if verified {
        // No token for an agent of a workspace whose holds stop agents.
        let holds = state
            .hold_gate()
            .holds(state, org_id)
            .await
            .map_err(|e| Outcome::Database(e.kind))?;
        if holds.stopping(crate::holds::stop::AGENTS).is_some() {
            return Err(Outcome::Held);
        }
        // A person's agent works only while that person is a member: removing someone (or their
        // directory deactivating them) ends their agents too, whatever grants they still hold.
        let (left, suspended) = state
            .db()
            .with_org(org_id, move |c| {
                Box::pin(async move {
                    let left = crate::agent_rights::person_left(&mut *c, agent_id).await?;
                    let suspended = crate::account_suspension::of_agent(c, agent_id).await?;
                    Ok::<_, sql::Error>((left, suspended))
                })
            })
            .await
            .map_err(|e| Outcome::Database(ApiError::from(e).kind))?;
        if left {
            return Err(Outcome::PersonLeft);
        }
        if suspended {
            return Err(Outcome::AccountSuspended);
        }
        // The credential's last use, at most once a minute.
        if let Some(credential) = credential {
            state
                .db()
                .with_org(org_id, move |c| {
                    Box::pin(async move {
                        sql::query(
                            "UPDATE agent_credentials SET last_used_at = now() WHERE id = $1 \
                               AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute')",
                        )
                        .bind(credential)
                        .execute(c)
                        .await
                    })
                })
                .await
                .map_err(|e| Outcome::Database(ApiError::from(e).kind))?;
        }
    }
    match (found, verified) {
        (_, true) => signer
            .mint(agent_id, org_id, OffsetDateTime::now_utc())
            .map_err(|_| Outcome::Internal),
        (true, false) => Err(Outcome::WrongSecret),
        (false, false) => Err(Outcome::UnknownAgent),
    }
}

#[utoipa::path(
    get,
    path = "/.well-known/jwks.json",
    operation_id = "get_jwks",
    tag = "agents",
    summary = "Public keys that verify agent tokens (JWKS)",
    description = "Ed25519 public keys (RFC 8037). Verifiers select a key by the token's `kid`. Empty when token signing is not configured.",
    responses(
        (status = 200, description = "The JWK set", body = JwkSet,
            headers(("Cache-Control" = String, description = "`public, max-age=60`"))),
    ),
)]
pub async fn jwks(State(state): State<AppState>) -> Response {
    jwk_set(&state)
}

/// The agent-token keys, cacheable for a minute.
pub(super) fn jwk_set(state: &AppState) -> Response {
    let keys = state
        .agent_signer()
        .map(AgentTokenSigner::jwks)
        .unwrap_or_default();
    let mut response = Json(JwkSet { keys }).into_response();
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=60"),
    );
    response
}
