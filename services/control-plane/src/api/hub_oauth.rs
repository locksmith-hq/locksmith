//! Authorizing an app on the hub MCP (change m2-hub-authorize).
//!
//! The app signs in through the same OAuth server as the gateway's agents (`/v1/oauth`). When its authorize request
//! names the hub MCP as its `resource`, the console shows the Authorize page instead of the agent Connect page:
//!
//! - `GET /v1/oauth/consent` is what the page shows: the areas the person's role can grant, the projects and
//!   environments they can open, what the app asked for (its `scope`) and what it already has.
//! - `POST /v1/oauth/hub/authorize` is the person's Authorize: it creates the connection, or widens or changes the
//!   one the app already has (an app asks again, step-up, to add a project or a level), and returns where to send the
//!   person with a one-time code.
//! - The token endpoint (`oauth::token`) hands `lshc_` codes and `lshr_` refresh tokens to [`exchange`] and
//!   [`refresh`].
//! - `GET /v1/mcp/connections`, `PATCH /v1/mcp/connections/{id}` and `POST /v1/mcp/connections/{id}/revoke` list,
//!   change and remove connections. A person changes their own freely within their role; an owner or admin can
//!   narrow or remove anyone's, never widen it (only the person acts in their own name).
//!
//! Every authorization lasts [`connections::LASTS_DAYS`] days from that Authorize; Locksmith sets it, the person
//! does not choose it. Nothing here logs or returns a code or token except in the token response itself.

use std::collections::{BTreeMap, HashMap};

use axum::Json;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use ls_audit::{Actor, kind};
use ls_mcp_server::access::{Area, Level, Role};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::agents::no_store;
use super::extract::{ApiJson, ApiPath, ApiQuery};
use super::responses::{ListErrors, ReadErrors, WriteErrors};
use crate::app::AppState;
use crate::audit;
use crate::auth::OrgBinding;
use crate::authz::Permission;
use crate::db::sql::{self, PgConnection, Row};
use crate::hub_connections::{self as connections, Place, Rotation};
use crate::oauth_clients::{self as clients, sha256_hex};
use crate::problem::{ApiError, Kind, Problem};

mod manage;

pub use manage::*;

/// The most places one authorization may name.
const MAX_PLACES: usize = 500;
/// The most projects the Authorize page lists.
const MAX_PROJECTS: i64 = 500;
const MAX_SCOPE: usize = 16 * 1024;

/// `404` unless `resource` is this hub's MCP URL (RFC 8707): an app signing in to the gateway's MCP gets the agent
/// Connect page instead, and the console asks here to tell the two apart.
fn require_hub(state: &AppState, resource: &str) -> Result<(), ApiError> {
    let hub = state.mcp().map(|m| m.resource().trim_end_matches('/'));
    if hub.is_some_and(|h| h == resource.trim_end_matches('/')) {
        Ok(())
    } else {
        Err(ApiError::not_found())
    }
}

/// The person's role as the access model knows it (`None`: no role in the workspace).
fn role_of(org: &OrgBinding) -> Option<Role> {
    org.role.map(crate::hub_step_up::role_of)
}

fn role_name(role: Role) -> &'static str {
    match role {
        Role::Owner => "owner",
        Role::Admin => "admin",
        Role::Member => "member",
    }
}

/// Levels from the API's `{"<area>": "<level>"}`, each within what `role` can grant. `none` is left out.
fn parse_levels(
    input: &BTreeMap<String, String>,
    role: Role,
) -> Result<BTreeMap<Area, Level>, ApiError> {
    let mut levels = BTreeMap::new();
    for (area, level) in input {
        let area =
            Area::parse(area).ok_or_else(|| ApiError::validation("unknown area in `levels`"))?;
        let level =
            Level::parse(level).ok_or_else(|| ApiError::validation("unknown level in `levels`"))?;
        if !area.levels_for(role).contains(&level) {
            return Err(ApiError::validation(
                "`levels` asks for more than your role can authorize",
            ));
        }
        if level != Level::None {
            levels.insert(area, level);
        }
    }
    Ok(levels)
}

fn levels_out(levels: &BTreeMap<Area, Level>) -> BTreeMap<String, String> {
    levels
        .iter()
        .map(|(a, l)| (a.as_str().to_owned(), l.as_str().to_owned()))
        .collect()
}

/// Whether `new` gives nothing `old` did not: every level within the old one, every place an old place.
fn narrows(
    old: &connections::HubConnection,
    levels: &BTreeMap<Area, Level>,
    places: &[Place],
) -> bool {
    levels.iter().all(|(a, l)| l.within(old.level(*a)))
        && places.iter().all(|p| old.places.contains(p))
}

/// The places, deduplicated, each an environment of its project that the person can open. `404` for one they
/// cannot (the same answer as an unknown one).
async fn check_places(
    c: &mut PgConnection,
    state: &AppState,
    org: OrgBinding,
    places: &[Place],
) -> Result<Vec<Place>, ApiError> {
    if places.is_empty() {
        return Err(ApiError::validation("choose at least one environment"));
    }
    if places.len() > MAX_PLACES {
        return Err(ApiError::validation("too many environments"));
    }
    let mut out: Vec<Place> = places.to_vec();
    out.sort();
    out.dedup();
    let reach = state.access(org).reach(c).await?;
    for p in &out {
        reach.require_open(p.project_id)?;
        let found: Option<Uuid> =
            sql::query_scalar("SELECT id FROM environments WHERE id = $1 AND project_id = $2")
                .bind(p.environment_id)
                .bind(p.project_id)
                .fetch_optional(&mut *c)
                .await?;
        if found.is_none() {
            return Err(ApiError::not_found());
        }
    }
    Ok(out)
}

/// What an app asked for in its `scope`: `<area>:<level>`, `environment:<id>` and `project:<id>` (a whole project:
/// every environment of it). Unknown words are ignored, as OAuth allows.
#[derive(Debug, Default, Serialize, ToSchema)]
pub struct Requested {
    /// Area to level, as asked.
    pub levels: BTreeMap<String, String>,
    pub environment_ids: Vec<Uuid>,
    pub project_ids: Vec<Uuid>,
}

fn parse_scope(scope: &str) -> Requested {
    let mut r = Requested::default();
    for word in scope.split_ascii_whitespace().take(MAX_PLACES * 2) {
        let Some((head, tail)) = word.split_once(':') else {
            continue;
        };
        match head {
            "environment" => {
                if let Ok(id) = Uuid::try_parse(tail) {
                    r.environment_ids.push(id);
                }
            }
            "project" => {
                if let Ok(id) = Uuid::try_parse(tail) {
                    r.project_ids.push(id);
                }
            }
            area => {
                if let (Some(a), Some(l)) = (Area::parse(area), Level::parse(tail)) {
                    r.levels
                        .insert(a.as_str().to_owned(), l.as_str().to_owned());
                }
            }
        }
    }
    r
}

/// The active connection the person already gave this app, if any.
async fn existing(
    c: &mut PgConnection,
    user_id: Uuid,
    client_id: &str,
) -> Result<Option<connections::HubConnection>, ApiError> {
    let id: Option<Uuid> = sql::query_scalar(
        "SELECT id FROM hub_connections WHERE user_id = $1 AND client_id = $2 \
           AND revoked_at IS NULL AND expires_at > now() ORDER BY authorized_at DESC LIMIT 1",
    )
    .bind(user_id)
    .bind(client_id)
    .fetch_optional(&mut *c)
    .await?;
    match id {
        Some(id) => Ok(connections::load(c, id).await?.map(|(conn, _)| conn)),
        None => Ok(None),
    }
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ConsentQuery {
    /// The app's client id (from registration).
    pub client_id: String,
    /// The app's `resource` (RFC 8707): the hub MCP's URL. Another resource is a `404`.
    pub resource: String,
    /// The app's `scope`, as it sent it.
    #[serde(default)]
    pub scope: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ConsentArea {
    /// `projects`, `secrets`, `agent_access`, `agent_setup`, `users` or `audit_log`.
    pub area: &'static str,
    pub title: &'static str,
    pub summary: &'static str,
    /// Whether the area deserves a second look (shown with a caution).
    pub sensitive: bool,
    /// The levels the person's role can authorize, `none` first.
    pub levels: Vec<&'static str>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ConsentEnvironment {
    pub id: Uuid,
    pub name: String,
    pub production: bool,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ConsentProject {
    pub id: Uuid,
    pub name: String,
    pub environments: Vec<ConsentEnvironment>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ConsentCurrent {
    pub connection_id: Uuid,
    pub levels: BTreeMap<String, String>,
    pub places: Vec<Place>,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub expires_at: OffsetDateTime,
}

/// What the Authorize page shows.
#[derive(Debug, Serialize, ToSchema)]
pub struct Consent {
    /// `owner`, `admin` or `member`.
    pub role: &'static str,
    /// Only the areas the role can authorize something in.
    pub areas: Vec<ConsentArea>,
    /// The projects the person can open, with their environments.
    pub projects: Vec<ConsentProject>,
    /// What the app asked for.
    pub requested: Requested,
    /// What the person already authorized this app to do; absent the first time.
    pub current: Option<ConsentCurrent>,
}

/// The Authorize page's data.
#[utoipa::path(
    get,
    path = "/v1/oauth/consent",
    operation_id = "get_hub_consent",
    tag = "oauth",
    summary = "What the Authorize page shows for an app signing in to the hub MCP",
    params(ConsentQuery),
    responses(
        (status = 200, description = "The page's data", body = Consent),
        (status = 400, description = "Invalid request", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "Not the hub MCP's resource, or not configured", body = Problem, content_type = "application/problem+json"),
        ListErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn consent(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiQuery(q): ApiQuery<ConsentQuery>,
) -> Result<Json<Consent>, ApiError> {
    require_hub(&state, &q.resource)?;
    clients::decode(&q.client_id).ok_or_else(|| ApiError::validation("unknown client"))?;
    let role = role_of(&org).ok_or_else(ApiError::forbidden)?;
    let me = org.user.ok_or_else(ApiError::forbidden)?;
    let scope = q.scope.as_deref().unwrap_or_default();
    if scope.len() > MAX_SCOPE {
        return Err(ApiError::validation("scope is too long"));
    }
    let requested = parse_scope(scope);
    let access = state.access(org);
    let client_id = q.client_id;
    let (projects, current, limits) = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let visible = access.reach(c).await?.visible();
                let rows = sql::query(
                    "SELECT p.id AS project_id, p.name AS project_name, e.id AS environment_id, \
                            e.name AS environment_name, e.production \
                     FROM (SELECT id, name FROM projects WHERE ($1::uuid[] IS NULL OR id = ANY($1)) \
                           ORDER BY name, id LIMIT $2) p \
                     LEFT JOIN environments e ON e.project_id = p.id \
                     ORDER BY p.name, p.id, e.production, e.name",
                )
                .bind(visible)
                .bind(MAX_PROJECTS)
                .fetch_all(&mut *c)
                .await?;
                let mut projects: Vec<ConsentProject> = Vec::new();
                for r in &rows {
                    let id: Uuid = r.try_get("project_id")?;
                    if projects.last().is_none_or(|p| p.id != id) {
                        projects.push(ConsentProject {
                            id,
                            name: r.try_get("project_name")?,
                            environments: Vec::new(),
                        });
                    }
                    if let Some(env) = r.try_get::<Option<Uuid>, _>("environment_id")? {
                        let project = projects.last_mut().expect("pushed above");
                        project.environments.push(ConsentEnvironment {
                            id: env,
                            name: r.try_get("environment_name")?,
                            production: r.try_get("production")?,
                        });
                    }
                }
                let current = existing(c, me, &client_id).await?.map(|conn| ConsentCurrent {
                    connection_id: conn.id,
                    levels: levels_out(&conn.levels),
                    places: conn.places,
                    expires_at: conn.expires_at,
                });
                let limits = crate::hub_limits::load(c).await?;
                Ok::<_, ApiError>((projects, current, limits))
            })
        })
        .await?;
    let areas = Area::ALL
        .iter()
        .filter_map(|a| {
            // What the role can authorize, within the workspace's limit.
            let levels = limits.levels_for(*a, role);
            (levels.len() > 1).then(|| ConsentArea {
                area: a.as_str(),
                title: a.title(),
                summary: a.summary(),
                sensitive: a.sensitive(),
                levels: levels.iter().map(|l| l.as_str()).collect(),
            })
        })
        .collect();
    Ok(Json(Consent {
        role: role_name(role),
        areas,
        projects,
        requested,
        current,
    }))
}

/// The person's Authorize on the Authorize page.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct HubAuthorizeRequest {
    #[schema(max_length = 4096)]
    pub client_id: String,
    #[schema(max_length = 2048)]
    pub redirect_uri: String,
    /// The hub MCP's URL, as the app sent it (RFC 8707).
    #[schema(max_length = 2048)]
    pub resource: String,
    #[schema(max_length = 128)]
    pub code_challenge: String,
    /// Only `S256`.
    #[serde(default)]
    pub code_challenge_method: Option<String>,
    #[serde(default)]
    #[schema(max_length = 1024)]
    pub state: Option<String>,
    /// Area to level (`none`, `view`, `change_only` or `change`), each within what the person's role can authorize.
    pub levels: BTreeMap<String, String>,
    /// The environments the app may work in.
    pub places: Vec<Place>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct HubAuthorizeResult {
    /// Where to send the person: the app's redirect URI with the code, the state and the issuer (RFC 9207).
    pub redirect_to: String,
    pub connection_id: Uuid,
}

/// Authorize an app on the hub MCP: creates the connection, or changes the one the app already has to exactly what
/// the person chose now, and starts its 60 days again.
#[utoipa::path(
    post,
    path = "/v1/oauth/hub/authorize",
    operation_id = "authorize_hub_connection",
    tag = "oauth",
    summary = "Authorize an app on the hub MCP: makes or updates its connection and a one-time code",
    request_body = HubAuthorizeRequest,
    responses(
        (status = 200, description = "Authorized", body = HubAuthorizeResult,
            headers(("Cache-Control" = String, description = "`no-store`"))),
        (status = 400, description = "Invalid request", body = Problem, content_type = "application/problem+json"),
        (status = 401, description = "Missing or invalid org binding", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "No role in the workspace", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "Not configured, or a place the person cannot open", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "Service unavailable", body = Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn authorize(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiJson(input): ApiJson<HubAuthorizeRequest>,
) -> Result<Response, ApiError> {
    let issuer = state
        .agent_oauth()
        .ok_or_else(ApiError::not_found)?
        .issuer
        .clone();
    require_hub(&state, &input.resource)?;
    let role = role_of(&org).ok_or_else(ApiError::forbidden)?;
    let me = org.user.ok_or_else(ApiError::forbidden)?;
    let (client, redirect) = clients::check_request(&clients::SignInRequest {
        client_id: &input.client_id,
        redirect_uri: &input.redirect_uri,
        code_challenge: &input.code_challenge,
        code_challenge_method: input.code_challenge_method.as_deref(),
        state: input.state.as_deref(),
    })?;
    let levels = parse_levels(&input.levels, role)?;
    if levels.is_empty() {
        return Err(ApiError::validation("choose what the app may do"));
    }
    let org_id = org.org_id;
    let (code, code_hash) = connections::mint(connections::CODE_PREFIX, org_id)
        .ok_or_else(|| ApiError::bare(Kind::Internal))?;
    let state_param = input.state.clone();
    let st = state.clone();
    let connection_id = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let places = check_places(c, &st, org, &input.places).await?;
                // Nothing above the workspace's limits (an owner or admin sets them).
                let limits = crate::hub_limits::load(c).await?;
                if levels.iter().any(|(a, l)| !l.within(limits.cap(*a, false))) {
                    return Err(ApiError::validation(
                        "`levels` asks for more than this workspace lets apps have",
                    ));
                }
                let levels_json = connections::levels_json(&levels).to_string();
                let (id, fresh) = match existing(c, me, &input.client_id).await? {
                    Some(conn) => {
                        sql::query(
                            "UPDATE hub_connections SET levels = $2::jsonb, client_name = $3, \
                               authorized_at = now(), updated_at = now(), \
                               expires_at = now() + make_interval(days => $4) WHERE id = $1",
                        )
                        .bind(conn.id)
                        .bind(&levels_json)
                        .bind(&client.name)
                        .bind(connections::LASTS_DAYS as i32)
                        .execute(&mut *c)
                        .await?;
                        (conn.id, false)
                    }
                    None => {
                        let id: Uuid = sql::query_scalar(
                            "INSERT INTO hub_connections (org_id, user_id, client_id, client_name, levels, expires_at) \
                             VALUES ($1, $2, $3, $4, $5::jsonb, now() + make_interval(days => $6)) RETURNING id",
                        )
                        .bind(org_id)
                        .bind(me)
                        .bind(&input.client_id)
                        .bind(&client.name)
                        .bind(&levels_json)
                        .bind(connections::LASTS_DAYS as i32)
                        .fetch_one(&mut *c)
                        .await?;
                        (id, true)
                    }
                };
                connections::set_places(c, org_id, id, &places).await?;
                sql::query(
                    "INSERT INTO hub_connection_codes \
                       (org_id, connection_id, code_hash, client_id, redirect_uri, code_challenge, expires_at) \
                     VALUES ($1, $2, $3, $4, $5, $6, now() + interval '60 seconds')",
                )
                .bind(org_id)
                .bind(id)
                .bind(code_hash)
                .bind(&input.client_id)
                .bind(&input.redirect_uri)
                .bind(&input.code_challenge)
                .execute(&mut *c)
                .await?;
                let kind = if fresh {
                    kind::MCP_CONNECTION_AUTHORIZED
                } else {
                    kind::MCP_CONNECTION_CHANGED
                };
                audit::append(c, org_id, &audit::mcp_connection(kind, org.actor(), org_id, id)).await?;
                Ok::<_, ApiError>(id)
            })
        })
        .await?;
    tracing::info!(hub_connection_id = %connection_id, "hub app authorized");
    let result = HubAuthorizeResult {
        redirect_to: clients::redirect_back(redirect, &code, state_param.as_deref(), &issuer),
        connection_id,
    };
    Ok(no_store(Json(result).into_response()))
}

/// A hub token response (RFC 6749): an access token for an hour, a refresh token for the next one, and the
/// connection's grants as `scope`.
#[derive(Serialize)]
struct HubToken {
    access_token: String,
    token_type: &'static str,
    expires_in: i64,
    refresh_token: String,
    scope: String,
}

fn token_response(access: SecretString, refresh: SecretString, scope: String) -> Response {
    no_store(
        Json(HubToken {
            access_token: access.expose_secret().to_owned(),
            token_type: "Bearer",
            expires_in: connections::ACCESS_SECONDS,
            refresh_token: refresh.expose_secret().to_owned(),
            scope,
        })
        .into_response(),
    )
}

/// Why the hub token grant refused: an `invalid_grant` description, or an error that is not the caller's.
pub(super) enum Refused {
    Grant(&'static str),
    Api(ApiError),
}

impl From<ApiError> for Refused {
    fn from(e: ApiError) -> Self {
        Self::Api(e)
    }
}

impl From<sql::Error> for Refused {
    fn from(e: sql::Error) -> Self {
        Self::Api(e.into())
    }
}

const BAD_CODE: &str = "the code is not valid";
const BAD_REFRESH: &str = "the refresh token is not valid";

/// `grant_type=authorization_code` with an `lshc_` code. One exchange wins (the row update); a refused one rolls
/// back, so only the holder of the PKCE verifier can use the code before it expires (60 s).
pub(super) async fn exchange(
    state: &AppState,
    f: &HashMap<String, SecretString>,
) -> Result<Response, Refused> {
    let field = |name: &str| f.get(name).map(ExposeSecret::expose_secret);
    let code = field("code").ok_or(Refused::Grant(BAD_CODE))?;
    let org_id =
        connections::org_of(connections::CODE_PREFIX, code).ok_or(Refused::Grant(BAD_CODE))?;
    let code_hash = sha256_hex(code);
    let client_id = field("client_id").map(str::to_owned);
    let redirect_uri = field("redirect_uri").unwrap_or_default().to_owned();
    let verifier = SecretString::from(field("code_verifier").unwrap_or_default().to_owned());
    let (access, refresh, scope) = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                let row = sql::query(
                    "UPDATE hub_connection_codes SET used_at = now() \
                     WHERE code_hash = $1 AND used_at IS NULL \
                     RETURNING connection_id, client_id, redirect_uri, code_challenge, expires_at < now() AS expired",
                )
                .bind(code_hash)
                .fetch_optional(&mut *c)
                .await?
                .ok_or(Refused::Grant(BAD_CODE))?;
                if row.try_get::<bool, _>("expired")? {
                    return Err(Refused::Grant(BAD_CODE));
                }
                let issued_to: String = row.try_get("client_id")?;
                if client_id.is_some_and(|presented| presented != issued_to) {
                    return Err(Refused::Grant("the code was issued to another client"));
                }
                if redirect_uri != row.try_get::<String, _>("redirect_uri")? {
                    return Err(Refused::Grant("redirect_uri does not match"));
                }
                let challenge: String = row.try_get("code_challenge")?;
                if !clients::pkce_matches(verifier.expose_secret(), &challenge) {
                    return Err(Refused::Grant("code_verifier does not match"));
                }
                let id: Uuid = row.try_get("connection_id")?;
                let Some((conn, true)) = connections::load(c, id).await? else {
                    return Err(Refused::Grant(BAD_CODE));
                };
                crate::account_suspension::refuse(c, conn.user_id).await?;
                let (access, refresh) = connections::issue_tokens(c, org_id, id, Uuid::now_v7()).await?;
                Ok::<_, Refused>((access, refresh, conn.scopes().join(" ")))
            })
        })
        .await?;
    Ok(token_response(access, refresh, scope))
}

/// `grant_type=refresh_token` with an `lshr_` token: a new access token and the refresh token that replaces the one
/// presented, while the connection lasts. A token already replaced ends its whole sign-in ([`connections::rotate`]).
pub(super) async fn refresh(
    state: &AppState,
    token: &str,
    client_id: Option<String>,
) -> Result<Response, Refused> {
    let org_id = connections::org_of(connections::REFRESH_PREFIX, token)
        .ok_or(Refused::Grant(BAD_REFRESH))?;
    let hash = sha256_hex(token);
    let rotation = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                let rotation = connections::rotate(c, org_id, &hash, client_id.as_deref()).await?;
                if let Rotation::Reused(conn) = &rotation {
                    let actor = Actor::Service(ls_audit::service::CONTROL_PLANE);
                    let event = audit::mcp_connection(
                        kind::MCP_CONNECTION_TOKEN_REUSED,
                        actor,
                        org_id,
                        conn.id,
                    );
                    audit::append(c, org_id, &event).await?;
                }
                Ok::<_, Refused>(rotation)
            })
        })
        .await?;
    match rotation {
        Rotation::Next(conn, access, refresh) => {
            Ok(token_response(access, refresh, conn.scopes().join(" ")))
        }
        Rotation::Refused => Err(Refused::Grant(BAD_REFRESH)),
        Rotation::Reused(conn) => {
            tracing::warn!(org_id = %org_id, connection_id = %conn.id, "replaced hub refresh token used again");
            Err(Refused::Grant(BAD_REFRESH))
        }
    }
}

#[cfg(test)]
mod tests;
