//! Hub MCP read tools (change m1-remote-mcp, task 2.2).
//!
//! Each tool is the console's own handler called as the person: the verified identity of the
//! `/mcp` request is resolved to its org exactly as a console sign-in does
//! ([`crate::users::resolve`]), and the REST handler is invoked with that [`OrgBinding`], so
//! authorization is org-scoped through the same `Database::with_org` row-level security as the
//! console. The tools only reshape the handlers' metadata responses; none of them touches a
//! secret value, and no tool argument is echoed back.
//!
//! The per-org tool switch (task 2.3) is read by [`tool_overrides`] and the signed-in client is
//! recorded by [`record_client`]. Every call, allowed or refused, is appended to the audit ledger
//! by [`record_call`] (task 2.5): layer, tool name, person, outcome, never the arguments.

use std::collections::HashMap;

use axum::Json;
use axum::extract::State;
use rmcp::ErrorData as McpError;
use rmcp::model::{CallToolResult, JsonObject};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use uuid::Uuid;

use crate::api::agents::{self, AgentGrant};
use crate::api::audit::{self, AuditEventParams};
use crate::api::extract::{ApiPath, ApiQuery};
use crate::api::{PageParams, environments, projects, secrets, versions};
use crate::app::AppState;
use crate::audit as ledger;
use crate::auth::OrgBinding;
use crate::db::sql::{self, Row};
use crate::hub_connections::{self as connections, HubConnection, Place};
use crate::mcp_endpoint::McpPrincipal;
use crate::mcp_store;
use crate::problem::{ApiError, Kind};
use crate::users::ResolvedUser;
use ls_audit::{Actor, Code, outcome};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PageArgs {
    cursor: Option<String>,
    limit: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SecretNamesArgs {
    project_id: Uuid,
    environment_id: Uuid,
    cursor: Option<String>,
    limit: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantsArgs {
    agent_id: Uuid,
    cursor: Option<String>,
    limit: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokeGrantArgs {
    grant_id: Uuid,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewProjectArgs {
    name: String,
    #[serde(default)]
    description: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProjectPatchArgs {
    project_id: Uuid,
    name: Option<String>,
    description: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewEnvironmentArgs {
    project_id: Uuid,
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    production: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EnvironmentPatchArgs {
    project_id: Uuid,
    environment_id: Uuid,
    name: Option<String>,
    description: Option<String>,
    production: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewSecretArgs {
    project_id: Uuid,
    environment_id: Uuid,
    name: String,
    #[serde(default)]
    description: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExplainArgs {
    // Looked up in the static table, never stored or echoed.
    reason: String,
}

/// Arguments must match the tool's input schema. The message names an argument of the schema, never what was sent.
fn parse<T: DeserializeOwned>(args: Option<JsonObject>) -> Result<T, McpError> {
    let args = args.unwrap_or_default();
    // An id of the wrong kind (a public id of the right one is a uuid by now).
    for (key, prefix, from) in [
        ("project_id", "prj", "list_projects"),
        ("environment_id", "env", "list_projects"),
        ("agent_id", "agt", "list_agents"),
        ("grant_id", "grt", "list_grants"),
    ] {
        let wrong = args
            .get(key)
            .is_some_and(|v| v.as_str().is_none_or(|s| Uuid::try_parse(s).is_err()));
        if wrong {
            return Err(McpError::invalid_params(
                format!("`{key}` takes an id ({prefix}_...) from {from}"),
                None,
            ));
        }
    }
    serde_json::from_value(Value::Object(args)).map_err(|e| {
        let e = e.to_string();
        let message = if e.starts_with("missing field `") {
            e
        } else if let Some((_, known)) = e
            .starts_with("unknown field `")
            .then(|| e.rsplit_once(", expected "))
            .flatten()
        {
            // The unknown name is the caller's text: only the known ones are named.
            format!("unknown argument, expected {known}")
        } else {
            "arguments do not match the tool's input schema".to_owned()
        };
        McpError::invalid_params(message, None)
    })
}

/// A project or environment name as the console writes it: it is part of an address there.
fn slug_name(name: &str) -> Result<(), ApiError> {
    let ok = !name.starts_with('-')
        && !name.ends_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if ok {
        Ok(())
    } else {
        Err(ApiError::validation(
            "`name` takes lower case letters, digits and dashes, such as `billing-api`",
        ))
    }
}

/// A secret's name as the console writes it: it is the name of an environment variable.
fn variable_name(name: &str) -> Result<(), ApiError> {
    if name
        .bytes()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    {
        Ok(())
    } else {
        Err(ApiError::validation(
            "`name` takes upper case letters, digits and underscores, such as `STRIPE_API_KEY`",
        ))
    }
}

/// `cursor` and `limit` as the REST query type `T` (`PageParams` or `AuditEventParams`).
fn paging<T: DeserializeOwned>(cursor: Option<String>, limit: Option<u32>) -> Result<T, ApiError> {
    let mut v = serde_json::Map::new();
    if let Some(c) = cursor {
        v.insert("cursor".into(), Value::String(c));
    }
    if let Some(l) = limit {
        v.insert("limit".into(), Value::from(l));
    }
    serde_json::from_value(Value::Object(v)).map_err(|_| ApiError::validation("invalid paging"))
}

fn ts(t: OffsetDateTime) -> String {
    t.format(&Rfc3339).unwrap_or_default()
}

fn page(items: Vec<Value>, next: Option<String>) -> Value {
    json!({"items": items, "next_cursor": next})
}

/// A failed read as a tool error: the REST status and problem slug, the REST detail (which never
/// carries request data other than a field name), nothing else.
fn tool_error(e: ApiError) -> CallToolResult {
    // The HTTP answer is a 200, so the request's closing line cannot say why.
    tracing::info!(
        error.type = e.error_type(),
        error.source = e.source_line(),
        "mcp tool answered with an error"
    );
    let detail = match e.kind {
        Kind::Internal | Kind::Unavailable => None,
        _ => e.detail,
    };
    ls_mcp_server::error_result(json!({"error": {
        "code": e.kind.slug(),
        "status": e.kind.status().as_u16(),
        "message": detail,
    }}))
}

/// The tool result for a handled call.
pub fn result(r: Result<Value, ApiError>) -> CallToolResult {
    match r {
        Ok(v) => CallToolResult::structured(v),
        Err(e) => tool_error(e),
    }
}

/// The tool result for a handled call, its rows named by public id.
async fn answer(state: &AppState, r: Result<Value, ApiError>) -> CallToolResult {
    let r = match r {
        Ok(mut v) => crate::public_id_layer::answer_to_public(state, &mut v)
            .await
            .map(|()| v),
        Err(e) => Err(e),
    };
    result(r)
}

/// Run hub read tool `name` as `principal`. `Err` is a protocol error (bad arguments, unknown
/// tool); a failed read is an `Ok` tool error, like the REST handlers' problem responses.
pub async fn call(
    state: &AppState,
    principal: &McpPrincipal,
    name: &str,
    args: Option<JsonObject>,
) -> Result<CallToolResult, McpError> {
    // Parse first: a bad call fails before any person is resolved.
    match name {
        "list_projects" | "read_activity" | "list_agents" => {
            let a: PageArgs = parse(args)?;
            Ok(answer(state, run_page(state, principal, name, a).await).await)
        }
        "list_secrets" => {
            let a: SecretNamesArgs = parse(args)?;
            Ok(answer(state, list_secrets(state, principal, a).await).await)
        }
        "create_project" => {
            let a: NewProjectArgs = parse(args)?;
            Ok(answer(state, create_project(state, principal, a).await).await)
        }
        "update_project" => {
            let a: ProjectPatchArgs = parse(args)?;
            Ok(answer(state, update_project(state, principal, a).await).await)
        }
        "create_environment" => {
            let a: NewEnvironmentArgs = parse(args)?;
            Ok(answer(state, create_environment(state, principal, a).await).await)
        }
        "update_environment" => {
            let a: EnvironmentPatchArgs = parse(args)?;
            Ok(answer(state, update_environment(state, principal, a).await).await)
        }
        "create_secret" => {
            let a: NewSecretArgs = parse(args)?;
            Ok(answer(state, create_secret(state, principal, a).await).await)
        }
        "list_grants" => {
            let a: GrantsArgs = parse(args)?;
            Ok(answer(state, list_grants(state, principal, a).await).await)
        }
        "revoke_grant" => {
            let a: RevokeGrantArgs = parse(args)?;
            Ok(answer(state, revoke_grant(state, principal, a).await).await)
        }
        "explain_block" => {
            let a: ExplainArgs = parse(args)?;
            Ok(CallToolResult::structured(ls_mcp_server::explain::to_json(
                &ls_mcp_server::explain::lookup(&a.reason),
            )))
        }
        _ => Err(McpError::invalid_params("unknown tool", None)),
    }
}

/// The person behind the token, resolved as a console sign-in does (`403` for an unverified
/// email, which has no user or org to attribute anything to), under the same sign-in rules: a user who asks for an
/// email code is refused (`403` second-step-required) until this sign-in has entered one in the console. The MCP
/// token comes from the same sign-in at the issuer, so the console's proof covers it.
///
/// The tools act in the workspace a console request that names none acts in (the one the user last opened), with the
/// user's own role there, as a console request does.
pub async fn caller(
    state: &AppState,
    principal: &McpPrincipal,
) -> Result<(ResolvedUser, OrgBinding), ApiError> {
    let identity = match principal {
        McpPrincipal::Person(identity) => identity,
        McpPrincipal::Connection(conn) => return connection_caller(state, conn).await,
    };
    let user = crate::sign_in_policy::resolve(state, identity, state.admission()).await?;
    let org = crate::auth::bind_human(state, identity, &user, None)
        .await
        .map_err(|e| {
            if e.kind == crate::problem::Kind::SecondStepRequired {
                ApiError::second_step_required_in_console()
            } else {
                e
            }
        })?;
    Ok((user, org))
}

/// The person behind an authorized connection, in the connection's workspace, with their role there now: a person
/// who left it, or whose role changed, gets what a console request of theirs would. The levels they gave the app limit
/// what it may do of that ([`HubConnection::permissions`]).
async fn connection_caller(
    state: &AppState,
    conn: &HubConnection,
) -> Result<(ResolvedUser, OrgBinding), ApiError> {
    let access = crate::users::access_in(state, conn.user_id, conn.org_id).await?;
    let role = access.role.ok_or_else(ApiError::forbidden)?;
    let user = ResolvedUser {
        user_id: conn.user_id,
        org_id: Some(conn.org_id),
        created: false,
        linked: false,
        org_created: false,
        email_code_on: false,
    };
    Ok((
        user,
        OrgBinding {
            org_id: conn.org_id,
            role: Some(role),
            member: Some(conn.user_id),
            user: Some(conn.user_id),
            dev: false,
            held: access.held.limited_to(conn.permissions()),
        },
    ))
}

/// The person's workspace, resolved as a console sign-in does (`403` for an unverified email).
async fn org_of(state: &AppState, principal: &McpPrincipal) -> Result<OrgBinding, ApiError> {
    Ok(caller(state, principal).await?.1)
}

/// Append an `mcp.call` event to the org's ledger. `tool` is a registry name (or `unknown`),
/// never text from the request. Arguments and results are not recorded.
pub async fn record_call(
    state: &AppState,
    user: &ResolvedUser,
    org_id: Uuid,
    layer: &'static str,
    tool: &'static str,
    outcome: Code,
    reason: Option<Code>,
) -> Result<(), ApiError> {
    let event = ledger::mcp_call(
        user.user_id,
        org_id,
        Code::try_new(layer).unwrap_or(Code::new("unknown")),
        Code::try_new(tool).unwrap_or(Code::new("unknown")),
        outcome,
        reason,
    );
    state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                ledger::append(c, org_id, &event).await?;
                Ok::<_, ApiError>(())
            })
        })
        .await
}

/// The audit outcome of a finished call: `ok`; `denied` for a tool error the REST API would give
/// as `401`/`403`; `error` for any other failure. The reason is a static code.
pub fn call_outcome(result: &Result<CallToolResult, McpError>) -> (Code, Option<Code>) {
    match result {
        Err(_) => (outcome::ERROR, Some(Code::new("invalid_arguments"))),
        Ok(r) if r.is_error != Some(true) => (outcome::OK, None),
        Ok(r) => match ls_mcp_server::error_status(r) {
            Some(401 | 403) => (outcome::DENIED, Some(Code::new("forbidden"))),
            Some(501) => (outcome::ERROR, Some(Code::new("not_available"))),
            _ => (outcome::ERROR, Some(Code::new("tool_error"))),
        },
    }
}

async fn run_page(
    state: &AppState,
    principal: &McpPrincipal,
    name: &str,
    a: PageArgs,
) -> Result<Value, ApiError> {
    let org = org_of(state, principal).await?;
    match name {
        "list_projects" => {
            list_projects(
                state,
                org,
                principal.connection(),
                paging(a.cursor, a.limit)?,
            )
            .await
        }
        "read_activity" => read_activity(state, org, paging(a.cursor, a.limit)?).await,
        _ => list_agents(state, org, paging(a.cursor, a.limit)?).await,
    }
}

async fn list_projects(
    state: &AppState,
    org: OrgBinding,
    conn: Option<&HubConnection>,
    q: PageParams,
) -> Result<Value, ApiError> {
    let Json(p) = projects::list(State(state.clone()), org, ApiQuery(q)).await?;
    let mut items = Vec::new();
    for project in p.items {
        let envs: PageParams = paging(None, Some(100))?;
        let Json(e) = environments::list(
            State(state.clone()),
            org,
            ApiPath(project.id),
            ApiQuery(envs),
        )
        .await?;
        items.push(json!({
            "id": project.id,
            "name": project.name,
            "description": project.description,
            "environments": e.items.iter()
                .map(|e| json!({"id": e.id, "name": e.name, "production": e.production,
                                "authorized": conn.is_none_or(|c| c.covers_environment(project.id, e.id))}))
                .collect::<Vec<_>>(),
        }));
    }
    Ok(page(items, p.next))
}

async fn list_secrets(
    state: &AppState,
    principal: &McpPrincipal,
    a: SecretNamesArgs,
) -> Result<Value, ApiError> {
    covers_environment(principal, a.project_id, a.environment_id)?;
    let org = org_of(state, principal).await?;
    let q: PageParams = paging(a.cursor, a.limit)?;
    let Json(p) = secrets::list(
        State(state.clone()),
        org,
        ApiPath((a.project_id, a.environment_id)),
        ApiQuery(q),
    )
    .await?;
    let mut items = Vec::new();
    for s in p.items {
        let Json(v) = versions::list(
            State(state.clone()),
            org,
            ApiPath((a.project_id, a.environment_id, s.id)),
        )
        .await?;
        let latest = v.items.iter().map(|v| v.version).max();
        items.push(json!({
            "secret_id": s.id,
            "name": s.name,
            "description": s.description,
            "latest_version": latest,
            "versions": v.items.iter()
                .map(|v| json!({"version": v.version, "created_at": ts(v.created_at)}))
                .collect::<Vec<_>>(),
            "updated_at": ts(s.updated_at),
        }));
    }
    Ok(page(items, p.next))
}

async fn read_activity(
    state: &AppState,
    org: OrgBinding,
    q: AuditEventParams,
) -> Result<Value, ApiError> {
    let Json(p) = audit::list_events(State(state.clone()), org, ApiQuery(q)).await?;
    let items = p
        .items
        .into_iter()
        .map(|e| {
            let mut v = json!({
                "event_id": e.id, "seq": e.seq, "at": ts(e.at), "action": e.kind,
                "actor": e.actor, "outcome": e.outcome,
            });
            if let (Some(t), Some(o)) = (e.target, v.as_object_mut()) {
                o.insert("target".into(), Value::String(t));
            }
            v
        })
        .collect();
    Ok(page(items, p.next))
}

async fn list_agents(state: &AppState, org: OrgBinding, q: PageParams) -> Result<Value, ApiError> {
    let Json(p) = agents::list(State(state.clone()), org, ApiQuery(q)).await?;
    let items = p
        .items
        .into_iter()
        .map(|a| {
            json!({"agent_id": a.id, "name": a.name, "description": a.description,
                   "created_at": ts(a.created_at)})
        })
        .collect();
    Ok(page(items, p.next))
}

async fn list_grants(
    state: &AppState,
    principal: &McpPrincipal,
    a: GrantsArgs,
) -> Result<Value, ApiError> {
    let org = org_of(state, principal).await?;
    let q: PageParams = paging(a.cursor, a.limit)?;
    let Json(p) =
        agents::list_grants(State(state.clone()), org, ApiPath(a.agent_id), ApiQuery(q)).await?;
    // An authorized app sees only the grants in the places it may work in: a grant names its secret.
    let covered = match principal.connection() {
        Some(conn) => {
            let ids: Vec<Uuid> = p.items.iter().map(|g| g.id).collect();
            let places = grant_places(state, org, ids).await?;
            Some(
                places
                    .into_iter()
                    .filter(|(_, (project, env))| place_covered(conn, *project, *env))
                    .map(|(id, _)| id)
                    .collect::<std::collections::HashSet<Uuid>>(),
            )
        }
        None => None,
    };
    let items = p
        .items
        .into_iter()
        .filter(|g| covered.as_ref().is_none_or(|c| c.contains(&g.id)))
        .map(|g: AgentGrant| {
            json!({"grant_id": g.id, "agent_id": g.agent_id, "secret_id": g.secret_id,
                   "secret_name": g.secret_name, "mode": g.mode.as_str(),
                   "expires_at": g.expires_at.map(ts), "created_at": ts(g.created_at)})
        })
        .collect();
    Ok(page(items, p.next))
}

/// Revoke one grant as the person: the console's own delete handler (which appends the audit
/// event), after looking up the grant's agent inside the person's org.
async fn revoke_grant(
    state: &AppState,
    principal: &McpPrincipal,
    a: RevokeGrantArgs,
) -> Result<Value, ApiError> {
    let (user, org) = caller(state, principal).await?;
    let grant_id = a.grant_id;
    let (agent_id, project_id, environment_id) = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let row = sql::query(
                    "SELECT agent_id, project_id, environment_id FROM agent_grants WHERE id = $1",
                )
                .bind(grant_id)
                .fetch_optional(&mut *c)
                .await?;
                match row {
                    Some(r) => Ok::<_, ApiError>((
                        r.try_get::<Uuid, _>("agent_id")?,
                        r.try_get::<Option<Uuid>, _>("project_id")?,
                        r.try_get::<Option<Uuid>, _>("environment_id")?,
                    )),
                    None => Err(ApiError::not_found()),
                }
            })
        })
        .await?;
    // An authorized app revokes only grants in the places it may work in.
    if let Some(conn) = principal.connection()
        && !place_covered(conn, project_id, environment_id)
    {
        return Err(not_authorized());
    }
    // The event is attributed to the person, not the dev actor.
    agents::revoke_grant_as(state, org, Actor::User(user.user_id), agent_id, grant_id).await?;
    Ok(json!({"grant_id": grant_id, "revoked_at": ts(OffsetDateTime::now_utc())}))
}

/// Where each grant is: its project and environment (a project-wide grant has no environment).
async fn grant_places(
    state: &AppState,
    org: OrgBinding,
    ids: Vec<Uuid>,
) -> Result<HashMap<Uuid, (Option<Uuid>, Option<Uuid>)>, ApiError> {
    if ids.is_empty() {
        return Ok(HashMap::new());
    }
    state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let rows: Vec<(Uuid, Option<Uuid>, Option<Uuid>)> = sql::query_as(
                    "SELECT id, project_id, environment_id FROM agent_grants WHERE id = ANY($1)",
                )
                .bind(ids)
                .fetch_all(&mut *c)
                .await?;
                Ok::<_, ApiError>(rows.into_iter().map(|(id, p, e)| (id, (p, e))).collect())
            })
        })
        .await
}

/// Whether a grant's place is one the connection covers: its environment, or for a project-wide grant its
/// project. A grant with no project (workspace-wide) is outside every connection's places.
fn place_covered(conn: &HubConnection, project: Option<Uuid>, environment: Option<Uuid>) -> bool {
    match (project, environment) {
        (Some(p), Some(e)) => conn.covers_environment(p, e),
        (Some(p), None) => conn.covers_project(p),
        _ => false,
    }
}

/// The refusal of a call outside the connection's places. The hub's step-up check answers these before they reach a
/// tool; this keeps a tool from acting outside them if one slips past it.
fn not_authorized() -> ApiError {
    ApiError::new(
        Kind::Forbidden,
        "this app is not authorized for that project or environment; authorize it again to add it",
    )
}

fn covers_environment(
    principal: &McpPrincipal,
    project_id: Uuid,
    environment_id: Uuid,
) -> Result<(), ApiError> {
    match principal.connection() {
        Some(c) if !c.covers_environment(project_id, environment_id) => Err(not_authorized()),
        _ => Ok(()),
    }
}

fn covers_project(principal: &McpPrincipal, project_id: Uuid) -> Result<(), ApiError> {
    match principal.connection() {
        Some(c) if !c.covers_project(project_id) => Err(not_authorized()),
        _ => Ok(()),
    }
}

/// The JSON body of a handler's `201` response.
async fn created_body(response: axum::response::Response) -> Result<Value, ApiError> {
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .map_err(|_| ApiError::bare(Kind::Internal))?;
    serde_json::from_slice(&bytes).map_err(|_| ApiError::bare(Kind::Internal))
}

fn str_field(v: &Value, name: &str) -> Value {
    v.get(name).cloned().unwrap_or(Value::Null)
}

fn project_result(v: &Value) -> Value {
    json!({"project_id": str_field(v, "id"), "name": str_field(v, "name"),
           "description": str_field(v, "description"), "updated_at": str_field(v, "updated_at")})
}

fn environment_result(v: &Value) -> Value {
    json!({"environment_id": str_field(v, "id"), "project_id": str_field(v, "project_id"),
           "name": str_field(v, "name"), "description": str_field(v, "description"),
           "production": str_field(v, "production"), "updated_at": str_field(v, "updated_at")})
}

/// Create a project as the person. A connection may work in the project it made: its environments join it.
async fn create_project(
    state: &AppState,
    principal: &McpPrincipal,
    a: NewProjectArgs,
) -> Result<Value, ApiError> {
    let org = org_of(state, principal).await?;
    slug_name(&a.name)?;
    let response = projects::create(
        State(state.clone()),
        org,
        crate::api::extract::ApiJson(projects::NewProject {
            name: a.name,
            description: a.description,
        }),
    )
    .await?;
    let v = created_body(response).await?;
    if let (Some(conn), Some(project_id)) = (
        principal.connection(),
        v.get("id")
            .and_then(Value::as_str)
            .and_then(|s| Uuid::try_parse(s).ok()),
    ) {
        let (org_id, id) = (conn.org_id, conn.id);
        state
            .db()
            .with_org(org, move |c| {
                Box::pin(async move { connections::add_project(c, org_id, id, project_id).await })
            })
            .await?;
    }
    Ok(project_result(&v))
}

async fn update_project(
    state: &AppState,
    principal: &McpPrincipal,
    a: ProjectPatchArgs,
) -> Result<Value, ApiError> {
    covers_project(principal, a.project_id)?;
    let org = org_of(state, principal).await?;
    if let Some(name) = &a.name {
        slug_name(name)?;
    }
    let Json(p) = projects::patch(
        State(state.clone()),
        org,
        ApiPath(a.project_id),
        crate::api::extract::ApiJson(crate::api::Patch {
            name: a.name,
            description: a.description,
        }),
    )
    .await?;
    Ok(
        json!({"project_id": p.id, "name": p.name, "description": p.description,
              "updated_at": ts(p.updated_at)}),
    )
}

/// Add an environment as the person. A connection that works in the project may work in the environment it added.
async fn create_environment(
    state: &AppState,
    principal: &McpPrincipal,
    a: NewEnvironmentArgs,
) -> Result<Value, ApiError> {
    covers_project(principal, a.project_id)?;
    let org = org_of(state, principal).await?;
    slug_name(&a.name)?;
    let project_id = a.project_id;
    let response = environments::create(
        State(state.clone()),
        org,
        ApiPath(project_id),
        crate::api::extract::ApiJson(environments::NewEnvironment {
            name: a.name,
            description: a.description,
            production: a.production,
        }),
    )
    .await?;
    let v = created_body(response).await?;
    if let (Some(conn), Some(environment_id)) = (
        principal.connection(),
        v.get("id")
            .and_then(Value::as_str)
            .and_then(|s| Uuid::try_parse(s).ok()),
    ) {
        let (org_id, id) = (conn.org_id, conn.id);
        let place = Place {
            project_id,
            environment_id,
        };
        state
            .db()
            .with_org(org, move |c| {
                Box::pin(async move { connections::add_environment(c, org_id, id, place).await })
            })
            .await?;
    }
    Ok(environment_result(&v))
}

async fn update_environment(
    state: &AppState,
    principal: &McpPrincipal,
    a: EnvironmentPatchArgs,
) -> Result<Value, ApiError> {
    covers_environment(principal, a.project_id, a.environment_id)?;
    let org = org_of(state, principal).await?;
    if let Some(name) = &a.name {
        slug_name(name)?;
    }
    let Json(e) = environments::patch(
        State(state.clone()),
        org,
        ApiPath((a.project_id, a.environment_id)),
        crate::api::extract::ApiJson(environments::EnvironmentPatch {
            name: a.name,
            description: a.description,
            production: a.production,
        }),
    )
    .await?;
    Ok(
        json!({"environment_id": e.id, "project_id": e.project_id, "name": e.name,
              "description": e.description, "production": e.production,
              "updated_at": ts(e.updated_at)}),
    )
}

/// Create a secret's metadata as the person: its name and description. The value is set by a person in the console.
async fn create_secret(
    state: &AppState,
    principal: &McpPrincipal,
    a: NewSecretArgs,
) -> Result<Value, ApiError> {
    covers_environment(principal, a.project_id, a.environment_id)?;
    let org = org_of(state, principal).await?;
    variable_name(&a.name)?;
    let response = secrets::create(
        State(state.clone()),
        org,
        ApiPath((a.project_id, a.environment_id)),
        crate::api::extract::ApiJson(secrets::NewSecret {
            name: a.name,
            description: a.description,
        }),
    )
    .await?;
    let v = created_body(response).await?;
    Ok(
        json!({"secret_id": str_field(&v, "id"), "project_id": str_field(&v, "project_id"),
              "environment_id": str_field(&v, "environment_id"), "name": str_field(&v, "name"),
              "description": str_field(&v, "description"), "created_at": str_field(&v, "created_at")}),
    )
}

/// The org's hub tool switches (`mcp_tool_settings`): only the overrides of a tool's default.
pub async fn tool_overrides(
    state: &AppState,
    principal: &McpPrincipal,
) -> Result<HashMap<String, bool>, ApiError> {
    overrides_for(state, caller(state, principal).await?.1.org_id).await
}

/// As [`tool_overrides`] for an org already resolved.
pub async fn overrides_for(
    state: &AppState,
    org_id: Uuid,
) -> Result<HashMap<String, bool>, ApiError> {
    let rows = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                Ok::<_, ApiError>(
                    mcp_store::layer_settings(c, org_id, "hub")
                        .await?
                        .into_iter()
                        .collect::<HashMap<_, _>>(),
                )
            })
        })
        .await?;
    Ok(rows)
}

/// Record the client on `initialize`: insert on first sight, refresh the name and last-seen time
/// afterwards. A revoked row stays revoked (`revoked_at` is never touched here). Keyed by the
/// token's OAuth client id and the person, never by a session id; a token with no client id
/// records nothing. The name is informational and length-capped; no token text is stored.
pub async fn record_client(
    state: &AppState,
    principal: &McpPrincipal,
    client_name: &str,
) -> Result<(), ApiError> {
    let (client_id, who) = match principal {
        McpPrincipal::Person(identity) => {
            let Some(client_id) = identity.client_id.clone() else {
                return Ok(());
            };
            (
                client_id,
                format!("{}|{}", identity.issuer, identity.subject),
            )
        }
        // One client row per connection, so the Clients page lists and disconnects it like any other.
        McpPrincipal::Connection(conn) => (conn.id.to_string(), connection_principal(conn)),
    };
    let org = org_of(state, principal).await?;
    let name = client_name.to_owned();
    state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                mcp_store::upsert_client(c, org.org_id, "hub", &client_id, &who, &name).await?;
                Ok::<_, ApiError>(())
            })
        })
        .await
}

/// Whether this token's client has been revoked for the person, in any of their workspaces. A client row is keyed
/// by the workspace, the token's OAuth client id and the person; a revoked row refuses every token issued before the
/// revoke (`auth_time` older than `revoked_at`, or absent). A fresh sign-in after the revoke
/// carries a newer `auth_time` and is let through. A token with no client id, or no row yet, is
/// not revoked. A person who cannot be resolved is left to the tool handlers to refuse.
pub async fn client_revoked(state: &AppState, principal: &McpPrincipal) -> Result<bool, ApiError> {
    let identity = match principal {
        McpPrincipal::Person(identity) => identity,
        // A connection disconnected on the Clients page is ended there (`api::mcp::revoke_client`): its token no
        // longer finds it.
        McpPrincipal::Connection(_) => return Ok(false),
    };
    let Some(client_id) = identity.client_id.clone() else {
        return Ok(false);
    };
    // An unverified email has no org and no client row: the handlers refuse it as the console
    // does. Any other failure fails closed (the middleware answers 401). A user in no workspace yet
    // has no client row either.
    match caller(state, principal).await {
        Ok(_) => {}
        Err(e) if e.kind == Kind::EmailVerificationRequired || e.kind == Kind::NoWorkspace => {
            return Ok(false);
        }
        Err(e) => return Err(e),
    }
    let who = format!("{}|{}", identity.issuer, identity.subject);
    // A revoke in any of the person's workspaces holds in all of them (migration 0123): a call acts in the workspace
    // the person last named, which can change between calls.
    let revoked_at: Option<OffsetDateTime> = state
        .db()
        .without_org(move |c| {
            Box::pin(async move {
                sql::query_scalar("SELECT hub_client_revoked_at($1, $2)")
                    .bind(client_id)
                    .bind(who)
                    .fetch_one(c)
                    .await
            })
        })
        .await?;
    let Some(revoked_at) = revoked_at else {
        return Ok(false);
    };
    // Compared at full precision: a sign-in is only newer if it is at or after the revoke. An
    // `auth_time` out of range counts as old.
    Ok(
        match identity.auth_time.map(OffsetDateTime::from_unix_timestamp) {
            Some(Ok(signed_in)) => signed_in < revoked_at,
            _ => true,
        },
    )
}

/// The `mcp_clients.principal` of a connection's client row.
pub fn connection_principal(conn: &HubConnection) -> String {
    format!("connection|{}", conn.id)
}
