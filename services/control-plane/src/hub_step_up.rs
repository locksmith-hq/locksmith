//! Step-up for authorized hub connections (change m2-hub-authorize, MCP authorization "Step-Up Authorization Flow").
//!
//! When an app calls a tool its connection does not cover (an area at too low a level, or a project or environment
//! the person did not pick), the hub answers the HTTP request itself with `403` and
//! `WWW-Authenticate: Bearer error="insufficient_scope", scope="..."`, before the MCP service runs. An MCP client that
//! supports step-up then opens the Authorize page again with those scopes; the page shows what the connection already
//! has, with the new place or level marked, and after the person authorizes the client retries the call. Clients that
//! do not step up show the refusal, whose description says how to authorize again.
//!
//! Scope tokens: `<area>:<level>` (`secrets:change`), `project:<id>` (any environment of the project) and
//! `environment:<id>`. The challenge names the connection's current scopes too, as the specification recommends, so a
//! client that asks for exactly the challenge keeps what it had.

use std::sync::Arc;

use axum::body::{Body, to_bytes};
use axum::extract::Request;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use ls_mcp_server::access::{Area, Level, Need, Role, hub_tool_access};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::app::{AppState, BODY_LIMIT_BYTES};
use crate::auth::OrgRole;
use crate::hub_connections::HubConnection;
use crate::mcp_endpoint::McpEndpoint;

/// What a call needs that its connection lacks, as scope tokens. Empty when it is covered.
pub fn missing(conn: &HubConnection, tool: &str, args: &Value) -> Vec<String> {
    let Some((area, need)) = hub_tool_access(tool) else {
        return Vec::new();
    };
    let mut missing = Vec::new();
    if !conn.allows(area, need) {
        let level = match need {
            Need::View => Level::View,
            // An app that may only view asks for both, never for less than it has.
            Need::Change if conn.level(area) == Level::View || !area.offers_change_only() => {
                Level::Change
            }
            Need::Change => Level::ChangeOnly,
        };
        missing.push(format!("{}:{}", area.as_str(), level.as_str()));
    }
    let id = |name: &str| {
        args.get(name)
            .and_then(Value::as_str)
            .and_then(|s| Uuid::try_parse(s).ok())
    };
    match (id("project_id"), id("environment_id")) {
        (Some(p), Some(e)) if !conn.covers_environment(p, e) => {
            missing.push(format!("environment:{e}"));
        }
        (Some(p), None) if !conn.covers_project(p) => missing.push(format!("project:{p}")),
        _ => {}
    }
    missing
}

/// The `tools/call` requests in a JSON-RPC body (one, or a batch): tool name and arguments.
fn tool_calls(body: &Value) -> Vec<(&str, Value)> {
    fn one(m: &Value) -> Option<(&str, Value)> {
        if m.get("method")?.as_str()? != "tools/call" {
            return None;
        }
        let params = m.get("params")?;
        Some((
            params.get("name")?.as_str()?,
            params.get("arguments").cloned().unwrap_or(Value::Null),
        ))
    }
    match body {
        Value::Array(a) => a.iter().filter_map(one).collect(),
        m => one(m).into_iter().collect(),
    }
}

/// Whether the person's role can grant every area level in `scopes` (a step-up they cannot grant would only send the
/// app round in circles: the call is left to fail as a tool error instead).
/// When `production`, the workspace's production limit counts too: a level it refuses would be refused again after
/// the person authorized it.
fn role_can_grant(
    role: Role,
    limits: &crate::hub_limits::Limits,
    scopes: &[String],
    production: bool,
) -> bool {
    scopes.iter().all(|s| {
        let Some((area, level)) = s.split_once(':') else {
            return true;
        };
        match (Area::parse(area), Level::parse(level)) {
            (Some(a), Some(l)) => l.within(a.max_for(role)) && l.within(limits.cap(a, production)),
            _ => true,
        }
    })
}

pub(crate) fn role_of(role: OrgRole) -> Role {
    match role {
        OrgRole::Owner => Role::Owner,
        OrgRole::Admin => Role::Admin,
        OrgRole::Member => Role::Member,
    }
}

fn challenge(endpoint: &McpEndpoint, conn: &HubConnection, missing: &[String]) -> Response {
    let mut scopes = conn.scopes();
    for s in missing {
        if !scopes.contains(s) {
            scopes.push(s.clone());
        }
    }
    let value = format!(
        "Bearer error=\"insufficient_scope\", scope=\"{}\", resource_metadata=\"{}\", \
         error_description=\"This app is not authorized for this yet. Authorize it again to add it.\"",
        scopes.join(" "),
        endpoint.metadata_url(),
    );
    let mut response = (
        StatusCode::FORBIDDEN,
        axum::Json(json!({
            "error": "insufficient_scope",
            "error_description": "This app is not authorized for this yet. The person who connected it can \
                authorize it again from the app, or change its access in the Locksmith console under Connect AI \
                tools, Clients.",
        })),
    )
        .into_response();
    if let Ok(v) = HeaderValue::from_str(&value) {
        response.headers_mut().insert(header::WWW_AUTHENTICATE, v);
    }
    response
}

/// Let `request` through, with the connection as an extension, unless it calls a tool the connection does not cover:
/// then the `403` step-up challenge.
#[allow(clippy::result_large_err)] // The refusal is the response itself, sent once.
pub async fn check(
    endpoint: &McpEndpoint,
    state: &AppState,
    conn: Arc<HubConnection>,
    request: Request,
) -> Result<Request, Response> {
    let (mut parts, body) = request.into_parts();
    let bytes = match to_bytes(body, BODY_LIMIT_BYTES).await {
        Ok(b) => b,
        Err(_) => return Err(StatusCode::PAYLOAD_TOO_LARGE.into_response()),
    };
    if let Ok(json) = serde_json::from_slice::<Value>(&bytes) {
        let mut wanted: Vec<String> = Vec::new();
        let mut production = false;
        for (tool, mut args) in tool_calls(&json) {
            // An id that names nothing is left as it is: the call itself refuses it.
            if let Some(args) = args.as_object_mut() {
                match crate::public_id_layer::arguments_to_uuids(state, args).await {
                    Err(e) if e.kind != crate::problem::Kind::NotFound => {
                        return Err(e.into_response());
                    }
                    _ => {}
                }
            }
            let more = missing(&conn, tool, &args);
            if more.is_empty() {
                continue;
            }
            // Whether the call acts in production, the same test the call itself is held to.
            if !production {
                let tool = tool.to_owned();
                let args = args.as_object().cloned();
                let org_id = conn.org_id;
                production = state
                    .db()
                    .with_org(org_id, move |c| {
                        Box::pin(async move {
                            crate::hub_limits::production_of(c, org_id, &tool, args.as_ref()).await
                        })
                    })
                    .await
                    .map_err(IntoResponse::into_response)?;
            }
            for s in more {
                if !wanted.contains(&s) {
                    wanted.push(s);
                }
            }
        }
        if !wanted.is_empty() {
            let access = crate::users::access_in(state, conn.user_id, conn.org_id)
                .await
                .map_err(IntoResponse::into_response)?;
            let role = access.role.map(role_of);
            // Someone no longer in the workspace authorizes nothing: the call fails as theirs does.
            let limits = crate::hub_limits::for_org(state, conn.org_id)
                .await
                .map_err(IntoResponse::into_response)?;
            if let Some(role) = role
                && role_can_grant(role, &limits, &wanted, production)
            {
                return Err(challenge(endpoint, &conn, &wanted));
            }
        }
    }
    parts.extensions.insert(conn);
    Ok(Request::from_parts(parts, Body::from(bytes)))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use time::OffsetDateTime;

    use super::*;
    use crate::hub_connections::Place;

    fn conn(levels: &[(Area, Level)], places: &[Place]) -> HubConnection {
        HubConnection {
            id: Uuid::now_v7(),
            org_id: Uuid::now_v7(),
            user_id: Uuid::now_v7(),
            client_id: "c".into(),
            client_name: "App".into(),
            levels: levels.iter().copied().collect::<BTreeMap<_, _>>(),
            places: places.to_vec(),
            expires_at: OffsetDateTime::now_utc(),
        }
    }

    #[test]
    fn an_app_may_use_only_the_permissions_of_its_levels() {
        use crate::authz::Permission as P;
        type Case<'a> = (&'a [(Area, Level)], &'a [P]);
        let cases: [Case<'_>; 11] = [
            (&[], &[]),
            (&[(Area::AuditLog, Level::None)], &[]),
            (&[(Area::Projects, Level::View)], &[P::ProjectsAll]),
            (&[(Area::Secrets, Level::ChangeOnly)], &[P::ProjectsAll]),
            (&[(Area::AuditLog, Level::View)], &[P::AuditView]),
            (&[(Area::AgentAccess, Level::View)], &[P::AgentsView]),
            (
                &[(Area::AgentAccess, Level::Change)],
                &[P::AgentsView, P::AgentsStop],
            ),
            (&[(Area::AgentSetup, Level::View)], &[P::ProjectsAll]),
            (
                &[(Area::AgentSetup, Level::Change)],
                &[
                    P::ProjectsAll,
                    P::AgentsManage,
                    // Comes with managing agents; the tools that list them still need `agent_access`.
                    P::AgentsView,
                    P::BindingsManage,
                    P::McpServers,
                    // Comes with managing servers; no tool of the hub uses it.
                    P::McpRules,
                ],
            ),
            (
                // Seeing the users comes with inviting them.
                &[(Area::Users, Level::Change)],
                &[P::MembersInvite, P::MembersView],
            ),
            (
                &[
                    (Area::Projects, Level::Change),
                    (Area::Secrets, Level::Change),
                    (Area::AgentAccess, Level::Change),
                    (Area::AuditLog, Level::Change),
                ],
                &[P::ProjectsAll, P::AuditView, P::AgentsView, P::AgentsStop],
            ),
        ];
        for (levels, allowed) in cases {
            let permissions = conn(levels, &[]).permissions();
            for p in P::ALL {
                assert_eq!(
                    permissions.contains(p),
                    allowed.contains(&p),
                    "{levels:?} {}",
                    p.key()
                );
            }
        }
    }

    #[test]
    fn a_covered_call_needs_nothing() {
        let p = Place {
            project_id: Uuid::now_v7(),
            environment_id: Uuid::now_v7(),
        };
        let c = conn(&[(Area::Secrets, Level::Change)], &[p]);
        let args = json!({"project_id": p.project_id, "environment_id": p.environment_id});
        assert!(missing(&c, "list_secrets", &args).is_empty());
        assert!(missing(&c, "create_secret", &args).is_empty());
        assert!(missing(&c, "explain_block", &json!({})).is_empty());
    }

    #[test]
    fn a_new_environment_or_level_is_asked_for() {
        let p = Place {
            project_id: Uuid::now_v7(),
            environment_id: Uuid::now_v7(),
        };
        let c = conn(&[(Area::Secrets, Level::View)], &[p]);
        let other = Uuid::now_v7();
        let args = json!({"project_id": p.project_id, "environment_id": other});
        assert_eq!(
            missing(&c, "create_secret", &args),
            vec!["secrets:change".to_owned(), format!("environment:{other}")]
        );
        let project = Uuid::now_v7();
        assert_eq!(
            missing(
                &c,
                "create_environment",
                &json!({"project_id": project, "name": "qa"})
            ),
            vec!["projects:change".to_owned(), format!("project:{project}")]
        );
        let none = conn(&[], &[]);
        assert_eq!(
            missing(&none, "create_secret", &json!({})),
            vec!["secrets:change_only".to_owned()]
        );
    }

    #[test]
    fn batches_are_read_and_other_methods_ignored() {
        let body = json!([
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
             "params": {"name": "list_projects", "arguments": {}}}
        ]);
        let calls = tool_calls(&body);
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "list_projects");
    }

    #[test]
    fn a_role_cannot_be_asked_for_more_than_it_grants() {
        let none = crate::hub_limits::Limits::default();
        assert!(!role_can_grant(
            Role::Member,
            &none,
            &["agent_access:change".to_owned()],
            false
        ));
        assert!(role_can_grant(
            Role::Admin,
            &none,
            &["agent_access:change".to_owned()],
            false
        ));
        assert!(role_can_grant(
            Role::Member,
            &none,
            &["environment:x".to_owned()],
            false
        ));
        // Nor for more than the workspace's limit.
        let mut limited = crate::hub_limits::Limits::default();
        limited.levels.insert(Area::AgentAccess, Level::View);
        assert!(!role_can_grant(
            Role::Owner,
            &limited,
            &["agent_access:change".to_owned()],
            false
        ));
        // Nor, for a call in production, for more than the production limit.
        let mut prod = crate::hub_limits::Limits::default();
        prod.production.insert(Area::Projects, Level::View);
        assert!(role_can_grant(
            Role::Owner,
            &prod,
            &["projects:change".to_owned()],
            false
        ));
        assert!(!role_can_grant(
            Role::Owner,
            &prod,
            &["projects:change".to_owned()],
            true
        ));
    }
}
