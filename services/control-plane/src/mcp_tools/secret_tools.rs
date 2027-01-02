//! Tools for projects, environments and secrets.

use super::*;

/// The JSON body of a handler's `201` response.
pub(super) async fn created_body(response: axum::response::Response) -> Result<Value, ApiError> {
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .map_err(|_| ApiError::bare(Kind::Internal))?;
    serde_json::from_slice(&bytes).map_err(|_| ApiError::bare(Kind::Internal))
}

pub(super) fn str_field(v: &Value, name: &str) -> Value {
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
pub(super) async fn create_project(
    state: &AppState,
    principal: &McpPrincipal,
    a: NewProjectArgs,
) -> Result<Value, ApiError> {
    let org = org_of(state, principal).await?;
    let response = projects::create(
        State(state.clone()),
        org,
        crate::api::extract::ApiJson(projects::NewProject {
            name: a.name,
            description: a.description,
            with_default_environments: true,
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

pub(super) async fn update_project(
    state: &AppState,
    principal: &McpPrincipal,
    a: ProjectPatchArgs,
) -> Result<Value, ApiError> {
    covers_project(principal, a.project_id)?;
    let org = org_of(state, principal).await?;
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
pub(super) async fn create_environment(
    state: &AppState,
    principal: &McpPrincipal,
    a: NewEnvironmentArgs,
) -> Result<Value, ApiError> {
    covers_project(principal, a.project_id)?;
    let org = org_of(state, principal).await?;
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

pub(super) async fn update_environment(
    state: &AppState,
    principal: &McpPrincipal,
    a: EnvironmentPatchArgs,
) -> Result<Value, ApiError> {
    covers_environment(principal, a.project_id, a.environment_id)?;
    let org = org_of(state, principal).await?;
    // Else an app could unmark production, hand a secret on, and mark it again (see `may_hand_on`). A `false` that
    // changes nothing is not passed on, so one that races with a user marking it does not undo that.
    if a.production == Some(false) && is_production(state, org, a.environment_id).await? {
        return Err(ApiError::new(
            Kind::Forbidden,
            "an app may mark an environment as production, never unmark it: a user does that in the Locksmith console",
        ));
    }
    let Json(e) = environments::patch(
        State(state.clone()),
        org,
        ApiPath((a.project_id, a.environment_id)),
        crate::api::extract::ApiJson(environments::EnvironmentPatch {
            name: a.name,
            description: a.description,
            production: a.production.filter(|p| *p),
            require_approval: None,
            agent_limits: None,
        }),
    )
    .await?;
    Ok(
        json!({"environment_id": e.id, "project_id": e.project_id, "name": e.name,
              "description": e.description, "production": e.production,
              "updated_at": ts(e.updated_at)}),
    )
}

async fn is_production(state: &AppState, org: OrgBinding, id: Uuid) -> Result<bool, ApiError> {
    state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                Ok::<_, ApiError>(
                    sql::query_scalar("SELECT production FROM environments WHERE id = $1")
                        .bind(id)
                        .fetch_optional(&mut *c)
                        .await?
                        .unwrap_or(false),
                )
            })
        })
        .await
}

/// Create a secret's metadata as the person: its name and description. The value is set by a person in the console.
pub(super) async fn create_secret(
    state: &AppState,
    principal: &McpPrincipal,
    a: NewSecretArgs,
) -> Result<Value, ApiError> {
    covers_environment(principal, a.project_id, a.environment_id)?;
    let org = org_of(state, principal).await?;
    let response = secrets::create(
        State(state.clone()),
        org,
        ApiPath((a.project_id, a.environment_id)),
        crate::api::extract::ApiJson(secrets::NewSecret {
            name: a.name,
            description: a.description,
            cloud_role: false,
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
