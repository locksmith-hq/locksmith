//! Tools for agents, their grants and bindings.

use super::*;

/// Days a grant made by an app lasts when it names none.
const GRANT_DAYS: u16 = 30;

const MAX_GRANT_DAYS: u16 = 365;

/// Refuses a secret an app may not hand on: one outside its places, and any in production or restricted, whoever the
/// user is. Those are given and bound by a user in the console, so text an app was misled by never sends them anywhere.
/// Answers the secret's latest version, if it has a value.
pub(super) async fn may_hand_on(
    state: &AppState,
    principal: &McpPrincipal,
    org: OrgBinding,
    (project_id, environment_id, secret_id): (Uuid, Uuid, Uuid),
) -> Result<(), ApiError> {
    covers_environment(principal, project_id, environment_id)?;
    let found: Option<bool> = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                Ok::<_, ApiError>(
                    sql::query_scalar(
                        "SELECT e.production OR e.restricted OR s.restricted FROM secrets s \
                         JOIN environments e ON e.org_id = s.org_id AND e.id = s.environment_id \
                         WHERE s.id = $1 AND s.project_id = $2 AND s.environment_id = $3",
                    )
                    .bind(secret_id)
                    .bind(project_id)
                    .bind(environment_id)
                    .fetch_optional(&mut *c)
                    .await?,
                )
            })
        })
        .await?;
    match found {
        None => Err(ApiError::not_found()),
        Some(true) => Err(ApiError::new(
            Kind::Forbidden,
            "secrets in production and restricted secrets are given and bound by a user in the Locksmith console, \
             never by an app",
        )),
        Some(false) => Ok(()),
    }
}

/// Register an agent identity as the person, with no enrollment secret: a user makes one in the console.
pub(super) async fn create_agent(
    state: &AppState,
    principal: &McpPrincipal,
    a: NewAgentArgs,
) -> Result<Value, ApiError> {
    let org = org_of(state, principal).await?;
    let (agent, _none) = agents::register(
        state,
        org,
        agents::NewAgent {
            name: a.name,
            description: a.description,
            expires_at: None,
            allowed_cidrs: Vec::new(),
            with_enrollment_secret: false,
        },
    )
    .await?;
    Ok(
        json!({"agent_id": agent.id, "name": agent.name, "description": agent.description,
              "created_at": ts(agent.created_at),
              "next_step": "Ask a user to open this agent in the Locksmith console and choose Create access key: \
                            the key it shows is what the agent signs in with."}),
    )
}

/// Give an agent relay use of one secret, for a limited time, as the person.
pub(super) async fn create_grant(
    state: &AppState,
    principal: &McpPrincipal,
    a: NewGrantArgs,
) -> Result<Value, ApiError> {
    let days = a.expires_in_days.unwrap_or(GRANT_DAYS);
    if !(1..=MAX_GRANT_DAYS).contains(&days) {
        return Err(ApiError::validation(
            "`expires_in_days` must be between 1 and 365",
        ));
    }
    let org = org_of(state, principal).await?;
    may_hand_on(
        state,
        principal,
        org,
        (a.project_id, a.environment_id, a.secret_id),
    )
    .await?;
    let response = agents::create_grant(
        State(state.clone()),
        org,
        ApiPath(a.agent_id),
        crate::api::extract::ApiJson(agents::NewAgentGrant {
            secret_id: a.secret_id,
            mode: agents::GrantMode::Relay,
            scope: None,
            expires_at: Some(OffsetDateTime::now_utc() + time::Duration::days(days.into())),
        }),
    )
    .await?;
    let v = created_body(response).await?;
    Ok(
        json!({"grant_id": str_field(&v, "id"), "agent_id": str_field(&v, "agent_id"),
              "secret_id": str_field(&v, "secret_id"), "mode": str_field(&v, "mode"),
              "expires_at": str_field(&v, "expires_at"), "created_at": str_field(&v, "created_at")}),
    )
}

fn binding_result(v: &Value) -> Value {
    let spec = |name: &str| v.pointer(&format!("/spec/{name}")).cloned();
    json!({"binding_id": str_field(v, "id"), "name": str_field(v, "name"), "kind": str_field(v, "kind"),
           "secret_id": spec("secret_id"), "origin": spec("origin"), "header": spec("header")})
}

/// The workspace's bindings; an authorized app sees only those of secrets in the places it may work in.
pub(super) async fn list_bindings(
    state: &AppState,
    principal: &McpPrincipal,
) -> Result<Value, ApiError> {
    let org = org_of(state, principal).await?;
    let list = gateway_bindings::list_all(state, org).await?;
    let mut items: Vec<Value> = Vec::new();
    for b in &list {
        let v = serde_json::to_value(b).map_err(|_| ApiError::bare(Kind::Internal))?;
        items.push(binding_result(&v));
    }
    let of = |v: &Value| {
        v["secret_id"]
            .as_str()
            .and_then(|s| Uuid::try_parse(s).ok())
    };
    // A binding whose secret is gone sends nothing.
    items.retain(|v| of(v).is_some());
    if let Some(conn) = principal.connection() {
        let ids: Vec<Uuid> = items.iter().filter_map(of).collect();
        let places: HashMap<Uuid, (Uuid, Uuid)> = state
            .db()
            .with_org(org, move |c| {
                Box::pin(async move {
                    let rows: Vec<(Uuid, Uuid, Uuid)> = sql::query_as(
                        "SELECT id, project_id, environment_id FROM secrets WHERE id = ANY($1)",
                    )
                    .bind(ids)
                    .fetch_all(&mut *c)
                    .await?;
                    Ok::<_, ApiError>(rows.into_iter().map(|(id, p, e)| (id, (p, e))).collect())
                })
            })
            .await?;
        items.retain(|v| {
            of(v)
                .and_then(|id| places.get(&id))
                .is_some_and(|(p, e)| conn.covers_environment(*p, *e))
        });
    }
    Ok(page(items, None))
}

/// Bind a secret to one origin as the person.
pub(super) async fn create_binding(
    state: &AppState,
    principal: &McpPrincipal,
    a: NewBindingArgs,
) -> Result<Value, ApiError> {
    let org = org_of(state, principal).await?;
    may_hand_on(
        state,
        principal,
        org,
        (a.project_id, a.environment_id, a.secret_id),
    )
    .await?;
    let spec = [
        ("secret_id", a.secret_id.to_string()),
        ("origin", a.origin),
        ("header", a.header.unwrap_or_else(|| "Authorization".into())),
        (
            "template",
            a.template.unwrap_or_else(|| "Bearer {secret}".into()),
        ),
    ];
    let response = gateway_bindings::create(
        State(state.clone()),
        org,
        crate::api::extract::ApiJson(gateway_bindings::NewGatewayBinding {
            kind: crate::gateway_binding_spec::BindingKind::Http,
            name: a.name,
            spec: spec
                .into_iter()
                .map(|(k, v)| (k.to_owned(), Value::String(v)))
                .collect(),
        }),
    )
    .await?;
    Ok(binding_result(&created_body(response).await?))
}
