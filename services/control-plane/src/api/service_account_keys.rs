//! What a service account may do in the management API, and its API keys ([`crate::api_keys`]).
//!
//! * `GET` and `PUT /v1/service-accounts/{service_account_id}/access`: the account's access. Everything it signs in with
//!   has it.
//! * `GET` and `POST /v1/service-accounts/{service_account_id}/api-keys`: its keys. One is replaced and revoked at
//!   `/v1/api-keys/{api_key_id}`, as a user's is.
//!
//! For owners and admins. Changing the access and making a key take a code entered in the last 10 minutes and the
//! console, so that an agent that got hold of a user's session cannot make itself an account.

use std::collections::{BTreeMap, BTreeSet};

use axum::Json;
use axum::extract::State;
use axum::response::Response;
use ls_mcp_server::access::Level;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::agents::{allowed_cidrs, no_store};
use super::api_keys::{
    ApiKey, CreatedApiKey, MAKE_IN_CONSOLE, Making, SERVICE_MAX_DAYS, insert, lasting, page_of,
};
use super::extract::{ApiJson, ApiPath, ApiQuery};
use super::responses::{ReadErrors, WriteErrors};
use super::{PageParams, Paged, created, one, validate_name};
use crate::api_keys::{self, KeyOwner, NewKey};
use crate::app::AppState;
use crate::audit;
use crate::auth::{HumanSession, OrgBinding};
use crate::authz::Permission;
use crate::authz::key_access::Access;
use crate::caller::Caller;
use crate::db::sql::{self, PgConnection, Row as _};
use crate::problem::ApiError;
use crate::{hub_connections, hub_limits, second_step};

const MAX_PROJECTS: usize = 100;
const SET_IN_CONSOLE: &str =
    "A service account's access is set in the console. Sign in there to change it.";

/// What a service account may do in this API.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ServiceAccountAccess {
    /// Area to level (`none`, `view`, `change`, and `change_only` for `secrets`); an area left out is closed to it. At
    /// most `change` for `projects`, `secrets` and `agent_access`, and `view` for the other areas. Never a secret's
    /// value.
    pub access: BTreeMap<String, String>,
    /// Every project of the workspace, new ones included. The areas that cover the whole workspace need it.
    #[serde(default)]
    pub all_projects: bool,
    /// The projects it works in, when not in all.
    #[serde(default)]
    #[schema(value_type = Vec<String>)]
    pub project_ids: Vec<Uuid>,
    /// It may also change secrets in production environments and restricted ones.
    #[serde(default)]
    pub production: bool,
    /// It may also make and remove agent identities and their trusted workloads, give and end access, and restrict
    /// secrets. Needs every project, and `agent_access` at `change`. Never the agents users connected.
    #[serde(default)]
    pub manage_agents: bool,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewServiceAccountApiKey {
    /// Where the key is used, such as `deploy pipeline`.
    pub name: String,
    /// The addresses it may be used from, as IP addresses or CIDR ranges; empty for any. At most 20.
    #[serde(default)]
    pub allowed_cidrs: Vec<String>,
    /// Days until it ends, 1 to 365. 365 when left out.
    #[serde(default)]
    pub expires_in_days: Option<i32>,
    /// It may read secrets of production environments too, where the account was given them. Without it the key reads
    /// only outside production, because a copied key works anywhere.
    #[serde(default)]
    pub reads_production: bool,
}

/// `404` unless the account is in the workspace.
async fn require_account(c: &mut PgConnection, id: Uuid) -> Result<(), ApiError> {
    sql::query("SELECT 1 FROM service_accounts WHERE id = $1")
        .bind(id)
        .fetch_optional(c)
        .await?
        .map(|_| ())
        .ok_or_else(ApiError::not_found)
}

async fn read(c: &mut PgConnection, id: Uuid) -> Result<ServiceAccountAccess, ApiError> {
    let row = sql::query(
        "SELECT access::text AS access, all_projects, production, manage_agents, \
           ARRAY(SELECT p.project_id FROM service_account_projects p WHERE p.org_id = s.org_id \
                 AND p.service_account_id = s.id ORDER BY p.project_id) AS project_ids \
         FROM service_accounts s WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(c)
    .await?;
    one(row, |r| {
        let access: String = r.try_get("access")?;
        Ok(ServiceAccountAccess {
            access: hub_connections::levels_from(
                &serde_json::from_str(&access).unwrap_or_default(),
            )
            .iter()
            .map(|(a, l)| (a.as_str().to_owned(), l.as_str().to_owned()))
            .collect(),
            all_projects: r.try_get("all_projects")?,
            project_ids: r.try_get("project_ids")?,
            production: r.try_get("production")?,
            manage_agents: r.try_get("manage_agents")?,
        })
    })
}

#[utoipa::path(
    get,
    path = "/v1/service-accounts/{service_account_id}/access",
    operation_id = "get_service_account_access",
    tag = "service-accounts",
    summary = "Get what a service account may do",
    params(("service_account_id" = Uuid, Path, description = "Service account id")),
    responses((status = 200, description = "OK", body = ServiceAccountAccess), ReadErrors),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn get_access(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<ServiceAccountAccess>, ApiError> {
    org.require(Permission::ServiceAccountsManage)?;
    let access = state
        .db()
        .with_org(org, move |c| Box::pin(async move { read(c, id).await }))
        .await?;
    Ok(Json(access))
}

#[utoipa::path(
    put,
    path = "/v1/service-accounts/{service_account_id}/access",
    operation_id = "set_service_account_access",
    tag = "service-accounts",
    summary = "Set what a service account may do",
    description = "Replaces the account's access in this API. All its API keys have it from their next request. It never lets the account read a secret's value (grants do), manage users or approve anything; it gives access only with `manage_agents`. Made in the console only, and needs a code entered in the last 10 minutes (`403` step-up-required).",
    params(("service_account_id" = Uuid, Path, description = "Service account id")),
    request_body = ServiceAccountAccess,
    responses((status = 200, description = "Set", body = ServiceAccountAccess), WriteErrors),
    security(("bearer" = []))
)]
pub async fn set_access(
    State(state): State<AppState>,
    org: OrgBinding,
    s: HumanSession,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<ServiceAccountAccess>,
) -> Result<Json<ServiceAccountAccess>, ApiError> {
    org.require(Permission::ServiceAccountsManage)?;
    second_step::from_console(&state, &s, SET_IN_CONSOLE)?;
    let access = Access {
        levels: hub_limits::from_json(&serde_json::json!(input.access), true)?
            .into_iter()
            .filter(|(_, level)| *level != Level::None)
            .collect(),
        all_projects: input.all_projects,
        agents: input.manage_agents,
    };
    access.check_levels()?;
    let projects: BTreeSet<Uuid> = input.project_ids.into_iter().collect();
    // An account that may do nothing needs no projects.
    let nowhere = access.levels.is_empty() && !access.all_projects && projects.is_empty();
    if (access.all_projects != projects.is_empty() && !nowhere) || projects.len() > MAX_PROJECTS {
        return Err(ApiError::validation(
            "give the account every project (`all_projects`) or 1 to 100 `project_ids`",
        ));
    }
    second_step::require_step_up(&state, &s).await?;
    let projects_of = state.access(org);
    let after = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                for project in &projects {
                    projects_of.require_open(c, *project).await?;
                }
                let n = sql::query(
                    "UPDATE service_accounts SET access = $2::text::jsonb, all_projects = $3, production = $4, manage_agents = $5 \
                     WHERE id = $1",
                )
                .bind(id)
                .bind(hub_connections::levels_json(&access.levels).to_string())
                .bind(access.all_projects)
                .bind(input.production)
                .bind(input.manage_agents)
                .execute(&mut *c)
                .await?
                .rows_affected();
                if n == 0 {
                    return Err(ApiError::not_found());
                }
                sql::query("DELETE FROM service_account_projects WHERE service_account_id = $1")
                    .bind(id)
                    .execute(&mut *c)
                    .await?;
                sql::query(
                    "INSERT INTO service_account_projects (org_id, service_account_id, project_id) \
                     SELECT $1, $2, unnest($3::uuid[])",
                )
                .bind(org.org_id)
                .bind(id)
                .bind(projects.iter().copied().collect::<Vec<_>>())
                .execute(&mut *c)
                .await?;
                let mut said: Vec<(String, String)> = access
                    .levels
                    .iter()
                    .map(|(a, l)| (a.as_str().to_owned(), l.as_str().to_owned()))
                    .collect();
                let reach = if access.all_projects {
                    "all".to_owned()
                } else {
                    projects.len().to_string()
                };
                said.push(("in_projects".to_owned(), reach));
                said.push(("production".to_owned(), input.production.to_string()));
                said.push(("manage_agents".to_owned(), input.manage_agents.to_string()));
                let event = audit::service_account_access_changed(org.actor(), id, &said);
                audit::append(c, org.org_id, &event).await?;
                read(c, id).await
            })
        })
        .await?;
    Ok(Json(after))
}

#[utoipa::path(
    get,
    path = "/v1/service-accounts/{service_account_id}/api-keys",
    operation_id = "list_service_account_api_keys",
    tag = "service-accounts",
    summary = "List a service account's API keys",
    description = "Oldest first. One that ended stays for 90 days. The keys themselves are never shown again.",
    params(("service_account_id" = Uuid, Path, description = "Service account id"), PageParams),
    responses((status = 200, description = "A page of keys", body = Paged<ApiKey>), ReadErrors),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn list_keys(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(id): ApiPath<Uuid>,
    ApiQuery(params): ApiQuery<PageParams>,
) -> Result<Json<Paged<ApiKey>>, ApiError> {
    org.require(Permission::ServiceAccountsManage)?;
    let page = params.resolve()?;
    state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move { require_account(c, id).await })
        })
        .await?;
    let keys = page_of(&state, org, page, Some(KeyOwner::ServiceAccount(id))).await?;
    Ok(Json(keys))
}

#[utoipa::path(
    post,
    path = "/v1/service-accounts/{service_account_id}/api-keys",
    operation_id = "create_service_account_api_key",
    tag = "service-accounts",
    summary = "Create an API key for a service account",
    description = "The key calls this API as the service account, with the account's access, and trades itself at `POST /v1/service-account-tokens/api-key` for a token that reads the secrets the account was given. It goes on working when whoever made it leaves the workspace. Made in the console only, and needs a code entered in the last 10 minutes (`403` step-up-required). You are emailed. `409` when the account has 10.",
    params(("service_account_id" = Uuid, Path, description = "Service account id")),
    request_body = NewServiceAccountApiKey,
    responses(
        (status = 201, description = "Created. `key` is shown only here.", body = CreatedApiKey,
            headers(("Location" = String, description = "URL of the new key"),
                    ("Cache-Control" = String, description = "`no-store`"))),
        WriteErrors,
    ),
    security(("bearer" = []))
)]
pub async fn create_key(
    State(state): State<AppState>,
    org: OrgBinding,
    s: HumanSession,
    from: Caller,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<NewServiceAccountApiKey>,
) -> Result<Response, ApiError> {
    org.require(Permission::ServiceAccountsManage)?;
    second_step::from_console(&state, &s, MAKE_IN_CONSOLE)?;
    validate_name(&input.name)?;
    let making = Making {
        id: Uuid::now_v7(),
        name: input.name.trim().to_owned(),
        access: None,
        project_ids: Vec::new(),
        cidrs: allowed_cidrs(&input.allowed_cidrs)?,
        reads_production: input.reads_production,
        lasts: lasting(
            input.expires_in_days.unwrap_or(SERVICE_MAX_DAYS),
            SERVICE_MAX_DAYS,
        )?,
    };
    second_step::require_step_up(&state, &s).await?;
    let owner = KeyOwner::ServiceAccount(id);
    let (key, stored) = NewKey::generate(org.org_id, owner.prefix())?;
    let api_key = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                require_account(c, id).await?;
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
                Ok::<_, ApiError>(made)
            })
        })
        .await?;
    tracing::info!(org_id = %org.org_id, user_id = %s.user_id, api_key_id = %api_key.id, "service account API key created");
    api_keys::tell(
        &state,
        s.user_id,
        api_keys::News::ServiceMade,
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
