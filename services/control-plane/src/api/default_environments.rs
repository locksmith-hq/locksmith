//! The environments a new project starts with (the workspace's default environments): the list is
//! copied into a project when it is created. Existing projects keep the environments they have.

use std::collections::BTreeSet;

use axum::Json;
use axum::extract::State;
use serde::{Deserialize, Serialize};
use sqlx_postgres::PgConnection;
use utoipa::ToSchema;
use uuid::Uuid;

use super::extract::ApiJson;
use super::responses::{ReadErrors, WriteErrors};
use super::{validate_name_length, validate_slug_name};
use crate::app::AppState;
use crate::auth::OrgBinding;
use crate::authz::Permission;
use crate::db::sql::{self, Row};
use crate::plans;
use crate::problem::ApiError;

const MAX_DEFAULT_ENVIRONMENTS: usize = 20;

/// One environment a new project starts with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct DefaultEnvironment {
    pub name: String,
    pub production: bool,
}

/// The workspace's list of environments for new projects, in the order they are created.
#[derive(Debug, Serialize, ToSchema)]
pub struct DefaultEnvironments {
    pub items: Vec<DefaultEnvironment>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewDefaultEnvironment {
    pub name: String,
    #[serde(default)]
    pub production: bool,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewDefaultEnvironments {
    pub items: Vec<NewDefaultEnvironment>,
}

/// What a workspace that has not set its own list gets (migration 0031 gave the same three to
/// the projects made before).
fn first_environments() -> Vec<DefaultEnvironment> {
    [
        ("development", false),
        ("staging", false),
        ("production", true),
    ]
    .into_iter()
    .map(|(name, production)| DefaultEnvironment {
        name: name.to_owned(),
        production,
    })
    .collect()
}

/// What a new project in workspace `org_id` (the bound one) starts with: its list, as far as its plan allows.
pub(crate) async fn current(
    c: &mut PgConnection,
    org_id: Uuid,
) -> Result<Vec<DefaultEnvironment>, ApiError> {
    let list = listed(c).await?.unwrap_or_else(first_environments);
    as_allowed(c, org_id, list).await
}

/// What the settings show. A list the workspace saved is shown whole, also past its plan's limit: the settings send it
/// back whole, so what is left out here would be lost at the next save.
async fn shown(c: &mut PgConnection, org_id: Uuid) -> Result<Vec<DefaultEnvironment>, ApiError> {
    match listed(c).await? {
        Some(saved) => Ok(saved),
        None => as_allowed(c, org_id, first_environments()).await,
    }
}

async fn as_allowed(
    c: &mut PgConnection,
    org_id: Uuid,
    list: Vec<DefaultEnvironment>,
) -> Result<Vec<DefaultEnvironment>, ApiError> {
    let max = plans::read(c, org_id)
        .await?
        .limits
        .environments_per_project;
    Ok(match max {
        Some(max) => fitted(list, usize::try_from(max).unwrap_or(0)),
        None => list,
    })
}

/// The first `max` of `list`. When those leave out every production environment it has, its first one takes the last
/// place: development, staging and production become development and production.
fn fitted(mut list: Vec<DefaultEnvironment>, max: usize) -> Vec<DefaultEnvironment> {
    if list.len() <= max {
        return list;
    }
    let cut = list.split_off(max);
    if max > 1
        && !list.iter().any(|e| e.production)
        && let Some(production) = cut.into_iter().find(|e| e.production)
    {
        list.truncate(max - 1);
        list.push(production);
    }
    list
}

/// The list the bound workspace saved, if it did.
async fn listed(c: &mut PgConnection) -> Result<Option<Vec<DefaultEnvironment>>, ApiError> {
    let rows = sql::query("SELECT name, production FROM default_environments ORDER BY position")
        .fetch_all(c)
        .await?;
    if rows.is_empty() {
        return Ok(None);
    }
    rows.iter()
        .map(|r| {
            Ok(DefaultEnvironment {
                name: r.try_get("name")?,
                production: r.try_get("production")?,
            })
        })
        .collect::<sql::Result<Vec<_>>>()
        .map(Some)
        .map_err(ApiError::from)
}

#[utoipa::path(
    get,
    path = "/v1/orgs/current/default-environments",
    operation_id = "get_default_environments",
    tag = "environments",
    summary = "The environments a new project starts with",
    responses(
        (status = 200, description = "OK", body = DefaultEnvironments),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn get(
    State(state): State<AppState>,
    org: OrgBinding,
) -> Result<Json<DefaultEnvironments>, ApiError> {
    let items = state
        .db()
        .with_org(org, move |c| Box::pin(shown(c, org.org_id)))
        .await?;
    Ok(Json(DefaultEnvironments { items }))
}

/// Replaces the workspace's list. Owners and admins only; with the dev org header there is no
/// person, and so no role to check, as for every dev-auth write.
#[utoipa::path(
    put,
    path = "/v1/orgs/current/default-environments",
    operation_id = "set_default_environments",
    tag = "environments",
    summary = "Replace the environments a new project starts with",
    request_body = NewDefaultEnvironments,
    responses(
        (status = 200, description = "OK", body = DefaultEnvironments),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn put(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiJson(input): ApiJson<NewDefaultEnvironments>,
) -> Result<Json<DefaultEnvironments>, ApiError> {
    org.require(Permission::WorkspaceSettings)?;
    if input.items.is_empty() {
        return Err(ApiError::validation(
            "`items` must hold at least one environment",
        ));
    }
    if input.items.len() > MAX_DEFAULT_ENVIRONMENTS {
        return Err(ApiError::validation(format!(
            "`items` must hold at most {MAX_DEFAULT_ENVIRONMENTS} environments"
        )));
    }
    let items: Vec<DefaultEnvironment> = input
        .items
        .into_iter()
        .map(|i| DefaultEnvironment {
            name: i.name.trim().to_owned(),
            production: i.production,
        })
        .collect();
    for item in &items {
        validate_name_length(&item.name)?;
    }
    let names: BTreeSet<&str> = items.iter().map(|i| i.name.as_str()).collect();
    if names.len() != items.len() {
        return Err(ApiError::validation(
            "each environment name must appear once",
        ));
    }
    let stored = items.clone();
    state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                // A list longer than the plan allows in one project could never be used whole.
                let plan = plans::read(c, org.org_id).await?;
                if let Some(max) = plan.limits.environments_per_project
                    && i64::try_from(stored.len()).unwrap_or(i64::MAX) > max
                {
                    return Err(plans::over(
                        &plan.plan,
                        ls_entitlements::Limit::EnvironmentsPerProject,
                        max,
                    ));
                }
                // The list is sent whole, so it repeats names that got in before the rule for new ones: those stay.
                let had: BTreeSet<String> = sql::query("SELECT name FROM default_environments")
                    .fetch_all(&mut *c)
                    .await?
                    .iter()
                    .map(|r| r.try_get("name"))
                    .collect::<Result<_, _>>()?;
                for item in stored.iter().filter(|i| !had.contains(&i.name)) {
                    validate_slug_name(&item.name)?;
                }
                // The replaced rows are kept in `deleted_rows` by the trigger, as for every
                // product table.
                sql::query("DELETE FROM default_environments")
                    .execute(&mut *c)
                    .await?;
                for (position, item) in (0_i32..).zip(stored) {
                    sql::query(
                        "INSERT INTO default_environments (org_id, name, production, position) \
                         VALUES ($1, $2, $3, $4)",
                    )
                    .bind(org.org_id)
                    .bind(item.name)
                    .bind(item.production)
                    .bind(position)
                    .execute(&mut *c)
                    .await?;
                }
                Ok::<_, ApiError>(())
            })
        })
        .await?;
    Ok(Json(DefaultEnvironments { items }))
}
