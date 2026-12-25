//! What a project's environments are meant to have in common, for whoever compares them.
//!
//! Which secrets each environment has is in the list of secrets; this holds what that list cannot say: that an
//! environment does without a secret on purpose, or is not compared at all. Values are never compared: the server cannot
//! read them.
//!
//! Only a role on the project opens it. Someone given single secrets sees part of the project, so every other
//! environment would look incomplete to them, and the names here would tell them of secrets they were not given.

use axum::Json;
use axum::extract::State;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::extract::{ApiJson, ApiPath};
use super::responses::{ReadErrors, WriteErrors};
use super::{all, exists_or_404, one};
use crate::app::AppState;
use crate::audit;
use crate::auth::OrgBinding;
use crate::db::sql::{self, Row};
use crate::problem::ApiError;
use crate::project_access::ProjectRole;

/// Names one request may change.
const MAX_NAMES: usize = 1000;

/// How one environment takes part in the comparison.
#[derive(Debug, Serialize, ToSchema)]
pub struct EnvironmentComparison {
    pub environment_id: Uuid,
    /// `false`: left out, because its secrets are its own.
    pub compared: bool,
    /// Names of the project's secrets it does without on purpose, sorted. One it has all the same is simply there.
    pub not_needed: Vec<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Comparison {
    pub environments: Vec<EnvironmentComparison>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ComparisonPatch {
    /// Project admins only.
    pub compared: Option<bool>,
    /// Secrets this environment does without on purpose. A name no secret of the project has is left out.
    #[serde(default)]
    pub not_needed: Vec<String>,
    /// Secrets it should have after all.
    #[serde(default)]
    pub needed: Vec<String>,
}

impl ComparisonPatch {
    fn validate(&self) -> Result<(), ApiError> {
        let names = self.not_needed.len() + self.needed.len();
        if self.compared.is_none() && names == 0 {
            return Err(ApiError::validation(
                "provide `compared`, `not_needed` and/or `needed` to change",
            ));
        }
        if names > MAX_NAMES {
            return Err(ApiError::validation("at most 1000 names at once"));
        }
        if self.not_needed.iter().any(|n| self.needed.contains(n)) {
            return Err(ApiError::validation(
                "a name is in `not_needed` or in `needed`, not in both",
            ));
        }
        Ok(())
    }
}

fn from_row(r: &sql::PgRow) -> sql::Result<EnvironmentComparison> {
    Ok(EnvironmentComparison {
        environment_id: r.try_get("id")?,
        compared: r.try_get("compared")?,
        not_needed: r.try_get("unneeded_secrets")?,
    })
}

#[utoipa::path(
    get,
    path = "/v1/projects/{project_id}/comparison",
    operation_id = "get_environment_comparison",
    tag = "environments",
    summary = "Which differences between a project's environments are on purpose",
    description = "For whoever has a role on the project. Which secrets each environment has is in the list of secrets.",
    params(("project_id" = Uuid, Path, description = "Project id")),
    responses(
        (status = 200, description = "OK", body = Comparison),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn get(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(project_id): ApiPath<Uuid>,
) -> Result<Json<Comparison>, ApiError> {
    let access = state.access(org);
    let environments = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                access.require(c, project_id, ProjectRole::Viewer).await?;
                exists_or_404(
                    c,
                    sql::query_scalar("SELECT 1 FROM projects WHERE id = $1").bind(project_id),
                )
                .await?;
                let rows = sql::query(
                    "SELECT id, compared, unneeded_secrets FROM environments WHERE project_id = $1 ORDER BY id",
                )
                .bind(project_id)
                .fetch_all(c)
                .await?;
                all(&rows, from_row)
            })
        })
        .await?;
    Ok(Json(Comparison { environments }))
}

#[utoipa::path(
    patch,
    path = "/v1/projects/{project_id}/environments/{environment_id}/comparison",
    operation_id = "update_environment_comparison",
    tag = "environments",
    summary = "Say which differences of an environment are on purpose",
    description = "Names are for whoever may add a secret to the environment; `compared` is for the project's admins.",
    params(("project_id" = Uuid, Path, description = "Project id"), ("environment_id" = Uuid, Path, description = "Environment id")),
    request_body = ComparisonPatch,
    responses(
        (status = 200, description = "OK", body = EnvironmentComparison),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn patch(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath((project_id, environment_id)): ApiPath<(Uuid, Uuid)>,
    ApiJson(input): ApiJson<ComparisonPatch>,
) -> Result<Json<EnvironmentComparison>, ApiError> {
    input.validate()?;
    let access = state.access(org);
    let row = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let names = !input.not_needed.is_empty() || !input.needed.is_empty();
                let need = if input.compared.is_some() {
                    ProjectRole::Admin
                } else {
                    ProjectRole::Developer
                };
                access.require(c, project_id, need).await?;
                if names {
                    // Whoever may add the secret decides that it is not needed: in production, those who reach it.
                    access
                        .require_environment_write(c, project_id, environment_id, false)
                        .await?;
                }
                // Names no secret of the project has any more go with the next change, so the list stays short.
                let row = sql::query(
                    "UPDATE environments e SET compared = COALESCE($3, e.compared), \
                     unneeded_secrets = CASE WHEN $6 THEN ARRAY( \
                       SELECT DISTINCT n FROM unnest(e.unneeded_secrets || $4::text[]) n \
                       WHERE n <> ALL($5::text[]) AND EXISTS ( \
                         SELECT 1 FROM secrets s WHERE s.project_id = e.project_id AND s.name = n) \
                       ORDER BY n) ELSE e.unneeded_secrets END, \
                     updated_at = now() WHERE e.id = $2 AND e.project_id = $1 \
                     RETURNING e.id, e.compared, e.unneeded_secrets",
                )
                .bind(project_id)
                .bind(environment_id)
                .bind(input.compared)
                .bind(input.not_needed)
                .bind(input.needed)
                .bind(names)
                .fetch_optional(&mut *c)
                .await?;
                let saved = one(row, from_row)?;
                let event = audit::environment_comparison_set(
                    org.actor(),
                    org.org_id,
                    project_id,
                    environment_id,
                );
                audit::append(c, org.org_id, &event).await?;
                Ok::<_, ApiError>(saved)
            })
        })
        .await?;
    Ok(Json(row))
}
