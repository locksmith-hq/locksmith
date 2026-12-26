//! `POST /v1/gateway-bindings/{binding_id}/test`: what the saved user of a database can do, asked of the database
//! itself. An agent can do whatever that user can, so its rights are the limit, and here a user sees them.

use axum::Json;
use axum::extract::State;
use ls_audit::Text;
use uuid::Uuid;

use super::extract::ApiPath;
use super::responses::WriteErrors;
use crate::app::AppState;
use crate::audit;
use crate::auth::OrgBinding;
use crate::authz::Permission;
use crate::database_check::{CheckError, DatabaseAccount, Outcome};
use crate::db::{Database, sql};
use crate::gateway_binding_spec as spec;
use crate::problem::{ApiError, Kind};

/// What a user reads when the gateway did not get in: what to look at, never the server's own text.
fn refused(reason: &str) -> &'static str {
    match reason {
        "address_refused" => {
            "Locksmith does not connect to private addresses. On a self-hosted install, an administrator can allow the host with LOCKSMITH_INTERNAL_HOSTS"
        }
        "unreachable" => {
            "Locksmith could not reach the database with an encrypted connection: check the host, the port, the server's certificate and its firewall"
        }
        "sign_in_refused" => {
            "the database refused the user or the password: check both, and that the user may connect to this database"
        }
        "database_missing" => "the server has no database with that name",
        "password_unavailable" => "Locksmith could not open the saved password: save it again",
        "timeout" => "the database took too long to answer: try again",
        "not_found" => "the gateway does not have this database yet: try again in a moment",
        _ => "the database did not answer as PostgreSQL does: try again",
    }
}

#[utoipa::path(
    post,
    path = "/v1/gateway-bindings/{binding_id}/test",
    operation_id = "test_gateway_binding",
    tag = "gateway",
    summary = "Test a database's saved user",
    description = "The gateway signs in as an agent's query would and answers what the user may do. It reads none of \
                   your tables and changes nothing. Only for a binding of kind `pg`.",
    params(("binding_id" = Uuid, Path, description = "Binding id")),
    responses(
        (status = 200, description = "What the user may do", body = DatabaseAccount),
        WriteErrors,
        (status = 422, description = "The gateway did not get in; the message says what to check", body = crate::problem::Problem, content_type = "application/problem+json"),
        (status = 503, description = "No gateway answered", body = crate::problem::Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn test(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(binding_id): ApiPath<Uuid>,
) -> Result<Json<DatabaseAccount>, ApiError> {
    org.require(Permission::BindingsManage)?;
    let secret: Option<String> = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                sql::query_scalar(
                    "SELECT spec ->> 'secret_id' FROM gateway_binding_defs WHERE id = $1 AND kind = 'pg'",
                )
                .bind(binding_id)
                .fetch_optional(c)
                .await
            })
        })
        .await?;
    let secret_id = secret
        .and_then(|s| spec::uuid_text(&s))
        .ok_or_else(ApiError::not_found)?;
    let unanswered = |message| ApiError::new(Kind::Unavailable, message);
    let checker = state.database_check().cloned().ok_or_else(|| {
        unanswered(
            "testing a database needs the gateway, and none is set up (LOCKSMITH_GATEWAY_URL)",
        )
    })?;
    // In its own task: a caller who leaves while the gateway signs in does not take the audit event along.
    let db = state.db().clone();
    tokio::spawn(async move {
        let outcome = checker.run(org.org_id, secret_id).await;
        record(&db, org, binding_id, secret_id, outcome).await
    })
    .await
    .map_err(|_| ApiError::bare(Kind::Internal))?
}

/// Records the test, then says what it found.
async fn record(
    db: &Database,
    org: OrgBinding,
    binding_id: Uuid,
    secret_id: Uuid,
    outcome: Result<Outcome, CheckError>,
) -> Result<Json<DatabaseAccount>, ApiError> {
    let (reason, answer) = match outcome {
        Ok(Outcome::Account(account)) => (None, Ok(Json(account))),
        Ok(Outcome::Failed(reason)) => {
            let message = refused(&reason);
            (Some(reason), Err(ApiError::unprocessable(message)))
        }
        Err(e) => {
            tracing::warn!(org_id = %org.org_id, error.type = e.reason(), "database user not tested");
            (
                Some("gateway_unavailable".to_owned()),
                Err(ApiError::new(
                    Kind::Unavailable,
                    "Locksmith did not answer: try again",
                )),
            )
        }
    };
    let reason = reason
        .map(|r| Text::parse(&r))
        .transpose()
        .map_err(|_| ApiError::bare(Kind::Internal))?;
    db.with_org(org, move |c| {
        Box::pin(async move {
            let event =
                audit::binding_tested(org.actor(), org.org_id, binding_id, secret_id, reason);
            audit::append(c, org.org_id, &event).await?;
            Ok::<_, ApiError>(())
        })
    })
    .await?;
    answer
}
