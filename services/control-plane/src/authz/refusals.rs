//! A trace of refused permission checks in the workspace's audit log, so its owners see who tried what, and a build that
//! watches the ledger can raise an alert when one user is refused many times.
//!
//! [`OrgBinding::refuse`](crate::auth::OrgBinding::refuse) writes the log line of every refusal and leaves a [`Refused`]
//! in the error. [`record`] runs after the handler, when its transaction is over (a refusal rolls it back), and appends
//! `member.permission_refused`: the user, the workspace and the permission's key, nothing of the request.
//!
//! A tool call of an app the user connected (the hub's MCP tools) is not recorded here: the audit log already has an
//! `mcp.call` event for each one, which names the tool and says it was refused, and the app made the call, not the user.
//!
//! Only a refused change is recorded. A page may ask for a list its user may not see, which says nothing about the user.

use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::Response;
use uuid::Uuid;

use super::Permission;
use crate::app::AppState;
use crate::audit;
use crate::db::sql;

/// The most refusals of one user the ledger takes in [`WINDOW_MINUTES`]. Appends of a workspace wait for each other, so
/// a user who repeats a refused request must not be able to fill the ledger or slow down the others.
const MOST: i64 = 50;
const WINDOW_MINUTES: i32 = 10;

/// A refused permission check of a signed-in user. It travels from the check to [`record`] in the error, then in the
/// response's extensions; no response body or header shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refused {
    pub org_id: Uuid,
    pub user: Uuid,
    pub permission: Permission,
}

/// Records the refusal a response carries, if it was a change. The response stays the same whether or not it could be
/// recorded.
pub async fn record(State(state): State<AppState>, request: Request, next: Next) -> Response {
    let changes = !request.method().is_safe();
    let response = next.run(request).await;
    if changes && let Some(refused) = response.extensions().get::<Refused>().copied() {
        // Its own transaction, and no membership to check again: the binding just read it.
        let recorded = state
            .db()
            .with_org(refused.org_id, move |c| Box::pin(append(c, refused)))
            .await;
        if recorded.is_err() {
            tracing::warn!(
                org_id = %refused.org_id,
                user_id = %refused.user,
                permission = refused.permission.key(),
                "permission refusal not recorded"
            );
        }
    }
    response
}

async fn append(c: &mut sql::PgConnection, refused: Refused) -> Result<(), sql::Error> {
    // One at a time per user, so refusals sent together cannot all count before any of them is written.
    sql::query(
        "SELECT pg_advisory_xact_lock(hashtextextended('permission_refusals:' || $1::text || ':' || $2::text, 0))",
    )
    .bind(refused.org_id)
    .bind(refused.user)
    .execute(&mut *c)
    .await?;
    let recent: i64 = sql::query_scalar(
        "SELECT count(*) FROM (SELECT 1 FROM audit_events \
         WHERE org_id = $1 AND at > now() - make_interval(mins => $2) AND kind = $3 AND actor = $4 \
         LIMIT $5) recent",
    )
    .bind(refused.org_id)
    .bind(WINDOW_MINUTES)
    .bind(ls_audit::kind::MEMBER_PERMISSION_REFUSED.as_str())
    .bind(format!("user:{}", refused.user))
    .bind(MOST)
    .fetch_one(&mut *c)
    .await?;
    if recent < MOST {
        let event = audit::permission_refused(refused.user, refused.org_id, refused.permission);
        audit::append(c, refused.org_id, &event).await?;
    }
    Ok(())
}
