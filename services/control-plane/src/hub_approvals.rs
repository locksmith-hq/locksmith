//! Changes by authorized hub apps that wait for a person (change m3-hub-approvals, migration 0135).
//!
//! A workspace on a plan with `mcp_change_approvals` (Enterprise) can have changes in production, or in chosen areas,
//! wait for a person. The settings are on the workspace's limits row (`approve_production`, `approve_areas`); the open
//! build reads them and holds the calls, and the paid build turns them on and records decisions.
//!
//! An MCP client gives up long before a person answers, so a held call is refused at once and an approval opened
//! (`hap_...`). The user who authorized the app, or an owner or admin, approves or denies it in the console. Approving
//! lets that exact call (same tool, same arguments: `args_sha256`) through once within an hour, when the app calls
//! again. The same call while the approval is open is told it is still waiting; after a denial, it is told so for an
//! hour. An approval nobody decides closes after a day. Turning the settings on is the Enterprise feature; deciding,
//! and turning them off, work on any plan (owner, 2026-12-21), so a workspace that leaves Enterprise is never stuck
//! with changes nobody can let through.

use ls_audit::{Actor, Code, kind};
use ls_mcp_server::access::Area;
use serde::Serialize;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::auth::OrgBinding;
use crate::authz::Permission;
use crate::db::sql::{self, PgConnection, Row};
use crate::hub_connections::HubConnection;
use crate::problem::{ApiError, Kind};

/// Most approvals one connection may have open at once.
pub const MAX_OPEN_PER_CONNECTION: i64 = 20;
/// How long an approved call may be made again before the approval is used up or lapses.
pub const APPROVED_MINUTES: i64 = 60;
/// How long a denial answers the same call again without a new approval.
pub const DENIED_MINUTES: i64 = 60;

/// What happens to a call that needs approval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Held {
    /// A person approved this exact call: it runs, and the approval is set aside for it. If the call fails, `refund`
    /// gives the approval back, so only a call that worked uses it up.
    Pass(Uuid),
    /// It waits: an approval is open (opened now, or by the same call before). Its public id.
    Waiting(String),
    /// A person denied this call in the last hour. The approval's public id.
    Denied(String),
    /// The connection has too many approvals open.
    Busy,
}

impl Held {
    /// The refusal the app gets, and the reason the ledger records for the call.
    pub fn refusal(&self) -> Option<(ApiError, Code)> {
        match self {
            Held::Pass(_) => None,
            Held::Waiting(id) => Some((
                ApiError::new(
                    Kind::Forbidden,
                    format!(
                        "This change waits for approval in the Locksmith console ({id}). Ask the user to approve it, \
                         then make the same call again."
                    ),
                ),
                Code::new("held"),
            )),
            Held::Denied(id) => Some((
                ApiError::new(
                    Kind::Forbidden,
                    format!(
                        "A person denied this change ({id}). Don't make it again without asking the user."
                    ),
                ),
                Code::new("held_denied"),
            )),
            Held::Busy => Some((
                ApiError::new(
                    Kind::TooManyRequests,
                    "This app has too many changes waiting for approval. Ask the user to decide them in the \
                     Locksmith console first.",
                ),
                Code::new("held_busy"),
            )),
        }
    }
}

/// SHA-256 of a call's arguments, lowercase hex: the same arguments give the same digest whatever order their keys
/// came in, at every depth (keys are sorted here, so it does not depend on `serde_json`'s `preserve_order`).
pub fn args_sha256(args: Option<&serde_json::Map<String, serde_json::Value>>) -> String {
    fn canonical(v: &serde_json::Value, out: &mut String) {
        match v {
            serde_json::Value::Object(m) => {
                let mut keys: Vec<&String> = m.keys().collect();
                keys.sort();
                out.push('{');
                for (i, k) in keys.into_iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push_str(&serde_json::Value::from(k.as_str()).to_string());
                    out.push(':');
                    canonical(&m[k], out);
                }
                out.push('}');
            }
            serde_json::Value::Array(a) => {
                out.push('[');
                for (i, x) in a.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    canonical(x, out);
                }
                out.push(']');
            }
            other => out.push_str(&other.to_string()),
        }
    }
    let mut text = String::new();
    match args {
        Some(a) => canonical(&serde_json::Value::Object(a.clone()), &mut text),
        None => text.push_str("{}"),
    }
    hex::encode(Sha256::digest(text.as_bytes()))
}

/// Hold a change the workspace wants a person to approve: let it through on an approval for this exact call, or open
/// (or join) one and refuse. Runs in the bound workspace's transaction.
pub async fn hold(
    c: &mut PgConnection,
    conn: &HubConnection,
    tool: &'static str,
    area: Area,
    production: bool,
    args: Option<&serde_json::Map<String, serde_json::Value>>,
) -> Result<Held, ApiError> {
    let digest = args_sha256(args);
    // One call of a connection at a time decides here, so two identical calls at once join one approval, and the
    // cap on open approvals holds (released when the transaction ends).
    sql::query(
        "SELECT pg_advisory_xact_lock(hashtextextended('hub_call_approvals:' || $1::text, 0))",
    )
    .bind(conn.id)
    .execute(&mut *c)
    .await?;
    // Approved and not used: the call runs, once.
    let approved: Option<Uuid> = sql::query_scalar(
        "SELECT id FROM hub_call_approvals WHERE connection_id = $1 AND tool = $2 AND args_sha256 = $3 \
           AND state = 'approved' AND spent_at IS NULL \
           AND decided_at > now() - make_interval(mins => $4::int) \
         ORDER BY decided_at DESC LIMIT 1 FOR UPDATE SKIP LOCKED",
    )
    .bind(conn.id)
    .bind(tool)
    .bind(&digest)
    .bind(APPROVED_MINUTES as i32)
    .fetch_optional(&mut *c)
    .await?;
    if let Some(id) = approved {
        sql::query("UPDATE hub_call_approvals SET spent_at = now() WHERE id = $1")
            .bind(id)
            .execute(&mut *c)
            .await?;
        return Ok(Held::Pass(id));
    }
    // The same call is waiting already, or was denied a moment ago.
    let earlier = sql::query(
        "SELECT public_id, state FROM hub_call_approvals WHERE connection_id = $1 AND tool = $2 AND args_sha256 = $3 \
           AND ((state = 'open' AND expires_at > now()) \
             OR (state = 'denied' AND decided_at > now() - make_interval(mins => $4::int))) \
         ORDER BY created_at DESC LIMIT 1",
    )
    .bind(conn.id)
    .bind(tool)
    .bind(&digest)
    .bind(DENIED_MINUTES as i32)
    .fetch_optional(&mut *c)
    .await?;
    if let Some(row) = earlier {
        let id: String = row.try_get("public_id")?;
        let state: String = row.try_get("state")?;
        return Ok(if state == "denied" {
            Held::Denied(id)
        } else {
            Held::Waiting(id)
        });
    }
    let open: i64 = sql::query_scalar(
        "SELECT count(*) FROM hub_call_approvals WHERE connection_id = $1 AND state = 'open' AND expires_at > now()",
    )
    .bind(conn.id)
    .fetch_one(&mut *c)
    .await?;
    if open >= MAX_OPEN_PER_CONNECTION {
        return Ok(Held::Busy);
    }
    let preview = serde_json::Value::Object(ls_mcp_server::upstream::args_preview(args));
    let row = sql::query(
        "INSERT INTO hub_call_approvals (org_id, connection_id, user_id, tool, area, production, args_sha256, preview) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb) RETURNING id, public_id",
    )
    .bind(conn.org_id)
    .bind(conn.id)
    .bind(conn.user_id)
    .bind(tool)
    .bind(area.as_str())
    .bind(production)
    .bind(&digest)
    .bind(preview.to_string())
    .fetch_one(&mut *c)
    .await?;
    let id: Uuid = row.try_get("id")?;
    let public_id: String = row.try_get("public_id")?;
    let event = crate::audit::mcp_call_approval(
        kind::MCP_CALL_HELD,
        Actor::User(conn.user_id),
        conn.org_id,
        id,
        conn.id,
        tool,
    );
    crate::audit::append(c, conn.org_id, &event).await?;
    Ok(Held::Waiting(public_id))
}

/// Gives back an approval that `hold` set aside for a call that then failed, so the same call can run again on it.
pub async fn refund(c: &mut PgConnection, approval_id: Uuid) -> Result<(), ApiError> {
    sql::query(
        "UPDATE hub_call_approvals SET spent_at = NULL WHERE id = $1 AND state = 'approved'",
    )
    .bind(approval_id)
    .execute(&mut *c)
    .await?;
    Ok(())
}

/// Ends the bound org's approvals nobody answered in time, each with `mcp.call_expired`. Run before each fan-out pass.
pub(crate) async fn expire_due(c: &mut PgConnection, org_id: Uuid) -> Result<(), sql::Error> {
    let due: Vec<Ended> = sql::query_as(
        "UPDATE hub_call_approvals SET state = 'expired' \
         WHERE org_id = $1 AND state = 'open' AND expires_at <= now() RETURNING id, connection_id, tool",
    )
    .bind(org_id)
    .fetch_all(&mut *c)
    .await?;
    record_ended(
        c,
        org_id,
        ls_audit::Actor::Service(ls_audit::service::CONTROL_PLANE),
        due,
    )
    .await
}

/// Ends what connection `id` still waits for: `actor` ended the connection, so its calls can no longer run.
pub(crate) async fn end_of_connection(
    c: &mut PgConnection,
    org_id: Uuid,
    actor: ls_audit::Actor,
    id: Uuid,
) -> Result<(), sql::Error> {
    let open: Vec<Ended> = sql::query_as(
        "UPDATE hub_call_approvals SET state = 'expired' \
         WHERE org_id = $1 AND connection_id = $2 AND state = 'open' RETURNING id, connection_id, tool",
    )
    .bind(org_id)
    .bind(id)
    .fetch_all(&mut *c)
    .await?;
    record_ended(c, org_id, actor, open).await
}

/// An approval that ended with no decision: its id, its connection and its tool.
type Ended = (Uuid, Uuid, String);

async fn record_ended(
    c: &mut PgConnection,
    org_id: Uuid,
    actor: ls_audit::Actor,
    ended: Vec<Ended>,
) -> Result<(), sql::Error> {
    for (id, connection, tool) in ended {
        let event = crate::audit::mcp_call_approval(
            kind::MCP_CALL_EXPIRED,
            actor,
            org_id,
            id,
            connection,
            &tool,
        );
        crate::audit::append(&mut *c, org_id, &event).await?;
    }
    Ok(())
}

/// One change waiting for, or given, a person's decision.
#[derive(Debug, Serialize, ToSchema)]
pub struct CallApprovalView {
    /// The approval (`hap_...` in the API).
    pub id: Uuid,
    pub connection_id: Uuid,
    /// The app, as it registered itself; may be empty.
    pub client_name: String,
    /// The person who authorized the app; they, or an owner or admin, decide.
    pub user_id: Uuid,
    pub user_email: Option<String>,
    pub tool: String,
    pub area: String,
    /// The call acts in a production environment.
    pub production: bool,
    /// The arguments' names and short values, credentials masked. Never the full arguments.
    #[schema(value_type = Object)]
    pub preview: serde_json::Value,
    /// `open`, `approved`, `denied` or `expired` (open past its day).
    pub state: String,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub expires_at: OffsetDateTime,
    #[schema(required = true)]
    pub decided_by: Option<Uuid>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime, required = true)]
    pub decided_at: Option<OffsetDateTime>,
    /// An approved call was made again and ran.
    pub used: bool,
}

/// The columns and tables of [`CallApprovalView`], ahead of a `WHERE`.
macro_rules! view_select {
    () => {
        "SELECT a.id, a.public_id, a.connection_id, coalesce(h.client_name, '') AS client_name, a.user_id, \
           u.email AS user_email, a.tool, a.area, a.production, a.preview::text AS preview, \
           CASE WHEN a.state = 'open' AND a.expires_at <= now() THEN 'expired' ELSE a.state END AS state, \
           a.created_at, a.expires_at, a.decided_by, a.decided_at, a.spent_at IS NOT NULL AS used \
         FROM hub_call_approvals a JOIN hub_connections h ON h.id = a.connection_id \
           LEFT JOIN users u ON u.id = a.user_id "
    };
}

fn view_of(row: &sql::PgRow) -> Result<CallApprovalView, ApiError> {
    let preview: String = row.try_get("preview")?;
    Ok(CallApprovalView {
        id: row.try_get("id")?,
        connection_id: row.try_get("connection_id")?,
        client_name: row.try_get("client_name")?,
        user_id: row.try_get("user_id")?,
        user_email: row.try_get("user_email")?,
        tool: row.try_get("tool")?,
        area: row.try_get("area")?,
        production: row.try_get("production")?,
        preview: serde_json::from_str(&preview).unwrap_or_default(),
        state: row.try_get("state")?,
        created_at: crate::api::utc(row, "created_at")?,
        expires_at: crate::api::utc(row, "expires_at")?,
        decided_by: row.try_get("decided_by")?,
        decided_at: crate::api::utc_opt(row, "decided_at")?,
        used: row.try_get("used")?,
    })
}

#[derive(Debug, Serialize, ToSchema)]
pub struct CallApprovalList {
    pub items: Vec<CallApprovalView>,
}

/// Changes by authorized apps that wait for, or were given, a person's decision, newest first (the last 30 days, at
/// most 200): the caller's own apps', or everyone's for an owner or admin.
pub async fn list(
    c: &mut PgConnection,
    org: &OrgBinding,
) -> Result<Vec<CallApprovalView>, ApiError> {
    let rows = sql::query(concat!(
        view_select!(),
        "WHERE ($1 OR a.user_id = $2) AND a.created_at > now() - interval '30 days' \
         ORDER BY a.created_at DESC LIMIT 200"
    ))
    .bind(org.has(Permission::AgentsView))
    .bind(org.user)
    .fetch_all(&mut *c)
    .await?;
    rows.iter().map(view_of).collect()
}

/// Approve or deny an open approval as the caller: the person who authorized the app, or an owner or admin. Used by
/// the paid build's decision endpoint, on any plan. Runs in the bound workspace's transaction.
pub async fn decide(
    c: &mut PgConnection,
    org: &OrgBinding,
    approval_id: Uuid,
    approve: bool,
) -> Result<CallApprovalView, ApiError> {
    let row = sql::query(
        "SELECT id, connection_id, user_id, tool, state, expires_at > now() AS live FROM hub_call_approvals \
         WHERE id = $1 FOR UPDATE",
    )
    .bind(approval_id)
    .fetch_optional(&mut *c)
    .await?
    .ok_or_else(ApiError::not_found)?;
    let id: Uuid = row.try_get("id")?;
    let owner: Uuid = row.try_get("user_id")?;
    // Someone else's: only an owner or admin sees it at all.
    if org.user != Some(owner) && !org.has(Permission::AgentsApprove) {
        return Err(ApiError::not_found());
    }
    let state: String = row.try_get("state")?;
    let live: bool = row.try_get("live")?;
    if state != "open" || !live {
        return Err(ApiError::new(
            Kind::Conflict,
            "This change was already decided, or waited too long and closed. The app can make the call again.",
        ));
    }
    sql::query(
        "UPDATE hub_call_approvals SET state = $2, decided_by = $3, decided_at = now() WHERE id = $1",
    )
    .bind(id)
    .bind(if approve { "approved" } else { "denied" })
    .bind(org.user)
    .execute(&mut *c)
    .await?;
    let connection_id: Uuid = row.try_get("connection_id")?;
    let tool: String = row.try_get("tool")?;
    let event = crate::audit::mcp_call_approval(
        if approve {
            kind::MCP_CALL_APPROVED
        } else {
            kind::MCP_CALL_DENIED
        },
        org.actor(),
        org.org_id,
        id,
        connection_id,
        &tool,
    );
    crate::audit::append(c, org.org_id, &event).await?;
    let row = sql::query(concat!(view_select!(), "WHERE a.id = $1"))
        .bind(id)
        .fetch_one(&mut *c)
        .await?;
    view_of(&row)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_same_arguments_give_the_same_digest() {
        let a: serde_json::Map<_, _> = serde_json::from_str(r#"{"b": 1, "a": "x"}"#).unwrap();
        let b: serde_json::Map<_, _> = serde_json::from_str(r#"{"a": "x", "b": 1}"#).unwrap();
        assert_eq!(args_sha256(Some(&a)), args_sha256(Some(&b)));
        // At every depth, whatever order the map keeps.
        let mut x = serde_json::Map::new();
        x.insert(
            "z".into(),
            serde_json::json!({"b": [1, {"d": 1, "c": 2}], "a": null}),
        );
        x.insert("y".into(), serde_json::json!("v"));
        let mut y = serde_json::Map::new();
        y.insert("y".into(), serde_json::json!("v"));
        y.insert(
            "z".into(),
            serde_json::json!({"a": null, "b": [1, {"c": 2, "d": 1}]}),
        );
        assert_eq!(args_sha256(Some(&x)), args_sha256(Some(&y)));
        // An array's order still counts.
        let mut w = serde_json::Map::new();
        w.insert("l".into(), serde_json::json!([1, 2]));
        let mut v = serde_json::Map::new();
        v.insert("l".into(), serde_json::json!([2, 1]));
        assert_ne!(args_sha256(Some(&w)), args_sha256(Some(&v)));
        assert_ne!(args_sha256(Some(&a)), args_sha256(None));
        assert_eq!(args_sha256(None).len(), 64);
    }

    #[test]
    fn only_a_pass_runs() {
        assert!(Held::Pass(Uuid::nil()).refusal().is_none());
        let (e, code) = Held::Waiting("hap_x".into()).refusal().unwrap();
        assert!(e.detail.unwrap().contains("hap_x"));
        assert_eq!(code, Code::new("held"));
        assert!(Held::Denied("hap_x".into()).refusal().is_some());
        assert!(Held::Busy.refusal().is_some());
    }
}
