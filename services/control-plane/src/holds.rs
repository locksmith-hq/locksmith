//! Workspace holds: the one way a workspace is stopped, in part or in whole, until it is lifted.
//!
//! Every reason a workspace stops is a hold (`workspace_holds`, migration 0070): an admin pausing
//! every agent (`admin.agents`), a paid build's billing suspension or reached quota, a security
//! quarantine. A hold has a `key` that names its owner (`<owner>.<name>`), what it `stops`, a
//! reason shown to the workspace's people, and who placed it and when. Placing and lifting are
//! recorded in the workspace's ledger (`workspace.held`, `workspace.released`).
//!
//! What a hold stops is a list of names. The core checks three:
//!
//! * [`stop::CHANGES`]: every write in the API (`POST`, `PUT`, `PATCH`, `DELETE`) is answered
//!   `423 workspace-held`, except a short list that signs people in and out, keeps the workspace
//!   safe (revoking, blocking, pausing, removing) and lets it be unblocked
//!   ([`AppState::with_hold_exempt`] adds a paid build's own, such as paying a bill).
//! * [`stop::AGENTS`]: every agent is refused. The gateway reads it from
//!   `GET /internal/v1/agent-access` and refuses every agent request, the agent MCP endpoint
//!   included; the control plane mints no agent token, exchanges no workload token and hands the
//!   gateway no agent grants.
//! * [`stop::RELAY`]: relayed requests only (a reached quota): the gateway refuses to relay, and
//!   everything else keeps working.
//!
//! Any other name is checked by the feature that owns it, with [`Holds::stopping`].
//!
//! A hold never stops signing in, reading, export or unlock: nothing in a held workspace is lost or
//! hidden. Nor does it stop an owner from deleting the workspace; its audit log outlives the erasure. One check, [`gate`], runs in the org extractors ([`crate::auth::OrgBinding`],
//! [`crate::auth::ServiceOrgBinding`]), so every route that acts in a workspace is covered by
//! default; a lookup that fails refuses the request.

use std::sync::Arc;
use std::time::Duration;

use axum::http::Method;
use serde::Serialize;
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::app::AppState;
use crate::audit;
use crate::db::sql::{self, PgConnection, Row};
use crate::problem::{ApiError, Kind};

/// What a hold can stop that the core itself checks.
pub mod stop {
    /// Every write in the API, except [`super::changes_exempt`].
    pub const CHANGES: &str = "changes";
    /// Every agent: the gateway, the agent MCP endpoint, agent tokens and workload tokens.
    pub const AGENTS: &str = "agents";
    /// Relayed requests through the gateway only.
    pub const RELAY: &str = "relay";
}

/// Keys the core owns. Owners and admins place and lift `admin.*` holds from the API; every other
/// key belongs to the service that placed it.
pub mod key {
    /// An owner or admin paused every agent of the workspace.
    pub const ADMIN_AGENTS: &str = "admin.agents";
}

/// How long a workspace's holds are reused before they are read again. Placing or lifting a hold
/// on this instance clears it at once; another instance sees it within this time.
const CACHE_TTL: Duration = Duration::from_secs(5);
const MAX_KEY: usize = 64;
const MAX_STOP: usize = 32;
const MAX_STOPS: usize = 16;
const MAX_REASON: usize = 500;

/// One live hold on a workspace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct Hold {
    /// Who owns the hold and why: `admin.agents`, `billing.suspension`, `security.quarantine`.
    pub key: String,
    /// What it stops: `changes`, `agents`, `relay`, or a name a feature checks.
    pub stops: Vec<String>,
    /// Why, for the workspace's people.
    pub reason: String,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub placed_at: OffsetDateTime,
    /// `user`, `agent` or `service`: who placed it.
    pub placed_by: String,
}

/// A workspace's live holds, oldest first.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Holds(pub Vec<Hold>);

impl Holds {
    /// The oldest live hold that stops `name`.
    pub fn stopping(&self, name: &str) -> Option<&Hold> {
        self.0.iter().find(|h| h.stops.iter().any(|s| s == name))
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// `423 workspace-held`, with the hold's reason as the detail.
pub fn refused(hold: &Hold) -> ApiError {
    ApiError::new(Kind::WorkspaceHeld, hold.reason.clone())
}

/// The workspace's live holds, read in the caller's tenant transaction.
pub async fn active(c: &mut PgConnection, org_id: Uuid) -> sql::Result<Holds> {
    let rows = sql::query(
        "SELECT key, stops, reason, placed_at, placed_by FROM workspace_holds \
         WHERE org_id = $1 AND lifted_at IS NULL ORDER BY placed_at, key",
    )
    .bind(org_id)
    .fetch_all(c)
    .await?;
    let holds = rows
        .iter()
        .map(|r| {
            let placed_by: String = r.try_get("placed_by")?;
            Ok(Hold {
                key: r.try_get("key")?,
                stops: r.try_get("stops")?,
                reason: r.try_get("reason")?,
                placed_at: crate::api::utc(r, "placed_at")?,
                // Only the kind: the console shows who by kind, never an internal id.
                placed_by: placed_by
                    .split_once(':')
                    .map_or("service", |(kind, _)| kind)
                    .to_owned(),
            })
        })
        .collect::<sql::Result<Vec<_>>>()?;
    Ok(Holds(holds))
}

/// Whether `key` is a well-formed hold key (`<owner>.<name>`, lowercase).
pub fn valid_key(key: &str) -> bool {
    let Some((owner, name)) = key.split_once('.') else {
        return false;
    };
    key.len() <= MAX_KEY && word(owner) && word(name)
}

fn word(s: &str) -> bool {
    let mut chars = s.chars();
    chars.next().is_some_and(|c| c.is_ascii_lowercase())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

fn valid_stops(stops: &[&str]) -> bool {
    !stops.is_empty()
        && stops.len() <= MAX_STOPS
        && stops.iter().all(|s| s.len() <= MAX_STOP && word(s))
}

/// Place a hold on the workspace, or change what an existing hold with the same key stops or
/// says. Returns whether anything changed; a change is recorded in the ledger
/// (`workspace.held`) in the same transaction. The caller clears the cache
/// ([`AppState::forget_holds`]) after its transaction commits.
pub async fn place(
    c: &mut PgConnection,
    org_id: Uuid,
    key: &str,
    stops: &[&str],
    reason: &str,
    actor: ls_audit::Actor,
) -> Result<bool, ApiError> {
    if !valid_key(key) {
        return Err(ApiError::validation("a hold key is `<owner>.<name>`"));
    }
    if !valid_stops(stops) {
        return Err(ApiError::validation(
            "a hold stops between 1 and 16 names, each lowercase",
        ));
    }
    let reason = reason.trim();
    if reason.is_empty() || reason.chars().count() > MAX_REASON {
        return Err(ApiError::validation(format!(
            "a hold's reason is 1 to {MAX_REASON} characters"
        )));
    }
    let mut stops: Vec<String> = stops.iter().map(|s| (*s).to_owned()).collect();
    stops.sort();
    stops.dedup();
    let current: Option<(Vec<String>, String)> = sql::query(
        "SELECT stops, reason FROM workspace_holds \
         WHERE org_id = $1 AND key = $2 AND lifted_at IS NULL FOR UPDATE",
    )
    .bind(org_id)
    .bind(key)
    .fetch_optional(&mut *c)
    .await?
    .map(|r| Ok::<_, sql::Error>((r.try_get("stops")?, r.try_get("reason")?)))
    .transpose()?;
    match current {
        Some((ref s, ref r)) if *s == stops && r == reason => return Ok(false),
        Some(_) => {
            sql::query(
                "UPDATE workspace_holds SET stops = $3, reason = $4 \
                 WHERE org_id = $1 AND key = $2 AND lifted_at IS NULL",
            )
            .bind(org_id)
            .bind(key)
            .bind(&stops)
            .bind(reason)
            .execute(&mut *c)
            .await?;
        }
        None => {
            sql::query(
                "INSERT INTO workspace_holds (org_id, key, stops, reason, placed_by) \
                 VALUES ($1, $2, $3, $4, $5)",
            )
            .bind(org_id)
            .bind(key)
            .bind(&stops)
            .bind(reason)
            .bind(actor.to_text())
            .execute(&mut *c)
            .await?;
        }
    }
    let event = audit::workspace_hold(actor, org_id, text(key)?, Some(text(&stops.join(","))?));
    audit::append(c, org_id, &event).await?;
    Ok(true)
}

/// Lift the workspace's live hold with `key`. Returns whether there was one; lifting is recorded
/// in the ledger (`workspace.released`) in the same transaction.
pub async fn lift(
    c: &mut PgConnection,
    org_id: Uuid,
    key: &str,
    actor: ls_audit::Actor,
) -> Result<bool, ApiError> {
    if !valid_key(key) {
        return Err(ApiError::validation("a hold key is `<owner>.<name>`"));
    }
    let lifted = sql::query(
        "UPDATE workspace_holds SET lifted_at = now(), lifted_by = $3 \
         WHERE org_id = $1 AND key = $2 AND lifted_at IS NULL",
    )
    .bind(org_id)
    .bind(key)
    .bind(actor.to_text())
    .execute(&mut *c)
    .await?
    .rows_affected();
    if lifted == 0 {
        return Ok(false);
    }
    let event = audit::workspace_hold(actor, org_id, text(key)?, None);
    audit::append(c, org_id, &event).await?;
    Ok(true)
}

/// Whether `key` is an admin hold (`admin.*`), which owners and admins place and lift.
pub fn is_admin_key(key: &str) -> bool {
    key.split_once('.')
        .is_some_and(|(owner, _)| owner == "admin")
}

/// Let agents work again, for an owner or admin: take [`stop::AGENTS`] out of every admin hold
/// that stops them. A hold that stopped only agents is lifted; one that stops more keeps the rest
/// (its reason stays). Refuses with the hold's reason, changing nothing, while a hold that is not
/// an admin's stops agents: only the service that placed it lifts it. Returns whether anything
/// changed.
pub async fn resume_agents(
    c: &mut PgConnection,
    org_id: Uuid,
    actor: ls_audit::Actor,
) -> Result<bool, ApiError> {
    let holds = active(c, org_id).await?;
    let stopping: Vec<&Hold> = holds
        .0
        .iter()
        .filter(|h| h.stops.iter().any(|s| s == stop::AGENTS))
        .collect();
    if let Some(theirs) = stopping.iter().find(|h| !is_admin_key(&h.key)) {
        return Err(refused(theirs));
    }
    let mut changed = false;
    for hold in stopping {
        let rest: Vec<&str> = hold
            .stops
            .iter()
            .map(String::as_str)
            .filter(|s| *s != stop::AGENTS)
            .collect();
        changed |= if rest.is_empty() {
            lift(c, org_id, &hold.key, actor).await?
        } else {
            place(c, org_id, &hold.key, &rest, &hold.reason, actor).await?
        };
    }
    Ok(changed)
}

fn text(s: &str) -> Result<ls_audit::Text, ApiError> {
    ls_audit::Text::parse(s).map_err(|_| ApiError::validation("not printable text"))
}

/// The cached holds of each workspace, and the paths a paid build exempts from `changes`.
#[derive(Clone)]
pub struct HoldGate {
    cache: moka::sync::Cache<Uuid, Arc<Holds>>,
    exempt: Arc<Vec<Exempt>>,
}

/// A route that stays open while `changes` is stopped: `method` (any, when `None`) and a path
/// that is `path` exactly or starts with `path` followed by `/`.
#[derive(Debug, Clone)]
pub struct Exempt {
    pub method: Option<Method>,
    pub path: String,
}

impl Default for HoldGate {
    fn default() -> Self {
        Self {
            cache: moka::sync::Cache::builder()
                .max_capacity(100_000)
                .time_to_live(CACHE_TTL)
                .build(),
            exempt: Arc::new(Vec::new()),
        }
    }
}

impl HoldGate {
    /// Keep the routes of `more` open while `changes` is stopped.
    pub fn exempting(mut self, more: impl IntoIterator<Item = Exempt>) -> Self {
        let mut all = (*self.exempt).clone();
        all.extend(more);
        self.exempt = Arc::new(all);
        self
    }

    /// Read the workspace's holds again on the next check.
    pub fn forget(&self, org_id: Uuid) {
        self.cache.invalidate(&org_id);
    }

    /// The workspace's live holds, from the cache or read now. An error is never cached.
    pub async fn holds(&self, state: &AppState, org_id: Uuid) -> Result<Arc<Holds>, ApiError> {
        if let Some(h) = self.cache.get(&org_id) {
            return Ok(h);
        }
        let holds = state
            .db()
            .with_org(org_id, move |c| {
                Box::pin(async move { active(c, org_id).await })
            })
            .await
            .map_err(ApiError::from)?;
        let holds = Arc::new(holds);
        self.cache.insert(org_id, holds.clone());
        Ok(holds)
    }

    fn exempted(&self, method: &Method, path: &str) -> bool {
        self.exempt
            .iter()
            .any(|e| e.method.as_ref().is_none_or(|m| m == method) && under(path, &e.path))
    }
}

fn under(path: &str, prefix: &str) -> bool {
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Matches a path against a pattern whose `*` segments match any one segment.
fn shaped(path: &str, pattern: &str) -> bool {
    let mut p = path.trim_end_matches('/').split('/');
    let mut q = pattern.split('/');
    loop {
        match (p.next(), q.next()) {
            (None, None) => return true,
            (Some(a), Some(b)) if b == "*" || a == b => {}
            _ => return false,
        }
    }
}

/// Writes that stay open while `changes` is stopped: signing in and out, getting a locked-out
/// member signed in, the person's own settings, reading notices, and every write that makes a
/// workspace safer or lifts a hold (revoking, rotating a leaked secret, blocking, pausing,
/// removing access). Deleting the workspace is one: its rows are kept for 30 days, and no agent acts in it.
pub fn changes_exempt(method: &Method, path: &str) -> bool {
    const ANY: &[&str] = &[
        "/v1/auth",
        "/v1/oauth",
        "/v1/password-reset",
        "/v1/setup",
        "/v1/shares/check",
        "/v1/shares/open",
        "/v1/me",
        "/v1/announcements/seen",
        "/v1/notifications",
        "/v1/agent-sessions",
        "/v1/orgs/current/agent-pause",
        "/v1/orgs/current/holds",
        // Access, not a change: governed by `agents`.
        "/v1/agent-tokens",
        "/v1/workload-tokens",
        // A service account is not an agent, and what it signs in for is reading, which no hold stops. Its changes
        // still pass this gate.
        "/v1/service-account-tokens",
        // Reading, which no hold stops.
        "/v1/service-account-reads",
        // Export, which no hold stops.
        "/v1/workspace-exports",
    ];
    const SHAPED: &[(Method, &str)] = &[
        (Method::POST, "/v1/orgs"),
        (Method::DELETE, "/v1/orgs/*"),
        // Reading an invite and joining with it: the org bound is the caller's current one, not the
        // invite's, so a hold there must not stop them joining another workspace.
        (Method::POST, "/v1/invites/preview"),
        (Method::POST, "/v1/invites/accept"),
        (Method::PUT, "/v1/agents/*/block"),
        (Method::DELETE, "/v1/agents/*/block"),
        (Method::PUT, "/v1/orgs/current/members/*/agent-block"),
        (Method::DELETE, "/v1/orgs/current/members/*/agent-block"),
        (Method::DELETE, "/v1/orgs/current/members/*"),
        (Method::DELETE, "/v1/orgs/current/invites/*"),
        (Method::DELETE, "/v1/api-keys/*"),
        (Method::POST, "/v1/api-keys/revoke"),
        (Method::DELETE, "/v1/shares/*"),
        (Method::DELETE, "/v1/agents/*/grants/*"),
        (Method::DELETE, "/v1/access-grants/*"),
        (Method::DELETE, "/v1/agent-scope-grants/*"),
        (Method::DELETE, "/v1/projects/*/production-access/*"),
        (Method::POST, "/v1/mcp/clients/*/revoke"),
        (Method::DELETE, "/v1/agents/*"),
        (Method::POST, "/v1/agents/*/enrollment-secret"),
        (Method::DELETE, "/v1/workload-identities/*"),
        (Method::DELETE, "/v1/service-accounts/*"),
        (Method::DELETE, "/v1/service-accounts/*/trusts/*"),
        (Method::DELETE, "/v1/service-accounts/*/grants/*"),
        (Method::PUT, "/v1/service-accounts/*/pause"),
        (Method::DELETE, "/v1/gateway-bindings/*"),
        (Method::DELETE, "/v1/connections/*"),
        (Method::DELETE, "/v1/kubernetes-clusters/*"),
        (
            Method::POST,
            "/v1/orgs/current/members/*/password-reset-link",
        ),
        (Method::POST, "/v1/orgs/current/members/*/sign-in-pass"),
    ];
    ANY.iter().any(|p| under(path, p)) || SHAPED.iter().any(|(m, p)| m == method && shaped(path, p))
}

/// Internal routes the gateway calls only for an agent: refused while `agents` is stopped.
fn agents_internal(path: &str) -> bool {
    shaped(path, "/internal/v1/agents/*/grants")
        || under(path, "/internal/v1/mcp/agent-tool-settings")
        || under(path, "/internal/v1/mcp/agent-clients")
}

/// Internal writes that stay open while `changes` is stopped: the ledger, the gateway's own
/// reports and upkeep, which change nothing a person made.
fn changes_internal_exempt(path: &str) -> bool {
    [
        "/internal/v1/audit",
        "/internal/v1/agent-sessions",
        "/internal/v1/gateway",
        "/internal/v1/mcp/agent-calls",
        "/internal/v1/mcp/upstream-calls",
        "/internal/v1/mcp/agent-clients",
        "/internal/v1/secrets",
        "/internal/v1/service-account-reads",
        "/internal/v1/workspace-exports",
    ]
    .iter()
    .any(|p| under(path, p))
}

fn safe(method: &Method) -> bool {
    matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS)
}

/// The one check every request that acts in a workspace passes: `423 workspace-held` when a
/// live hold stops what the request does. Reads are never stopped, except the internal reads
/// that serve an agent while `agents` is stopped.
pub async fn gate(
    state: &AppState,
    org_id: Uuid,
    method: &Method,
    path: &str,
) -> Result<(), ApiError> {
    let internal = under(path, "/internal");
    let agent_read = internal && agents_internal(path);
    if safe(method) && !agent_read {
        return Ok(());
    }
    let gate = state.hold_gate();
    // A write no core stop can refuse (the ledger, sign-in, revoking, a paid build's exempt
    // routes) never reads the holds: it works even when the database is slow or down.
    let open = if internal {
        !agents_internal(path) && changes_internal_exempt(path)
    } else {
        changes_exempt(method, path) || gate.exempted(method, path)
    };
    if open {
        return Ok(());
    }
    let holds = gate.holds(state, org_id).await?;
    if holds.is_empty() {
        return Ok(());
    }
    if let Some(h) = holds.stopping(stop::AGENTS)
        && (agent_read || (internal && agents_internal(path)))
    {
        return Err(refused(h));
    }
    if safe(method) {
        return Ok(());
    }
    if let Some(h) = holds.stopping(stop::CHANGES)
        && !(internal && changes_internal_exempt(path))
    {
        return Err(refused(h));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_owner_dot_name() {
        assert!(valid_key("admin.agents"));
        assert!(valid_key("billing.suspension"));
        assert!(valid_key("security.quarantine_2"));
        assert!(!valid_key("admin"));
        assert!(!valid_key("Admin.agents"));
        assert!(!valid_key("admin.agents.more"));
        assert!(!valid_key(".agents"));
        assert!(!valid_key("admin.2fa"));
        assert!(!valid_key(&format!("a.{}", "b".repeat(70))));
    }

    #[test]
    fn stops_are_lowercase_words() {
        assert!(valid_stops(&["changes", "agents"]));
        assert!(valid_stops(&["kms_ops"]));
        assert!(!valid_stops(&[]));
        assert!(!valid_stops(&["Changes"]));
        assert!(!valid_stops(&["a,b"]));
    }

    #[test]
    fn shaped_matches_one_segment_per_star() {
        assert!(shaped("/v1/agents/ag_1/block", "/v1/agents/*/block"));
        assert!(!shaped("/v1/agents/ag_1/grants", "/v1/agents/*/block"));
        assert!(!shaped("/v1/agents/block", "/v1/agents/*/block"));
        assert!(shaped(
            "/v1/orgs/current/members/u1",
            "/v1/orgs/current/members/*"
        ));
        assert!(!shaped(
            "/v1/orgs/current/members/u1/password-reset-link",
            "/v1/orgs/current/members/*"
        ));
    }

    #[test]
    fn writes_that_keep_a_workspace_safe_stay_open() {
        let open = |m: Method, p: &str| changes_exempt(&m, p);
        assert!(open(Method::POST, "/v1/agent-sessions/revoke-all"));
        assert!(open(Method::PUT, "/v1/orgs/current/agent-pause"));
        assert!(open(Method::DELETE, "/v1/orgs/current/members/u1"));
        assert!(open(Method::PATCH, "/v1/me"));
        assert!(open(Method::POST, "/v1/orgs"));
        assert!(open(Method::POST, "/v1/invites/preview"));
        assert!(open(Method::POST, "/v1/invites/accept"));
        assert!(!open(Method::POST, "/v1/invites/other"));
        assert!(!open(Method::POST, "/v1/projects"));
        assert!(!open(Method::PATCH, "/v1/orgs/current/members/u1"));
        assert!(!open(Method::PATCH, "/v1/orgs/o1"));
        assert!(
            open(Method::DELETE, "/v1/orgs/o1"),
            "a hold never keeps an owner from deleting their workspace"
        );
        for (m, p) in [
            (Method::DELETE, "/v1/agents/a1"),
            (Method::POST, "/v1/agents/a1/enrollment-secret"),
            (Method::DELETE, "/v1/workload-identities/w1"),
            (Method::DELETE, "/v1/service-accounts/s1"),
            (Method::PUT, "/v1/service-accounts/s1/pause"),
            (Method::DELETE, "/v1/gateway-bindings/b1"),
            (Method::DELETE, "/v1/connections/c1"),
            (Method::DELETE, "/v1/kubernetes-clusters/k1"),
            (
                Method::POST,
                "/v1/orgs/current/members/u1/password-reset-link",
            ),
            (Method::POST, "/v1/orgs/current/members/u1/sign-in-pass"),
        ] {
            assert!(
                open(m.clone(), p),
                "{m} {p} revokes access or signs someone in"
            );
        }
        assert!(!open(Method::POST, "/v1/service-accounts"));
        assert!(!open(Method::PATCH, "/v1/service-accounts/s1"));
        assert!(
            !open(Method::DELETE, "/v1/service-accounts/s1/pause"),
            "resuming gives access back"
        );
        assert!(!open(Method::PATCH, "/v1/connections/c1"));
        assert!(!open(Method::POST, "/v1/kubernetes-clusters"));
        assert!(!open(Method::PUT, "/v1/gateway-bindings/b1"));
        assert!(!open(Method::POST, "/v1/agents/a1/grants"));
        assert!(!open(Method::POST, "/v1/shares"));
        assert!(
            !open(Method::POST, "/v1/mesh"),
            "a prefix is a whole segment"
        );
    }

    #[test]
    fn a_paid_build_can_exempt_its_own_routes() {
        let gate = HoldGate::default().exempting([Exempt {
            method: None,
            path: "/v1/billing".into(),
        }]);
        assert!(gate.exempted(&Method::POST, "/v1/billing/pay"));
        assert!(gate.exempted(&Method::POST, "/v1/billing"));
        assert!(!gate.exempted(&Method::POST, "/v1/billings"));
    }
}
