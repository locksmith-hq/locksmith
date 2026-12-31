//! What an agent may use now (agent data model v2, slice V4): its own grants on a key, an environment or a whole
//! project, expanded to one entry per secret, and, for a user's agent, what its user may use now (DM-3). A user's
//! agent that follows its user gets relay use of every secret its user may use, computed here and never copied; one
//! narrowed to some keys keeps only its own grants. A user's agent never reaches more than its user, whatever grants
//! it holds. Read by the gateway's grant endpoint and the console's list of an agent's keys.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use sqlx_core::row::Row as _;
use sqlx_postgres::PgConnection;
use time::OffsetDateTime;
use uuid::Uuid;

pub use super::agents::GrantMode;
use super::agents::{GrantScope, limits_from_row, optional_utc, scope_from_row};
use crate::db::sql;
use crate::policy;
use crate::problem::ApiError;
use crate::project_access::{self, GivenToAgent, ProjectAccessSource};

/// SQL that is true for an agent (`a`) someone blocked for now: the agent itself, or its person's agents.
macro_rules! agent_blocked {
    () => {
        "(coalesce(a.blocked_until > now(), false) OR EXISTS (SELECT 1 FROM memberships m \
            WHERE m.org_id = a.org_id AND m.agents_blocked_until > now() AND m.user_id = a.owner_user_id))"
    };
}
pub(super) use agent_blocked;

/// SQL that is true for an agent (`a`) the gateway refuses whatever its grants: blocked on its own, past its absolute
/// end (`agents.expires_at`), of a person whose agents are blocked (a reconnected client is a new agent, and the
/// person's block covers it too), of a person who is no longer a member, or of one whose account is suspended.
macro_rules! agent_refused {
    () => {
        "(a.blocked_until > now() OR a.expires_at <= now() \
          OR EXISTS (SELECT 1 FROM memberships m \
            WHERE m.org_id = a.org_id AND m.agents_blocked_until > now() AND m.user_id = a.owner_user_id) \
          OR EXISTS (SELECT 1 FROM users su WHERE su.id = a.owner_user_id AND su.suspended_at IS NOT NULL) \
          OR (a.owner_user_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM memberships m \
            WHERE m.org_id = a.org_id AND m.user_id = a.owner_user_id)))"
    };
}
pub(super) use agent_refused;

/// One secret an agent may use, and the grant it comes from.
#[derive(Debug, Clone)]
pub struct Reached {
    /// The grant's id: a key grant's, the environment or project grant's that covers the secret, or, for a user's
    /// agent that follows its user, [`policy::computed_grant_id`].
    pub grant_id: Uuid,
    pub secret_id: Uuid,
    pub mode: GrantMode,
    pub scope: Option<GrantScope>,
    pub expires_at: Option<OffsetDateTime>,
    /// The limits a call through it must pass, each with the grant it is on: the grant's own (agent data model v2,
    /// V5), then those of [`admin_scope_limits`], then those of the secret's environment with the environment's id in
    /// place of a grant's.
    pub limits: Vec<(Uuid, ls_agent_token::limits::Limits)>,
}

/// An agent's use of one secret through the gateway, now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayUse {
    /// When its longest-running grant ends; `None`: it has no end.
    pub expires_at: Option<OffsetDateTime>,
    /// The limits on the grant or the agent refuse it databases (a version 1 document with any rule does): no database
    /// credential may be made for it. Where they ask a person first, the gateway asked before it came here.
    pub limited: bool,
}

/// Whether the agent may use `secret_id` through the gateway now: by the same grants the gateway reads, and unless the
/// agent itself is refused ([`agent_refused`]). `None`: it may not. For a build that decides on the server before it
/// makes a credential. The caller checks what is not the agent's own: the workspace's holds (a pause of its agents is
/// one, [`crate::holds::active`]) and the session.
pub async fn relay_use(
    c: &mut PgConnection,
    source: Arc<dyn ProjectAccessSource>,
    org_id: Uuid,
    agent_id: Uuid,
    secret_id: Uuid,
) -> Result<Option<RelayUse>, ApiError> {
    let held: Vec<Reached> = reached_among(&mut *c, source, org_id, agent_id, Some(&[secret_id]))
        .await?
        .into_iter()
        .filter(|g| g.mode == GrantMode::Relay)
        .collect();
    if held.is_empty() {
        return Ok(None);
    }
    let agent = sql::query(concat!(
        "SELECT a.limits::text AS limits FROM agents a \
         WHERE a.id = $1 AND NOT coalesce(",
        agent_refused!(),
        ", false)"
    ))
    .bind(agent_id)
    .fetch_optional(c)
    .await?;
    let Some(agent) = agent else {
        return Ok(None);
    };
    let refused =
        |l: &ls_agent_token::limits::Limits| l.databases() == ls_agent_token::limits::Effect::Deny;
    let agent_limited = limits_from_row(&agent)?.is_some_and(|l| refused(&l));
    Ok(Some(RelayUse {
        // `None` (no end) outlasts every date.
        expires_at: held
            .iter()
            .map(|g| g.expires_at)
            .reduce(|a, b| a.zip(b).map(|(a, b)| a.max(b)))
            .flatten(),
        limited: agent_limited
            || held
                .iter()
                .any(|g| g.limits.iter().any(|(_, l)| refused(l))),
    }))
}

/// SQL that is true when an owner's or admin's limits on a grant of a whole environment or project (`g`) apply to the
/// relay use of the secret `s`, which is in the environment `e`: the grant covers the secret, and no owner or admin
/// set other limits on the agent's own grant of that key. Another grant alone does not take them off, because the
/// agent's own people can give one.
macro_rules! admin_scope_limit_applies {
    () => {
        "(g.secret_id IS NULL AND g.limits_by_admin AND g.limits IS NOT NULL \
          AND g.project_id = s.project_id \
          AND (g.environment_id IS NULL OR g.environment_id = s.environment_id) \
          AND (g.expires_at IS NULL OR g.expires_at > now()) \
          AND (g.includes_restricted OR NOT (s.restricted OR e.restricted)) \
          AND NOT EXISTS (SELECT 1 FROM agent_grants d WHERE d.agent_id = g.agent_id AND d.mode = 'relay' AND d.request_id IS NULL \
            AND d.secret_id = s.id AND d.limits_by_admin AND (d.expires_at IS NULL OR d.expires_at > now())))"
    };
}
pub(super) use admin_scope_limit_applies;

/// The limits [`admin_scope_limit_applies`] speaks of: the grant, a secret it covers (one of `among`, when given),
/// and its limits.
async fn admin_scope_limits(
    c: &mut PgConnection,
    agent_id: Uuid,
    among: Option<&[Uuid]>,
) -> Result<Vec<(Uuid, Uuid, ls_agent_token::limits::Limits)>, ApiError> {
    macro_rules! limits {
        ($among:literal) => {
            concat!(
                "SELECT g.id, s.id AS secret_id, g.limits::text AS limits FROM agent_grants g \
                 JOIN secrets s ON s.org_id = g.org_id AND s.project_id = g.project_id \
                 JOIN environments e ON e.org_id = s.org_id AND e.id = s.environment_id \
                 WHERE g.agent_id = $1 AND ",
                admin_scope_limit_applies!(),
                $among,
                " ORDER BY g.id"
            )
        };
    }
    let query = match among {
        None => sql::query(limits!("")).bind(agent_id),
        Some(ids) => sql::query(limits!(" AND s.id = ANY($2)"))
            .bind(agent_id)
            .bind(ids),
    };
    let rows = query.fetch_all(c).await?;
    let mut out = Vec::new();
    for r in &rows {
        if let Some(limits) = limits_from_row(r)? {
            out.push((r.try_get("id")?, r.try_get("secret_id")?, limits));
        }
    }
    Ok(out)
}

/// SQL that is true when the limits of the environment `e` hold for the agent `a`.
macro_rules! environment_limit_applies {
    () => {
        "(e.agent_limits IS NOT NULL AND (e.agent_limits_identities OR a.owner_user_id IS NOT NULL))"
    };
}
pub(super) use environment_limit_applies;

/// What the environments of `secrets` let this agent do without asking: the environment, a secret in it, and the
/// limits.
async fn environment_limits(
    c: &mut PgConnection,
    agent_id: Uuid,
    secrets: &[Uuid],
) -> Result<Vec<(Uuid, Uuid, ls_agent_token::limits::Limits)>, ApiError> {
    let rows = sql::query(concat!(
        "SELECT e.id, s.id AS secret_id, e.agent_limits::text AS limits FROM secrets s \
         JOIN environments e ON e.org_id = s.org_id AND e.id = s.environment_id \
         JOIN agents a ON a.org_id = s.org_id AND a.id = $1 \
         WHERE s.id = ANY($2) AND ",
        environment_limit_applies!()
    ))
    .bind(agent_id)
    .bind(secrets)
    .fetch_all(c)
    .await?;
    let mut out = Vec::new();
    for r in &rows {
        if let Some(limits) = limits_from_row(r)? {
            out.push((r.try_get("id")?, r.try_get("secret_id")?, limits));
        }
    }
    Ok(out)
}

/// The agent's unexpired uses, one per secret and mode, ordered by grant then secret. Runs in the caller's tenant
/// transaction.
pub async fn reached(
    c: &mut PgConnection,
    source: Arc<dyn ProjectAccessSource>,
    org_id: Uuid,
    agent_id: Uuid,
) -> Result<Vec<Reached>, ApiError> {
    reached_among(c, source, org_id, agent_id, None).await
}

/// [`reached`], looking only at the secrets of `among` (`None`: every one the agent may use). The same rules decide,
/// and the work grows with the secrets asked about, not with those the agent may use.
pub async fn reached_among(
    c: &mut PgConnection,
    source: Arc<dyn ProjectAccessSource>,
    org_id: Uuid,
    agent_id: Uuid,
    among: Option<&[Uuid]>,
) -> Result<Vec<Reached>, ApiError> {
    if among.is_some_and(<[Uuid]>::is_empty) {
        return Ok(Vec::new());
    }
    let ended = policy::ended_with_giver(
        c,
        &source,
        org_id,
        policy::Passed {
            agents: Some(&[agent_id]),
            keys: among,
        },
    )
    .await?;
    // Grants on one key, then grants on a whole environment or project expanded to one per secret there now
    // (restricted ones only when the giver managed the project; disabled ones never). Each secret appears once per mode:
    // by what the agent was given for good, whose limits hold, and then by what came from a request; in each, by a grant
    // on the key itself and then by one on the whole environment or project.
    macro_rules! held {
        ($among:literal) => {
            concat!(
        "SELECT DISTINCT ON (u.secret_id, u.mode) * FROM (SELECT \
           g.id, g.secret_id, g.mode, g.scope::text AS scope, g.expires_at, g.limits::text AS limits, \
           g.request_id IS NOT NULL AS asked, false AS whole \
         FROM agent_grants g JOIN secrets s ON s.org_id = g.org_id AND s.id = g.secret_id \
         WHERE g.agent_id = $1 AND g.id <> ALL($2) AND g.secret_id IS NOT NULL \
           AND (g.expires_at IS NULL OR g.expires_at > now())",
        $among,
        " UNION ALL SELECT g.id, s.id, 'relay', NULL, g.expires_at, g.limits::text, g.request_id IS NOT NULL, true \
         FROM agent_grants g \
         JOIN secrets s ON s.org_id = g.org_id AND s.project_id = g.project_id \
           AND (g.environment_id IS NULL OR s.environment_id = g.environment_id) \
         JOIN environments e ON e.org_id = s.org_id AND e.id = s.environment_id \
         WHERE g.agent_id = $1 AND g.id <> ALL($2) AND g.secret_id IS NULL AND (g.expires_at IS NULL OR g.expires_at > now()) \
           AND s.disabled_at IS NULL \
           AND (g.includes_restricted OR NOT (s.restricted OR e.restricted))",
        $among,
        ") u ORDER BY u.secret_id, u.mode, u.asked, u.whole, u.expires_at DESC NULLS FIRST, u.id"
            )
        };
    }
    let query = match among {
        None => sql::query(held!("")).bind(agent_id).bind(&ended),
        Some(ids) => sql::query(held!(" AND s.id = ANY($3)"))
            .bind(agent_id)
            .bind(&ended)
            .bind(ids),
    };
    let rows = query.fetch_all(&mut *c).await?;
    let mut out = rows
        .iter()
        .map(|r| {
            let grant_id = r.try_get("id")?;
            Ok(Reached {
                grant_id,
                secret_id: r.try_get("secret_id")?,
                mode: GrantMode::parse(r.try_get::<&str, _>("mode")?)?,
                scope: scope_from_row(r)?,
                expires_at: optional_utc(r, "expires_at")?,
                limits: limits_from_row(r)?
                    .map(|l| (grant_id, l))
                    .into_iter()
                    .collect(),
            })
        })
        .collect::<sql::Result<Vec<_>>>()?;
    let mut scope_limits: BTreeMap<Uuid, Vec<_>> = BTreeMap::new();
    for (grant_id, secret_id, limits) in admin_scope_limits(c, agent_id, among).await? {
        scope_limits
            .entry(secret_id)
            .or_default()
            .push((grant_id, limits));
    }
    for g in &mut out {
        let own = g.grant_id;
        let relay = g.mode == GrantMode::Relay;
        let more = scope_limits.get(&g.secret_id).into_iter().flatten();
        // Cloud credentials are a grant of their own; only a version 2 document speaks of them.
        let applies = more.filter(|(on, limits)| *on != own && (relay || limits.v >= 2));
        g.limits.extend(applies.cloned());
    }
    if let Some((reach, follows)) =
        policy::person_reach_among(c, source, org_id, agent_id, among).await?
    {
        let usable: BTreeSet<Uuid> = reach.iter().copied().collect();
        // What this agent alone was given stays its own while it lasts, whatever the user may use.
        let given: BTreeMap<Uuid, GivenToAgent> =
            project_access::given_to_agent(c, agent_id, among)
                .await?
                .into_iter()
                .map(|g| (g.secret_id, g))
                .collect();
        out.retain_mut(|g| {
            if usable.contains(&g.secret_id) {
                return true;
            }
            // It was given to use, so an old grant to hand out cloud credentials stays as useless as it was.
            let Some(own) = given
                .get(&g.secret_id)
                .filter(|_| g.mode == GrantMode::Relay)
            else {
                return false;
            };
            g.expires_at = Some(
                g.expires_at
                    .map_or(own.expires_at, |t| t.min(own.expires_at)),
            );
            true
        });
        if follows {
            // A key it holds a relay grant on of its own is that grant's to give, even once the grant has ended: an
            // ended grant keeps the key away, as a person meant by giving it an end. One that came from a request only
            // added to what was there, so its end takes nothing else away.
            let mut relayed: BTreeSet<Uuid> = sql::query_scalar(
                "SELECT secret_id FROM agent_grants \
                 WHERE agent_id = $1 AND mode = 'relay' AND secret_id IS NOT NULL AND request_id IS NULL",
            )
            .bind(agent_id)
            .fetch_all(&mut *c)
            .await?
            .into_iter()
            .collect();
            relayed.extend(
                out.iter()
                    .filter(|g| g.mode == GrantMode::Relay)
                    .map(|g| g.secret_id),
            );
            out.extend(
                reach
                    .into_iter()
                    .filter(|s| !relayed.contains(s))
                    .map(|secret_id| Reached {
                        grant_id: policy::computed_grant_id(agent_id, secret_id),
                        secret_id,
                        mode: GrantMode::Relay,
                        scope: None,
                        expires_at: None,
                        limits: Vec::new(),
                    }),
            );
        }
        let relayed: BTreeSet<Uuid> = out
            .iter()
            .filter(|g| g.mode == GrantMode::Relay)
            .map(|g| g.secret_id)
            .collect();
        out.extend(
            given
                .into_values()
                .filter(|g| !relayed.contains(&g.secret_id))
                .map(|g| Reached {
                    grant_id: g.grant_id,
                    secret_id: g.secret_id,
                    mode: GrantMode::Relay,
                    scope: None,
                    expires_at: Some(g.expires_at),
                    limits: Vec::new(),
                }),
        );
    }
    let secrets: Vec<Uuid> = out.iter().map(|g| g.secret_id).collect();
    for (environment_id, secret_id, limits) in environment_limits(c, agent_id, &secrets).await? {
        for g in out.iter_mut().filter(|g| g.secret_id == secret_id) {
            g.limits.push((environment_id, limits.clone()));
        }
    }
    out.sort_by_key(|g| (g.grant_id, g.secret_id));
    Ok(out)
}
