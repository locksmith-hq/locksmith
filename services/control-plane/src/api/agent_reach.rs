//! What an agent may use now (agent data model v2, slice V4): its own grants on a key, an environment or a whole
//! project, expanded to one entry per secret, and, for a user's agent, what its user may use now (DM-3). A user's
//! agent that follows its user gets relay use of every secret its user may use, computed here and never copied; one
//! narrowed to some keys keeps only its own grants. A user's agent never reaches more than its user, whatever grants
//! it holds. Read by the gateway's grant endpoint and the console's list of an agent's keys.

use std::collections::BTreeSet;
use std::sync::Arc;

use sqlx_core::row::Row as _;
use sqlx_postgres::PgConnection;
use time::OffsetDateTime;
use uuid::Uuid;

use super::agents::{GrantMode, GrantScope, limits_from_row, optional_utc, scope_from_row};
use crate::db::sql;
use crate::policy;
use crate::problem::ApiError;
use crate::project_access::ProjectAccessSource;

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
    /// The grant's own limits (agent data model v2, V5); none for a key computed from its user's access.
    pub limits: Option<ls_agent_token::limits::Limits>,
}

/// The agent's unexpired uses, one per secret and mode, ordered by grant then secret. Runs in the caller's tenant
/// transaction.
pub async fn reached(
    c: &mut PgConnection,
    source: Arc<dyn ProjectAccessSource>,
    org_id: Uuid,
    agent_id: Uuid,
) -> Result<Vec<Reached>, ApiError> {
    // Grants on one key, then grants on a whole environment or project expanded to one per secret there now
    // (restricted ones only when the giver managed the project; disabled ones never), except a key the agent holds
    // on its own. Each secret appears once per mode.
    let rows = sql::query(
        "SELECT g.id, g.secret_id, g.mode, g.scope::text AS scope, g.expires_at, g.limits::text AS limits \
         FROM agent_grants g JOIN secrets s ON s.org_id = g.org_id AND s.id = g.secret_id \
         WHERE g.agent_id = $1 AND g.secret_id IS NOT NULL \
           AND (g.expires_at IS NULL OR g.expires_at > now()) \
         UNION ALL \
         (SELECT DISTINCT ON (s.id) g.id, s.id, 'relay', NULL::text, g.expires_at, g.limits::text \
         FROM agent_grants g \
         JOIN secrets s ON s.org_id = g.org_id AND s.project_id = g.project_id \
           AND (g.environment_id IS NULL OR s.environment_id = g.environment_id) \
         JOIN environments e ON e.org_id = s.org_id AND e.id = s.environment_id \
         WHERE g.agent_id = $1 AND g.secret_id IS NULL AND (g.expires_at IS NULL OR g.expires_at > now()) \
           AND s.disabled_at IS NULL \
           AND (g.includes_restricted OR NOT (s.restricted OR e.restricted)) \
           AND NOT EXISTS (SELECT 1 FROM agent_grants d WHERE d.agent_id = g.agent_id AND d.mode = 'relay' \
             AND d.secret_id = s.id AND (d.expires_at IS NULL OR d.expires_at > now())) \
         ORDER BY s.id, g.expires_at DESC NULLS FIRST)",
    )
    .bind(agent_id)
    .fetch_all(&mut *c)
    .await?;
    let mut out = rows
        .iter()
        .map(|r| {
            Ok(Reached {
                grant_id: r.try_get("id")?,
                secret_id: r.try_get("secret_id")?,
                mode: GrantMode::parse(r.try_get::<&str, _>("mode")?)?,
                scope: scope_from_row(r)?,
                expires_at: optional_utc(r, "expires_at")?,
                limits: limits_from_row(r)?,
            })
        })
        .collect::<sql::Result<Vec<_>>>()?;
    if let Some((reach, follows)) = policy::person_reach(c, source, org_id, agent_id).await? {
        let usable: BTreeSet<Uuid> = reach.iter().copied().collect();
        out.retain(|g| usable.contains(&g.secret_id));
        if follows {
            // A key it holds a relay grant on of its own is that grant's to give, even once the grant has ended: an
            // ended grant keeps the key away, as a person meant by giving it an end.
            let mut relayed: BTreeSet<Uuid> = sql::query_scalar(
                "SELECT secret_id FROM agent_grants \
                 WHERE agent_id = $1 AND mode = 'relay' AND secret_id IS NOT NULL",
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
                        limits: None,
                    }),
            );
        }
    }
    out.sort_by_key(|g| (g.grant_id, g.secret_id));
    Ok(out)
}
