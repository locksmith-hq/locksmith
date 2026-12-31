//! Authorized hub connections (change m2-hub-authorize): what a person lets an app do on the hub MCP.
//!
//! An app signs in to the hub `/mcp` through Locksmith's own OAuth server (`/v1/oauth`, the same issuer the
//! gateway's agent sign-in uses). On the Authorize page the person picks where the app may work (projects and their
//! environments) and a [`Level`] for each [`Area`] of tools. That choice is a connection (migration 0131). The hub
//! lists and runs a tool only when the connection's level for the tool's area allows it, in a place the connection
//! covers, and every tool still runs as the person, so their role at that moment applies too.
//!
//! Tokens are opaque: a code (`lshc_`), an access token (`lsh_`, one hour) and a refresh token (`lshr_`, until the
//! connection ends, replaced each time it is used: [`rotate`]). Each is the org id and 32 random bytes in base64url, so a lookup finds its workspace without a
//! scan; only its SHA-256 is stored. A connection lasts [`LASTS_DAYS`] days from the person's last authorization.

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ls_mcp_server::access::{Area, Level, Need};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::app::AppState;
use crate::authz::Permission;
use crate::authz::roles::PermissionSet;
use crate::db::sql::{self, PgConnection, Row};
use crate::oauth_clients::sha256_hex;
use crate::problem::ApiError;

/// How long an authorization lasts, in days (owner decision, 2026-12-20: set by Locksmith, not chosen).
pub const LASTS_DAYS: i64 = 60;
/// How long an access token lasts, in seconds.
pub const ACCESS_SECONDS: i64 = 3600;
/// How long, in seconds, a replaced refresh token is still answered: a client that lost the answer tries again, and
/// two processes of one app may refresh together. After that its return means a copy is in someone else's hands.
pub const REPEAT_SECONDS: i64 = 60;

/// The prefix of an authorization code for a hub connection.
pub const CODE_PREFIX: &str = "lshc_";
/// The prefix of a hub access token.
pub const ACCESS_PREFIX: &str = "lsh_";
/// The prefix of a hub refresh token.
pub const REFRESH_PREFIX: &str = "lshr_";

/// A new code or token with `prefix`, and the hash to store. `None` when the random source fails. Never logged.
pub fn mint(prefix: &str, org_id: Uuid) -> Option<(SecretString, String)> {
    let random = ls_crypto::SecretKey32::random().ok()?;
    let mut raw = zeroize::Zeroizing::new(Vec::with_capacity(48));
    raw.extend_from_slice(org_id.as_bytes());
    raw.extend_from_slice(random.expose());
    let text = format!("{prefix}{}", URL_SAFE_NO_PAD.encode(raw.as_slice()));
    let hash = sha256_hex(&text);
    Some((SecretString::from(text), hash))
}

/// The org a code or token with `prefix` was made in (routing only: not secret), or `None` when it is not one.
pub fn org_of(prefix: &str, text: &str) -> Option<Uuid> {
    if text.len() > 128 {
        return None;
    }
    let raw = URL_SAFE_NO_PAD.decode(text.strip_prefix(prefix)?).ok()?;
    if raw.len() != 48 {
        return None;
    }
    Uuid::from_slice(&raw[..16]).ok()
}

/// One environment a connection may work in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
pub struct Place {
    pub project_id: Uuid,
    pub environment_id: Uuid,
}

/// A connection as the hub checks it.
#[derive(Debug, Clone)]
pub struct HubConnection {
    pub id: Uuid,
    pub org_id: Uuid,
    pub user_id: Uuid,
    pub client_id: String,
    pub client_name: String,
    pub levels: BTreeMap<Area, Level>,
    pub places: Vec<Place>,
    pub expires_at: OffsetDateTime,
}

impl HubConnection {
    /// The connection's level in `area` (`None` when it gave none).
    pub fn level(&self, area: Area) -> Level {
        self.levels.get(&area).copied().unwrap_or(Level::None)
    }

    /// Whether a tool with this area and need may be listed and called.
    pub fn allows(&self, area: Area, need: Need) -> bool {
        self.level(area).allows(need)
    }

    /// The most the app may use of what its user holds, by the levels they gave it. A new permission joins a level here
    /// only if it opens nothing the Authorize page did not already say; a wider one needs an area of its own, so that
    /// the user authorizes the app again.
    pub fn permissions(&self) -> PermissionSet {
        let mut allowed = Vec::new();
        // Owners and admins open every project; which ones the app may touch is `places`.
        if [Area::Projects, Area::Secrets, Area::AgentSetup]
            .into_iter()
            .any(|a| self.level(a) != Level::None)
        {
            allowed.push(Permission::ProjectsAll);
        }
        if self.allows(Area::AgentAccess, Need::View) {
            allowed.push(Permission::AgentsView);
        }
        if self.allows(Area::AgentAccess, Need::Change) {
            allowed.push(Permission::AgentsStop);
        }
        // Not `AgentsGrant`: an app gives secrets to its user's own agents and to agent identities, never to another
        // user's agent.
        if self.allows(Area::AgentSetup, Need::Change) {
            allowed.extend([
                Permission::AgentsManage,
                Permission::BindingsManage,
                Permission::McpServers,
            ]);
        }
        // Not `MembersRoles`: an app invites members only.
        if self.allows(Area::Users, Need::Change) {
            allowed.push(Permission::MembersInvite);
        }
        if self.allows(Area::AuditLog, Need::View) {
            allowed.push(Permission::AuditView);
        }
        PermissionSet::of(allowed)
    }

    pub fn covers_environment(&self, project_id: Uuid, environment_id: Uuid) -> bool {
        self.places
            .iter()
            .any(|p| p.project_id == project_id && p.environment_id == environment_id)
    }

    pub fn covers_project(&self, project_id: Uuid) -> bool {
        self.places.iter().any(|p| p.project_id == project_id)
    }

    /// The connection's grants as OAuth scope tokens: `<area>:<level>` and `environment:<id>`. A step-up challenge
    /// names these with the new ones, so a client that asks for the union keeps what it had.
    pub fn scopes(&self) -> Vec<String> {
        let mut scopes: Vec<String> = self
            .levels
            .iter()
            .filter(|(_, l)| **l != Level::None)
            .map(|(a, l)| format!("{}:{}", a.as_str(), l.as_str()))
            .collect();
        scopes.extend(
            self.places
                .iter()
                .map(|p| format!("environment:{}", p.environment_id)),
        );
        scopes
    }
}

/// Levels as stored: `{"<area>": "<level>"}`, `none` left out.
pub fn levels_json(levels: &BTreeMap<Area, Level>) -> serde_json::Value {
    serde_json::Value::Object(
        levels
            .iter()
            .filter(|(_, l)| **l != Level::None)
            .map(|(a, l)| (a.as_str().to_owned(), serde_json::Value::from(l.as_str())))
            .collect(),
    )
}

/// Levels from storage. Unknown areas or levels (a later version's) are left out.
pub fn levels_from(value: &serde_json::Value) -> BTreeMap<Area, Level> {
    value
        .as_object()
        .map(|o| {
            o.iter()
                .filter_map(|(a, l)| Some((Area::parse(a)?, Level::parse(l.as_str()?)?)))
                .collect()
        })
        .unwrap_or_default()
}

/// The connection `id` in the bound org, active or not (`None` when there is no such row). It is not active while the
/// account of who authorized it is suspended.
pub async fn load(
    c: &mut PgConnection,
    id: Uuid,
) -> Result<Option<(HubConnection, bool)>, ApiError> {
    let row = sql::query(
        "SELECT id, org_id, user_id, client_id, client_name, levels::text AS levels, expires_at, \
                (revoked_at IS NULL AND expires_at > now() AND NOT EXISTS (SELECT 1 FROM users u \
                   WHERE u.id = hub_connections.user_id AND u.suspended_at IS NOT NULL)) AS active \
         FROM hub_connections WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(&mut *c)
    .await?;
    let Some(row) = row else { return Ok(None) };
    let places = places_of(c, id).await?;
    let levels: String = row.try_get("levels")?;
    let levels: serde_json::Value = serde_json::from_str(&levels).unwrap_or_default();
    Ok(Some((
        HubConnection {
            id: row.try_get("id")?,
            org_id: row.try_get("org_id")?,
            user_id: row.try_get("user_id")?,
            client_id: row.try_get("client_id")?,
            client_name: row.try_get("client_name")?,
            levels: levels_from(&levels),
            places,
            expires_at: row.try_get("expires_at")?,
        },
        row.try_get("active")?,
    )))
}

async fn places_of(c: &mut PgConnection, id: Uuid) -> Result<Vec<Place>, ApiError> {
    let rows = sql::query(
        "SELECT project_id, environment_id FROM hub_connection_places WHERE connection_id = $1 \
         ORDER BY project_id, environment_id",
    )
    .bind(id)
    .fetch_all(&mut *c)
    .await?;
    rows.iter()
        .map(|r| {
            Ok(Place {
                project_id: r.try_get("project_id")?,
                environment_id: r.try_get("environment_id")?,
            })
        })
        .collect()
}

/// Replace the connection's places. Each must be an environment of its project in the bound org (the foreign key
/// refuses one that is not); the caller has already checked the person may see it.
pub async fn set_places(
    c: &mut PgConnection,
    org_id: Uuid,
    id: Uuid,
    places: &[Place],
) -> Result<(), ApiError> {
    sql::query("DELETE FROM hub_connection_places WHERE connection_id = $1")
        .bind(id)
        .execute(&mut *c)
        .await?;
    for p in places {
        sql::query(
            "INSERT INTO hub_connection_places (org_id, connection_id, project_id, environment_id) \
             VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING",
        )
        .bind(org_id)
        .bind(id)
        .bind(p.project_id)
        .bind(p.environment_id)
        .execute(&mut *c)
        .await?;
    }
    Ok(())
}

/// Add every environment of `project_id` to the connection: a project the app made itself is one it may work in.
pub async fn add_project(
    c: &mut PgConnection,
    org_id: Uuid,
    id: Uuid,
    project_id: Uuid,
) -> Result<(), ApiError> {
    sql::query(
        "INSERT INTO hub_connection_places (org_id, connection_id, project_id, environment_id) \
         SELECT $1, $2, project_id, id FROM environments WHERE project_id = $3 ON CONFLICT DO NOTHING",
    )
    .bind(org_id)
    .bind(id)
    .bind(project_id)
    .execute(&mut *c)
    .await?;
    Ok(())
}

/// Add one environment to the connection: an environment the app added to a project it works in.
pub async fn add_environment(
    c: &mut PgConnection,
    org_id: Uuid,
    id: Uuid,
    place: Place,
) -> Result<(), ApiError> {
    sql::query(
        "INSERT INTO hub_connection_places (org_id, connection_id, project_id, environment_id) \
         VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING",
    )
    .bind(org_id)
    .bind(id)
    .bind(place.project_id)
    .bind(place.environment_id)
    .execute(&mut *c)
    .await?;
    Ok(())
}

/// The active connection behind access token `token`, or `None` for a token that is unknown, expired or revoked, or
/// whose connection ended. `403` account-suspended while its user's account is. Marks the connection used.
pub async fn by_access_token(
    state: &AppState,
    token: &str,
) -> Result<Option<HubConnection>, ApiError> {
    let Some(org_id) = org_of(ACCESS_PREFIX, token) else {
        return Ok(None);
    };
    let hash = sha256_hex(token);
    state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                let id: Option<Uuid> = sql::query_scalar(
                    "SELECT connection_id FROM hub_connection_tokens \
                     WHERE token_hash = $1 AND kind = 'access' AND revoked_at IS NULL AND expires_at > now()",
                )
                .bind(hash)
                .fetch_optional(&mut *c)
                .await?;
                let Some(id) = id else { return Ok(None) };
                match load(c, id).await? {
                    Some((conn, true)) => {
                        sql::query(
                            "UPDATE hub_connections SET last_used_at = now() WHERE id = $1 \
                             AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute')",
                        )
                        .bind(id)
                        .execute(&mut *c)
                        .await?;
                        Ok::<_, ApiError>(Some(conn))
                    }
                    Some((conn, false)) => {
                        crate::account_suspension::refuse(c, conn.user_id).await?;
                        Ok(None)
                    }
                    None => Ok(None),
                }
            })
        })
        .await
}

/// A new access token and refresh token for connection `id`, in the sign-in `sign_in` (one code exchange and every
/// token that follows from it). The refresh token lasts until the connection ends or it is used.
pub async fn issue_tokens(
    c: &mut PgConnection,
    org_id: Uuid,
    id: Uuid,
    sign_in: Uuid,
) -> Result<(SecretString, SecretString), ApiError> {
    let (access, access_hash) = mint(ACCESS_PREFIX, org_id)
        .ok_or_else(|| ApiError::bare(crate::problem::Kind::Internal))?;
    sql::query(
        "INSERT INTO hub_connection_tokens (org_id, connection_id, kind, token_hash, sign_in_id, expires_at) \
         SELECT $1, $2, 'access', $3, $4, least(now() + make_interval(secs => $5), expires_at) \
         FROM hub_connections WHERE id = $2",
    )
    .bind(org_id)
    .bind(id)
    .bind(access_hash)
    .bind(sign_in)
    .bind(ACCESS_SECONDS as f64)
    .execute(&mut *c)
    .await?;
    let (refresh, refresh_hash) = mint(REFRESH_PREFIX, org_id)
        .ok_or_else(|| ApiError::bare(crate::problem::Kind::Internal))?;
    sql::query(
        "INSERT INTO hub_connection_tokens (org_id, connection_id, kind, token_hash, sign_in_id, expires_at) \
         SELECT $1, $2, 'refresh', $3, $4, expires_at FROM hub_connections WHERE id = $2",
    )
    .bind(org_id)
    .bind(id)
    .bind(refresh_hash)
    .bind(sign_in)
    .execute(&mut *c)
    .await?;
    Ok((access, refresh))
}

/// What a presented refresh token came to.
pub enum Rotation {
    /// The next access and refresh token. The one presented is replaced.
    Next(HubConnection, SecretString, SecretString),
    /// Unknown, expired, revoked, of an ended connection, or given to another client.
    Refused,
    /// It was replaced more than [`REPEAT_SECONDS`] ago, so every token of its sign-in was just revoked. The caller
    /// must commit.
    Reused(HubConnection),
}

/// Exchange the refresh token with `hash` for the next ones. The connection's row is locked first, so of two uses of
/// one token the second sees the first, and nothing is issued past a revocation.
pub async fn rotate(
    c: &mut PgConnection,
    org_id: Uuid,
    hash: &str,
    client_id: Option<&str>,
) -> Result<Rotation, ApiError> {
    let id: Option<Uuid> = sql::query_scalar(
        "SELECT id FROM hub_connections WHERE id = \
           (SELECT connection_id FROM hub_connection_tokens WHERE token_hash = $1 AND kind = 'refresh') \
         FOR UPDATE",
    )
    .bind(hash)
    .fetch_optional(&mut *c)
    .await?;
    let Some(id) = id else {
        return Ok(Rotation::Refused);
    };
    let Some((conn, active)) = load(c, id).await? else {
        return Ok(Rotation::Refused);
    };
    if !active {
        // The app keeps its refresh token, which works again once the suspension is lifted.
        crate::account_suspension::refuse(c, conn.user_id).await?;
        return Ok(Rotation::Refused);
    }
    if client_id.is_some_and(|presented| presented != conn.client_id) {
        return Ok(Rotation::Refused);
    }
    let row = sql::query(
        "SELECT id, coalesce(sign_in_id, id) AS sign_in, \
                coalesce(replaced_at < now() - make_interval(secs => $2), false) AS reused \
         FROM hub_connection_tokens \
         WHERE token_hash = $1 AND kind = 'refresh' AND revoked_at IS NULL AND expires_at > now()",
    )
    .bind(hash)
    .bind(REPEAT_SECONDS as f64)
    .fetch_optional(&mut *c)
    .await?;
    let Some(row) = row else {
        return Ok(Rotation::Refused);
    };
    let token: Uuid = row.try_get("id")?;
    let sign_in: Uuid = row.try_get("sign_in")?;
    if row.try_get("reused")? {
        sql::query(
            "UPDATE hub_connection_tokens SET revoked_at = now() \
             WHERE connection_id = $1 AND coalesce(sign_in_id, id) = $2 AND revoked_at IS NULL",
        )
        .bind(id)
        .bind(sign_in)
        .execute(&mut *c)
        .await?;
        return Ok(Rotation::Reused(conn));
    }
    sql::query(
        "UPDATE hub_connection_tokens SET replaced_at = coalesce(replaced_at, now()) WHERE id = $1",
    )
    .bind(token)
    .execute(&mut *c)
    .await?;
    let (access, refresh) = issue_tokens(c, org_id, id, sign_in).await?;
    Ok(Rotation::Next(conn, access, refresh))
}

/// End connection `id` now: its tokens stop working on their next use.
pub async fn revoke(c: &mut PgConnection, id: Uuid) -> Result<bool, ApiError> {
    let done = sql::query(
        "UPDATE hub_connections SET revoked_at = now(), updated_at = now() \
         WHERE id = $1 AND revoked_at IS NULL",
    )
    .bind(id)
    .execute(&mut *c)
    .await?
    .rows_affected();
    sql::query("UPDATE hub_connection_tokens SET revoked_at = now() WHERE connection_id = $1 AND revoked_at IS NULL")
        .bind(id)
        .execute(&mut *c)
        .await?;
    Ok(done > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_carry_their_org_and_prefix() {
        let org = Uuid::now_v7();
        let (t, h) = mint(ACCESS_PREFIX, org).unwrap();
        let text = secrecy::ExposeSecret::expose_secret(&t);
        assert!(text.starts_with(ACCESS_PREFIX));
        assert_eq!(org_of(ACCESS_PREFIX, text), Some(org));
        assert_eq!(org_of(REFRESH_PREFIX, text), None);
        assert_eq!(h, sha256_hex(text));
        assert_eq!(org_of(ACCESS_PREFIX, "lsh_short"), None);
    }

    #[test]
    fn levels_round_trip_and_none_is_left_out() {
        let levels = BTreeMap::from([
            (Area::Projects, Level::Change),
            (Area::Secrets, Level::ChangeOnly),
            (Area::AuditLog, Level::None),
        ]);
        let v = levels_json(&levels);
        assert_eq!(
            v,
            serde_json::json!({"projects": "change", "secrets": "change_only"})
        );
        let back = levels_from(&v);
        assert_eq!(back.get(&Area::Projects), Some(&Level::Change));
        assert_eq!(back.get(&Area::AuditLog), None);
        assert!(
            levels_from(&serde_json::json!({"later_area": "view", "secrets": "write"})).is_empty()
        );
    }
}
