//! Workspace limits on authorized hub apps (change m2-hub-limits, migration 0134).
//!
//! An owner or admin of a workspace with the paid `mcp_app_limits` feature (Team) sets the most each area of hub
//! tools may reach, and a separate, usually lower, most for production environments. The open build reads the row
//! and enforces it everywhere an app's access is decided: the Authorize page offers nothing above it, Authorize
//! refuses more, the step-up challenge never asks for what it forbids, and every call is checked against it (the
//! production limit when the call names a production environment). A workspace without a row has no limit, and a
//! row that exists stays enforced when the plan ends. Writing the row is the paid part.

use std::collections::{BTreeMap, BTreeSet};

use ls_mcp_server::access::{Area, Level, Need};
use serde::Serialize;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::db::sql::{self, PgConnection, Row};
use crate::problem::{ApiError, Kind};

/// The most `area` may reach under both `a` and `b`. `view` and `change_only` share only `none`.
pub fn meet(a: Level, b: Level) -> Level {
    if a.within(b) {
        a
    } else if b.within(a) {
        b
    } else {
        Level::None
    }
}

/// A workspace's limits. An area left out has no limit.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Limits {
    pub levels: BTreeMap<Area, Level>,
    pub production: BTreeMap<Area, Level>,
    /// Changes in production wait for a person to approve them (Enterprise, `mcp_change_approvals`).
    pub approve_production: bool,
    /// Changes in these areas wait for a person to approve them, anywhere (Enterprise).
    pub approve_areas: BTreeSet<Area>,
}

impl Limits {
    /// The most `area` may reach (in a production environment when `production`).
    pub fn cap(&self, area: Area, production: bool) -> Level {
        let normal = self.levels.get(&area).copied().unwrap_or(Level::Change);
        if production {
            meet(
                normal,
                self.production.get(&area).copied().unwrap_or(Level::Change),
            )
        } else {
            normal
        }
    }

    /// Whether a tool with `area` and `need` may run (in a production environment when `production`).
    pub fn allows(&self, area: Area, need: Need, production: bool) -> bool {
        self.cap(area, production).allows(need)
    }

    /// Whether a call in `area` that needs `need` waits for a person to approve it (only changes do).
    pub fn needs_approval(&self, area: Area, need: Need, production: bool) -> bool {
        need == Need::Change
            && ((production && self.approve_production) || self.approve_areas.contains(&area))
    }

    /// The levels `role` may authorize in `area`, within the workspace limit.
    pub fn levels_for(&self, area: Area, role: ls_mcp_server::access::Role) -> Vec<Level> {
        let cap = self.cap(area, false);
        area.levels_for(role)
            .into_iter()
            .filter(|l| l.within(cap))
            .collect()
    }
}

/// Levels as the API and the table hold them: `{"<area>": "<level>"}`, `none` kept (it is a limit).
pub fn to_json(levels: &BTreeMap<Area, Level>) -> serde_json::Value {
    serde_json::Value::Object(
        levels
            .iter()
            .map(|(a, l)| (a.as_str().to_owned(), serde_json::Value::from(l.as_str())))
            .collect(),
    )
}

/// Levels from the table or a request. Unknown areas or levels are an error for a request (`strict`) and left out
/// when read back (a later version's).
pub fn from_json(
    value: &serde_json::Value,
    strict: bool,
) -> Result<BTreeMap<Area, Level>, ApiError> {
    let Some(o) = value.as_object() else {
        return Err(ApiError::validation(
            "levels must be an object of area to level",
        ));
    };
    let mut out = BTreeMap::new();
    for (a, l) in o {
        match (Area::parse(a), l.as_str().and_then(Level::parse)) {
            (Some(a), Some(l)) => {
                out.insert(a, l);
            }
            _ if strict => return Err(ApiError::validation("unknown area or level in limits")),
            _ => {}
        }
    }
    Ok(out)
}

/// Area names as the API and the table hold them: `["secrets", ...]`.
pub fn areas_to_json(areas: &BTreeSet<Area>) -> serde_json::Value {
    serde_json::Value::Array(
        areas
            .iter()
            .map(|a| serde_json::Value::from(a.as_str()))
            .collect(),
    )
}

/// Area names from the table or a request. Unknown names are an error for a request (`strict`) and left out when
/// read back.
pub fn areas_from_json(
    value: &serde_json::Value,
    strict: bool,
) -> Result<BTreeSet<Area>, ApiError> {
    let Some(a) = value.as_array() else {
        return Err(ApiError::validation("areas must be a list of area names"));
    };
    let mut out = BTreeSet::new();
    for v in a {
        match v.as_str().and_then(Area::parse) {
            Some(area) => {
                out.insert(area);
            }
            None if strict => return Err(ApiError::validation("unknown area in approve_areas")),
            None => {}
        }
    }
    Ok(out)
}

/// The bound workspace's limits (none set: no limit).
pub async fn load(c: &mut PgConnection) -> Result<Limits, ApiError> {
    let row = sql::query(
        "SELECT levels::text AS levels, production_levels::text AS production, approve_production, \
           approve_areas::text AS approve_areas FROM hub_access_limits WHERE org_id = current_org_id()",
    )
    .fetch_optional(&mut *c)
    .await?;
    let Some(row) = row else {
        return Ok(Limits::default());
    };
    let parse = |s: String| serde_json::from_str::<serde_json::Value>(&s).unwrap_or_default();
    Ok(Limits {
        levels: from_json(&parse(row.try_get("levels")?), false)?,
        production: from_json(&parse(row.try_get("production")?), false)?,
        approve_production: row.try_get("approve_production")?,
        approve_areas: areas_from_json(&parse(row.try_get("approve_areas")?), false)?,
    })
}

/// The limits of workspace `org_id`, read in its own transaction.
pub async fn for_org(state: &crate::app::AppState, org_id: Uuid) -> Result<Limits, ApiError> {
    state
        .db()
        .with_org(org_id, |c| Box::pin(async move { load(c).await }))
        .await
}

/// Whether `environment_id` is a production environment of the bound workspace (an unknown one is not).
pub async fn is_production(c: &mut PgConnection, environment_id: Uuid) -> Result<bool, ApiError> {
    Ok(
        sql::query_scalar::<_, bool>("SELECT production FROM environments WHERE id = $1")
            .bind(environment_id)
            .fetch_optional(&mut *c)
            .await?
            .unwrap_or(false),
    )
}

/// Whether hub tool `tool` called with `args` acts in production in the bound workspace `org_id`: it names a production
/// environment, makes or marks one (`production: true`, or a new project whose default environments include one), or
/// revokes a grant in one (an environment grant in a production environment, or a project-wide grant on a project that
/// has a production environment). The step-up check and the call itself both use this, so the step-up never asks for
/// a level the production limit then refuses.
pub async fn production_of(
    c: &mut PgConnection,
    org_id: Uuid,
    tool: &str,
    args: Option<&serde_json::Map<String, serde_json::Value>>,
) -> Result<bool, ApiError> {
    let empty = serde_json::Map::new();
    let args = args.unwrap_or(&empty);
    if args.get("production").and_then(serde_json::Value::as_bool) == Some(true) {
        return Ok(true);
    }
    let id = |name: &str| {
        args.get(name)
            .and_then(serde_json::Value::as_str)
            .and_then(|s| Uuid::try_parse(s).ok())
    };
    match tool {
        "create_project" => {
            // The list a new project gets (the built-in one, with production, when none is set).
            return Ok(crate::api::default_environments::current(c, org_id)
                .await?
                .iter()
                .any(|e| e.production));
        }
        "revoke_grant" => {
            let Some(grant) = id("grant_id") else {
                return Ok(false);
            };
            return Ok(sql::query_scalar::<_, bool>(
                "SELECT EXISTS (SELECT 1 FROM agent_grants g JOIN environments e \
                   ON (g.environment_id IS NOT NULL AND e.id = g.environment_id) \
                   OR (g.environment_id IS NULL AND e.project_id = g.project_id) \
                 WHERE g.id = $1 AND e.production)",
            )
            .bind(grant)
            .fetch_one(&mut *c)
            .await?);
        }
        _ => {}
    }
    match id("environment_id") {
        Some(env) => is_production(c, env).await,
        None => Ok(false),
    }
}

/// The refusal of a call the workspace's limits forbid. Authorizing again does not help, so it names who can.
pub fn over_limit(production: bool) -> ApiError {
    ApiError::new(
        Kind::Forbidden,
        if production {
            "this workspace does not let apps do this in production; an owner or admin can change the limit in \
             Connect AI tools"
        } else {
            "this workspace does not let apps do this; an owner or admin can change the limit in Connect AI tools"
        },
    )
}

/// The limits as the API shows them.
#[derive(Debug, Serialize, ToSchema)]
pub struct LimitsView {
    /// Area to the most it may reach; an area left out has no limit.
    #[schema(value_type = Object)]
    pub levels: serde_json::Value,
    /// The same in production environments.
    #[schema(value_type = Object)]
    pub production_levels: serde_json::Value,
    /// Changes in production wait for a person to approve them (Enterprise).
    pub approve_production: bool,
    /// Areas whose changes wait for a person to approve them, anywhere (Enterprise).
    #[schema(value_type = Vec<String>)]
    pub approve_areas: serde_json::Value,
}

impl From<&Limits> for LimitsView {
    fn from(l: &Limits) -> Self {
        Self {
            levels: to_json(&l.levels),
            production_levels: to_json(&l.production),
            approve_production: l.approve_production,
            approve_areas: areas_to_json(&l.approve_areas),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn meet_takes_the_lower_and_view_and_change_only_share_none() {
        assert_eq!(meet(Level::Change, Level::View), Level::View);
        assert_eq!(meet(Level::View, Level::ChangeOnly), Level::None);
        assert_eq!(meet(Level::ChangeOnly, Level::Change), Level::ChangeOnly);
        assert_eq!(meet(Level::None, Level::Change), Level::None);
    }

    #[test]
    fn production_is_capped_by_both() {
        let mut l = Limits::default();
        l.levels.insert(Area::Secrets, Level::View);
        l.production.insert(Area::Projects, Level::View);
        assert_eq!(l.cap(Area::Secrets, false), Level::View);
        assert_eq!(l.cap(Area::Secrets, true), Level::View);
        assert_eq!(l.cap(Area::Projects, false), Level::Change);
        assert_eq!(l.cap(Area::Projects, true), Level::View);
        assert!(!l.allows(Area::Projects, Need::Change, true));
        assert!(l.allows(Area::Projects, Need::Change, false));
    }

    #[test]
    fn only_changes_in_production_or_chosen_areas_wait() {
        let mut l = Limits {
            approve_production: true,
            ..Limits::default()
        };
        l.approve_areas.insert(Area::AgentAccess);
        assert!(l.needs_approval(Area::Projects, Need::Change, true));
        assert!(!l.needs_approval(Area::Projects, Need::Change, false));
        assert!(!l.needs_approval(Area::Projects, Need::View, true));
        assert!(l.needs_approval(Area::AgentAccess, Need::Change, false));
        assert!(!l.needs_approval(Area::AgentAccess, Need::View, false));
        assert!(!Limits::default().needs_approval(Area::Secrets, Need::Change, true));
        let v = serde_json::json!(["secrets", "nope"]);
        assert!(areas_from_json(&v, true).is_err());
        assert_eq!(areas_from_json(&v, false).unwrap().len(), 1);
    }

    #[test]
    fn requests_with_unknown_names_are_refused_and_stored_ones_skipped() {
        let v = serde_json::json!({"secrets": "view", "nope": "change"});
        assert!(from_json(&v, true).is_err());
        assert_eq!(from_json(&v, false).unwrap().len(), 1);
    }
}
