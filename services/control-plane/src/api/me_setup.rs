//! `GET` and `PATCH /v1/me/setup`: the caller's Locksmith Setup panel in the bound workspace (design SU-1, owner
//! 2026-12-13), kept on the server so it follows them to any browser.
//!
//! The track is picked from the caller's role on every read, so a role change needs nothing to run: owners and admins
//! get `workspace`, members `member`, and a personal workspace `personal`. Each track keeps its own row, so turning the
//! panel off on one track leaves another one on. Which steps are done is never stored here: it is read from what the
//! workspace holds. Changes are the caller's preferences, not audit events.

use axum::Json;
use axum::extract::State;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use super::extract::ApiJson;
use super::responses::{ReadErrors, WriteErrors};
use crate::app::AppState;
use crate::auth::{OrgBinding, OrgRole};
use crate::db::sql::{self, PgConnection};
use crate::problem::ApiError;

/// The most step or tour ids one row keeps.
const MAX_IDS: usize = 64;
/// The highest chapter index.
const MAX_CHAPTER: i16 = 15;

/// Which walkthrough a user gets, from their role in the workspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SetupTrack {
    /// Owners and admins: set up the workspace.
    Workspace,
    /// Members: start using Locksmith.
    Member,
    /// Members who can only view (picked from project permissions in a later slice).
    Viewer,
    /// The owner of a personal workspace.
    Personal,
}

impl SetupTrack {
    fn as_str(self) -> &'static str {
        match self {
            Self::Workspace => "workspace",
            Self::Member => "member",
            Self::Viewer => "viewer",
            Self::Personal => "personal",
        }
    }

    /// The caller's track in the bound org. Their personal org is the one their `users` row names (a row the
    /// tenant policy shows only while that org is bound).
    async fn of(
        c: &mut PgConnection,
        role: Option<OrgRole>,
        org_id: Uuid,
        user: Uuid,
    ) -> Result<Self, ApiError> {
        let personal: Option<i32> =
            sql::query_scalar("SELECT 1 FROM users WHERE id = $1 AND personal_org_id = $2")
                .bind(user)
                .bind(org_id)
                .fetch_optional(&mut *c)
                .await?;
        Ok(match role {
            _ if personal.is_some() => Self::Personal,
            Some(OrgRole::Owner | OrgRole::Admin) => Self::Workspace,
            Some(OrgRole::Member) | None => Self::Member,
        })
    }
}

/// Whether the panel is open, folded into its pill, or turned off for this track.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SetupPanel {
    Open,
    Folded,
    Off,
}

impl SetupPanel {
    fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Folded => "folded",
            Self::Off => "off",
        }
    }

    fn parse(s: &str) -> Self {
        match s {
            "folded" => Self::Folded,
            "off" => Self::Off,
            _ => Self::Open,
        }
    }
}

/// The caller's Locksmith Setup in this workspace. A user who never changed it gets the defaults.
#[derive(Debug, Serialize, ToSchema)]
pub struct SetupProgress {
    pub track: SetupTrack,
    pub panel: SetupPanel,
    /// The chapter the panel shows, counted from 0.
    pub chapter: i16,
    /// Step ids already shown done, so each tick animates once.
    pub celebrated: Vec<String>,
    /// Tour ids played to the end.
    pub tours: Vec<String>,
    /// The first time the caller opened the audit log in this workspace.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime, required = true)]
    pub audit_opened_at: Option<OffsetDateTime>,
}

/// What to change. Step and tour ids are added to what is kept, never removed, so two devices never undo each other.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PatchSetup {
    pub panel: Option<SetupPanel>,
    /// 0 to 15.
    pub chapter: Option<i16>,
    /// Step ids to add: lower-case letters, digits and `-`, up to 32 characters.
    pub celebrated: Option<Vec<String>>,
    /// Tour ids to add, spelled as step ids.
    pub tours: Option<Vec<String>>,
    /// `true` records the first time the caller opened the audit log; later calls keep that time.
    pub audit_opened: Option<bool>,
}

fn valid_id(id: &str) -> bool {
    let mut chars = id.chars();
    id.len() <= 32
        && chars.next().is_some_and(|c| c.is_ascii_lowercase())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// `kept` plus `added`, in order and without repeats; `400` past [`MAX_IDS`] or on a malformed id.
fn merged(
    kept: Vec<String>,
    added: Option<Vec<String>>,
    field: &str,
) -> Result<Vec<String>, ApiError> {
    let mut out = kept;
    for id in added.unwrap_or_default() {
        if !valid_id(&id) {
            return Err(ApiError::validation(format!(
                "`{field}` ids are lower-case letters, digits and `-`, starting with a letter, up to 32 characters"
            )));
        }
        if !out.contains(&id) {
            out.push(id);
        }
    }
    if out.len() > MAX_IDS {
        return Err(ApiError::validation(format!(
            "`{field}` keeps at most {MAX_IDS} ids"
        )));
    }
    Ok(out)
}

/// A `setup_progress` row: panel, chapter, celebrated, tours, audit_opened_at.
type Row = (
    String,
    i16,
    Vec<String>,
    Vec<String>,
    Option<OffsetDateTime>,
);

/// The caller's row for `track`, or the defaults.
async fn load(
    c: &mut PgConnection,
    org_id: Uuid,
    user: Uuid,
    track: SetupTrack,
) -> Result<SetupProgress, ApiError> {
    let row: Option<Row> = sql::query_as(
        "SELECT panel, chapter, celebrated, tours, audit_opened_at FROM setup_progress \
         WHERE org_id = $1 AND user_id = $2 AND track = $3",
    )
    .bind(org_id)
    .bind(user)
    .bind(track.as_str())
    .fetch_optional(&mut *c)
    .await?;
    Ok(match row {
        Some((panel, chapter, celebrated, tours, audit_opened_at)) => SetupProgress {
            track,
            panel: SetupPanel::parse(&panel),
            chapter,
            celebrated,
            tours,
            audit_opened_at: audit_opened_at.map(|t| t.to_offset(time::UtcOffset::UTC)),
        },
        None => SetupProgress {
            track,
            panel: SetupPanel::Open,
            chapter: 0,
            celebrated: Vec::new(),
            tours: Vec::new(),
            audit_opened_at: None,
        },
    })
}

/// `GET /v1/me/setup`
#[utoipa::path(
    get,
    path = "/v1/me/setup",
    operation_id = "get_my_setup",
    tag = "me",
    summary = "Get the caller's Locksmith Setup in this workspace",
    responses((status = 200, description = "OK", body = SetupProgress), ReadErrors),
    security(("bearer" = [])),
)]
pub async fn get(
    State(state): State<AppState>,
    org: OrgBinding,
) -> Result<Json<SetupProgress>, ApiError> {
    let user = org.user.ok_or_else(ApiError::unauthenticated)?;
    let (org_id, role) = (org.org_id, org.role);
    let progress = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let track = SetupTrack::of(c, role, org_id, user).await?;
                load(c, org_id, user, track).await
            })
        })
        .await?;
    Ok(Json(progress))
}

/// `PATCH /v1/me/setup`: change the caller's own row on their current track only.
#[utoipa::path(
    patch,
    path = "/v1/me/setup",
    operation_id = "patch_my_setup",
    tag = "me",
    summary = "Change the caller's Locksmith Setup in this workspace",
    request_body = PatchSetup,
    responses((status = 200, description = "OK", body = SetupProgress), WriteErrors),
    security(("bearer" = [])),
)]
pub async fn patch(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiJson(input): ApiJson<PatchSetup>,
) -> Result<Json<SetupProgress>, ApiError> {
    let user = org.user.ok_or_else(ApiError::unauthenticated)?;
    if input
        .chapter
        .is_some_and(|n| !(0..=MAX_CHAPTER).contains(&n))
    {
        return Err(ApiError::validation(format!(
            "`chapter` must be 0 to {MAX_CHAPTER}"
        )));
    }
    let (org_id, role) = (org.org_id, org.role);
    let progress = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let track = SetupTrack::of(c, role, org_id, user).await?;
                // Lock the row (made first when there is none) before reading it, so two devices saving at once
                // merge their ids one after the other instead of the second overwriting the first.
                sql::query(
                    "INSERT INTO setup_progress (org_id, user_id, track) VALUES ($1, $2, $3) \
                     ON CONFLICT (org_id, user_id, track) DO NOTHING",
                )
                .bind(org_id)
                .bind(user)
                .bind(track.as_str())
                .execute(&mut *c)
                .await?;
                sql::query(
                    "SELECT 1 FROM setup_progress WHERE org_id = $1 AND user_id = $2 AND track = $3 FOR UPDATE",
                )
                .bind(org_id)
                .bind(user)
                .bind(track.as_str())
                .execute(&mut *c)
                .await?;
                let now = load(c, org_id, user, track).await?;
                let panel = input.panel.unwrap_or(now.panel);
                let chapter = input.chapter.unwrap_or(now.chapter);
                let celebrated = merged(now.celebrated, input.celebrated, "celebrated")?;
                let tours = merged(now.tours, input.tours, "tours")?;
                let opened = input.audit_opened == Some(true);
                sql::query(
                    "INSERT INTO setup_progress \
                       (org_id, user_id, track, panel, chapter, celebrated, tours, audit_opened_at) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, CASE WHEN $8 THEN now() END) \
                     ON CONFLICT (org_id, user_id, track) DO UPDATE SET \
                       panel = EXCLUDED.panel, chapter = EXCLUDED.chapter, celebrated = EXCLUDED.celebrated, \
                       tours = EXCLUDED.tours, \
                       audit_opened_at = COALESCE(setup_progress.audit_opened_at, EXCLUDED.audit_opened_at), \
                       updated_at = now()",
                )
                .bind(org_id)
                .bind(user)
                .bind(track.as_str())
                .bind(panel.as_str())
                .bind(chapter)
                .bind(&celebrated)
                .bind(&tours)
                .bind(opened)
                .execute(&mut *c)
                .await?;
                load(c, org_id, user, track).await
            })
        })
        .await?;
    Ok(Json(progress))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_added_once_and_checked() {
        let kept = vec!["project".to_owned()];
        let out = merged(
            kept,
            Some(vec!["project".into(), "sign-in".into()]),
            "celebrated",
        )
        .unwrap();
        assert_eq!(out, ["project", "sign-in"]);
        assert!(merged(Vec::new(), Some(vec!["Bad".into()]), "tours").is_err());
        assert!(merged(Vec::new(), Some(vec!["9x".into()]), "tours").is_err());
        let full: Vec<String> = (0..MAX_IDS).map(|i| format!("s{i}")).collect();
        assert!(merged(full, Some(vec!["one-more".into()]), "tours").is_err());
    }
}
