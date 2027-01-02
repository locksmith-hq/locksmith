//! Members and invites of the bound org (T6).
//!
//! Every write runs in one tenant transaction and appends its ledger event before that
//! transaction commits, so no action succeeds unaudited (T6 decision 8). Writes need a signed-in
//! person: the dev header names an org but nobody to hold accountable, so it is refused as
//! unauthenticated.
//!
//! The role rules ("Roles and the last owner"): an owner manages everyone; an admin manages
//! admins and members but never touches an owner nor makes one; a member manages nobody. An org
//! always keeps at least one owner. A member whose extra role lets them remove users acts only on
//! members who hold nothing they lack ([`may_act_on`]).

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use ls_audit::Text;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::agents::no_store;
use super::extract::{ApiJson, ApiPath, ApiQuery};
use super::responses::{DeleteErrors, ListErrors, ReadErrors, WriteErrors};
use super::{PageParams, Paged, all, one, resolve, utc};
use crate::agent_rights;
use crate::app::AppState;
use crate::audit;
use crate::auth::{HumanSession, OrgBinding, OrgRole};
use crate::authz::Permission;
use crate::authz::roles::{Held, Roles};
use crate::db::bind_org;
use crate::db::sql::{self, PgConnection, Row};
use crate::invite_token::{InviteToken, PresentedInvite, TokenHash};
use crate::notify::told;
use crate::plans;
use crate::problem::{ApiError, Kind};
use crate::project_access::{Access, Caller, InviteAccess, InviteProjectRole, ProjectRole};
use crate::public_id::Kind as PublicKind;
use crate::second_step;

/// A member's columns, read from `memberships m` joined to `users u`.
macro_rules! member_cols {
    () => {
        "SELECT m.user_id, u.public_id AS user_public_id, u.email, u.display_name, u.avatar, m.role, m.created_at, \
         coalesce(m.agents_blocked_until > now(), false) AS agents_blocked, \
         CASE WHEN m.agents_blocked_until > now() AND isfinite(m.agents_blocked_until) \
           THEN m.agents_blocked_until END AS agents_blocked_until "
    };
}

macro_rules! invite_cols {
    () => {
        "id, public_id, email, role, invited_by, \
         (SELECT u.public_id FROM users u WHERE u.id = invited_by) AS invited_by_public_id, \
         created_at, expires_at, accepted_at, revoked_at, \
         (SELECT coalesce(jsonb_agg(g.public_id ORDER BY g.name), '[]'::jsonb) FROM groups g \
            WHERE g.id::text IN (SELECT jsonb_array_elements_text(access -> 'groups')))::text AS access_groups, \
         (SELECT coalesce(jsonb_agg(jsonb_build_object('project_id', p.public_id, 'role', x ->> 'role') \
            ORDER BY p.name), '[]'::jsonb) \
            FROM jsonb_array_elements(coalesce(access -> 'projects', '[]'::jsonb)) x \
            JOIN projects p ON p.id::text = x ->> 'project')::text AS access_projects"
    };
}

mod accept;
mod change;
mod invite_mail;
mod invites;

pub use accept::*;
pub use change::*;
pub(crate) use invite_mail::*;
pub use invites::*;

/// The longest address an invite takes (RFC 5321 path limit).
const MAX_EMAIL_CHARS: usize = 254;

/// One member of the bound org. `email` is null for an identity whose issuer gave none.
#[derive(Debug, Serialize, ToSchema)]
pub struct Member {
    /// The user's public id (`usr_` and 14 characters).
    pub user_id: String,
    /// The user's internal id: for paging and the server's own checks, never sent.
    #[serde(skip)]
    pub(crate) key: Uuid,
    #[schema(required = true)]
    pub email: Option<String>,
    /// The name the user chose on their settings page; null until they set one.
    #[schema(required = true)]
    pub display_name: Option<String>,
    /// The user's picture as an image data URL (PNG, JPEG or WebP); null when they have none.
    #[schema(required = true)]
    pub avatar: Option<String>,
    pub role: OrgRole,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub created_at: OffsetDateTime,
    /// Whether an owner or admin blocked this person's agents: every agent they connected is
    /// refused, and they cannot connect a new one, until `agents_blocked_until`.
    pub agents_blocked: bool,
    /// When the block on their agents ends; `null` when it lasts until someone unblocks them, and
    /// when they are not blocked.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime, required = true)]
    pub agents_blocked_until: Option<OffsetDateTime>,
    /// The groups the member is in, by name. Read on every plan: a workspace without the
    /// `groups` feature lists the groups it kept (often none) but cannot change them.
    pub groups: Vec<MemberGroup>,
    /// The projects they can open by a project role, a group or a grant, by name. Only in the list, for a caller who may
    /// view members, and only where members open the projects they were added to; owners and admins open every project.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project_names: Option<Vec<String>>,
}

/// A group a member is in.
#[derive(Debug, Serialize, ToSchema)]
pub struct MemberGroup {
    pub id: Uuid,
    pub name: String,
}

/// One project a member can open, and how.
#[derive(Debug, Serialize, ToSchema)]
pub struct MemberProject {
    pub project_id: Uuid,
    pub name: String,
    /// Their role on the project (directly, through a group, or as a workspace owner or admin);
    /// null when they open it only through keys or environments given to them.
    #[schema(required = true)]
    pub role: Option<ProjectRole>,
    /// Whether keys or environments of the project were given to them or to one of their groups.
    pub granted: bool,
}

/// One member, with the projects they can open.
#[derive(Debug, Serialize, ToSchema)]
pub struct MemberDetail {
    #[serde(flatten)]
    pub member: Member,
    /// The projects they can open, by name, as the API enforces it for them.
    pub projects: Vec<MemberProject>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PatchMember {
    pub role: OrgRole,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewInvite {
    /// Trimmed and lower-cased before it is checked: an invite is bound to that exact form.
    pub email: String,
    pub role: OrgRole,
    /// Groups (public ids) the user joins when they accept. Needs groups and project roles in the plan and the build;
    /// otherwise a non-empty list is refused.
    #[serde(default)]
    pub groups: Vec<String>,
    /// Roles on single projects the user gets when they accept, one per project. Same condition as `groups`.
    #[serde(default)]
    pub projects: Vec<InviteProject>,
}

/// An invite as it is listed: never its token, nor the token's hash.
#[derive(Debug, Serialize, ToSchema)]
pub struct Invite {
    /// The invite's public id (`inv_` and 14 characters).
    pub id: String,
    /// The invite's internal id: for paging and the ledger, never sent.
    #[serde(skip)]
    pub(crate) key: Uuid,
    pub email: String,
    pub role: OrgRole,
    /// Public id of the user who sent it; null once they are no longer a member of the org.
    #[schema(required = true)]
    pub invited_by: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub expires_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime, required = true)]
    pub accepted_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime, required = true)]
    pub revoked_at: Option<OffsetDateTime>,
    /// The groups (public ids) the user joins when they accept; a group deleted since is left out.
    pub groups: Vec<String>,
    /// The project roles the user gets when they accept; a project deleted since is left out.
    pub projects: Vec<InviteProject>,
}

/// The create response: the only place the invite token is ever returned (T6 decision 3). No
/// `Debug`: it carries the token.
#[derive(Serialize, ToSchema)]
pub struct InviteCreated {
    pub invite: Invite,
    /// Shown only in this response; only its hash is stored.
    #[schema(value_type = String, format = Password, read_only)]
    pub token: InviteToken,
    /// The link was emailed to the invited address (a server that sends email). The inviter can still
    /// pass it on themselves.
    pub emailed: bool,
}

/// The token travels in the body, never a query string, so it stays out of access logs. No
/// `Debug`.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AcceptInvite {
    #[schema(value_type = String, format = Password, write_only)]
    pub token: PresentedInvite,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AcceptedInvite {
    /// The joined org's public id.
    pub org_id: String,
    pub role: OrgRole,
}

fn role_col(r: &sql::PgRow, column: &str) -> sql::Result<OrgRole> {
    OrgRole::parse(r.try_get(column)?).ok_or_else(|| sql::Error::Decode("unknown org role".into()))
}

fn utc_opt(r: &sql::PgRow, column: &str) -> sql::Result<Option<OffsetDateTime>> {
    Ok(r.try_get::<Option<OffsetDateTime>, _>(column)?
        .map(|t| t.to_offset(time::UtcOffset::UTC)))
}

fn invite_from_row(r: &sql::PgRow) -> sql::Result<Invite> {
    Ok(Invite {
        id: r.try_get("public_id")?,
        key: r.try_get("id")?,
        email: r.try_get("email")?,
        role: role_col(r, "role")?,
        invited_by: r.try_get("invited_by_public_id")?,
        created_at: utc(r, "created_at")?,
        expires_at: utc(r, "expires_at")?,
        accepted_at: utc_opt(r, "accepted_at")?,
        revoked_at: utc_opt(r, "revoked_at")?,
        groups: json_col(r, "access_groups")?,
        projects: json_col(r, "access_projects")?,
    })
}

/// A `jsonb` column read through its text form.
fn json_col<T: serde::de::DeserializeOwned>(r: &sql::PgRow, column: &str) -> sql::Result<T> {
    let text: String = r.try_get(column)?;
    serde_json::from_str(&text).map_err(|e| sql::Error::Decode(e.into()))
}

fn member_from_row(r: &sql::PgRow) -> sql::Result<Member> {
    Ok(Member {
        user_id: r.try_get("user_public_id")?,
        key: r.try_get("user_id")?,
        email: r.try_get("email")?,
        display_name: r.try_get("display_name")?,
        avatar: r.try_get("avatar")?,
        role: role_col(r, "role")?,
        created_at: utc(r, "created_at")?,
        agents_blocked: r.try_get("agents_blocked")?,
        agents_blocked_until: utc_opt(r, "agents_blocked_until")?,
        groups: Vec::new(),
        project_names: None,
    })
}

/// One member with their groups; `404` when they are not in the workspace.
async fn read_member(c: &mut PgConnection, org_id: Uuid, target: Uuid) -> Result<Member, ApiError> {
    let row = sql::query(concat!(
        member_cols!(),
        "\
         FROM memberships m JOIN users u ON u.id = m.user_id \
         WHERE m.org_id = $1 AND m.user_id = $2"
    ))
    .bind(org_id)
    .bind(target)
    .fetch_optional(&mut *c)
    .await?;
    let mut member = one(row, member_from_row)?;
    with_groups(c, std::slice::from_mut(&mut member)).await?;
    Ok(member)
}

/// Fills in the groups of `members`, each list ordered by name.
async fn with_groups(c: &mut PgConnection, members: &mut [Member]) -> Result<(), ApiError> {
    if members.is_empty() {
        return Ok(());
    }
    let ids: Vec<Uuid> = members.iter().map(|m| m.key).collect();
    let rows: Vec<(Uuid, Uuid, String)> = sql::query_as(
        "SELECT gm.user_id, g.id, g.name FROM group_members gm \
         JOIN groups g ON g.org_id = gm.org_id AND g.id = gm.group_id \
         WHERE gm.user_id = ANY($1) ORDER BY g.name, g.id",
    )
    .bind(&ids)
    .fetch_all(c)
    .await?;
    for (user, id, name) in rows {
        if let Some(m) = members.iter_mut().find(|m| m.key == user) {
            m.groups.push(MemberGroup { id, name });
        }
    }
    Ok(())
}

/// Fills in the projects each of `members` can open by a project role or a grant, to them or to one of their groups.
async fn with_projects(c: &mut PgConnection, members: &mut [Member]) -> Result<(), ApiError> {
    let ids: Vec<Uuid> = members.iter().map(|m| m.key).collect();
    let rows: Vec<(Uuid, String)> = sql::query_as(
        "WITH who AS (SELECT u.id AS user_id, gm.group_id FROM unnest($1::uuid[]) u (id) \
           LEFT JOIN group_members gm ON gm.user_id = u.id), \
         opened AS (SELECT w.user_id, pm.project_id FROM who w \
             JOIN project_members pm ON pm.user_id = w.user_id OR pm.group_id = w.group_id \
           UNION SELECT w.user_id, g.project_id FROM who w \
             JOIN access_grants g ON (g.user_id = w.user_id OR g.group_id = w.group_id) AND g.agent_id IS NULL \
               AND (g.expires_at IS NULL OR g.expires_at > now())) \
         SELECT o.user_id, p.name FROM opened o JOIN projects p ON p.id = o.project_id ORDER BY p.name, p.id",
    )
    .bind(&ids)
    .fetch_all(c)
    .await?;
    let mut names: std::collections::HashMap<Uuid, Vec<String>> = std::collections::HashMap::new();
    for (user, name) in rows {
        names.entry(user).or_default().push(name);
    }
    for m in members {
        m.project_names = Some(names.remove(&m.key).unwrap_or_default());
    }
    Ok(())
}

/// A role as ledger text.
fn role_text(role: OrgRole) -> Result<Text, ApiError> {
    Text::parse(role.as_str()).map_err(|_| ApiError::bare(Kind::Internal))
}

/// The role rules of member management: may `actor` change or remove a member who is `target`,
/// leaving them as `next` (when it is a role change)?
pub fn may_manage(actor: Option<OrgRole>, target: OrgRole, next: Option<OrgRole>) -> bool {
    match actor {
        Some(OrgRole::Owner) => true,
        Some(OrgRole::Admin) => target != OrgRole::Owner && next != Some(OrgRole::Owner),
        _ => false,
    }
}

/// Whether going from `from` to `to` gives someone more.
fn raises(from: OrgRole, to: OrgRole) -> bool {
    match to {
        OrgRole::Owner => from != OrgRole::Owner,
        OrgRole::Admin => from == OrgRole::Member,
        OrgRole::Member => false,
    }
}

/// Who someone is in a workspace: their built-in role, and what their extra role adds.
#[derive(Debug, Clone, Copy)]
pub struct Standing {
    pub role: OrgRole,
    pub held: Held,
}

/// Whether `actor`, who holds the permission for it, may remove `target` or block their agents. Owners and admins as
/// in [`may_manage`]; a member only another member, and only one who holds nothing the actor lacks, or taking someone
/// out would be a way past what they may do.
pub fn may_act_on(actor: &Standing, target: &Standing) -> bool {
    match actor.role {
        OrgRole::Owner | OrgRole::Admin => may_manage(Some(actor.role), target.role, None),
        OrgRole::Member => target.role == OrgRole::Member && actor.held.covers(&target.held),
    }
}

/// The permission that names why someone who may act on members may not act on one whose role is `target`.
pub fn above(target: OrgRole) -> Permission {
    match target {
        OrgRole::Owner => Permission::OwnersManage,
        OrgRole::Admin | OrgRole::Member => Permission::MembersRoles,
    }
}

/// `address` as an invite keeps it, trimmed and lower case, or `400`.
pub(crate) fn clean_email(address: &str) -> Result<String, ApiError> {
    let email = address.trim().to_lowercase();
    if email.chars().count() > MAX_EMAIL_CHARS || !is_email(&email) {
        return Err(ApiError::validation("invalid field: email"));
    }
    Ok(email)
}

/// An address as zod's `z.email()` accepted it, so an invite made before and after the move to
/// Rust is held to one rule: a local part of letters, digits and `_'+-.` that neither starts nor
/// ends with a dot nor has two in a row, then dot-separated labels that start with a letter or
/// digit, ending in a top-level name of at least two letters.
fn is_email(address: &str) -> bool {
    let Some((local, domain)) = address.rsplit_once('@') else {
        return false;
    };
    let local_ok = !local.is_empty()
        && !local.starts_with('.')
        && !local.ends_with(['.', '\''])
        && !local.contains("..")
        && local
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_'+-.".contains(&b));
    let mut labels: Vec<&str> = domain.split('.').collect();
    let Some(top) = labels.pop() else {
        return false;
    };
    local_ok
        && !labels.is_empty()
        && top.len() >= 2
        && top.bytes().all(|b| b.is_ascii_alphabetic())
        && labels.iter().all(|l| {
            l.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

async fn role_of(
    c: &mut PgConnection,
    org_id: Uuid,
    user_id: Uuid,
) -> Result<Option<OrgRole>, ApiError> {
    let role: Option<String> =
        sql::query_scalar("SELECT role FROM memberships WHERE org_id = $1 AND user_id = $2")
            .bind(org_id)
            .bind(user_id)
            .fetch_optional(c)
            .await?;
    Ok(role.as_deref().and_then(OrgRole::parse))
}

/// What a role change or removal needs to know, read under the owners' row locks.
struct Locked {
    owners: usize,
    mine: Option<Standing>,
    theirs: Option<Standing>,
}

impl Locked {
    /// Whether the caller holds `permission` by the roles read under the lock, through a token that allows it.
    fn holds(&self, org: &OrgBinding, permission: Permission) -> bool {
        self.mine
            .is_some_and(|m| m.held.user_holds(Some(m.role), permission))
            && org.held.allows(permission)
    }
}

/// Locks the org's owner rows (T6 decision 5), in a fixed order so two requests cannot deadlock,
/// then reads the caller's and the target's roles. Every role change and removal takes this lock
/// first, so two owners acting on each other run one after the other; the one that waited finds
/// its own role changed and is answered `409`. The extra roles of the two are locked as well, so
/// one that is taken away meanwhile cannot finish the change.
async fn locked(
    c: &mut PgConnection,
    roles: &Roles,
    org_id: Uuid,
    me: Uuid,
    target: Uuid,
) -> Result<Locked, ApiError> {
    let before = role_of(c, org_id, me).await?;
    let owners = sql::query(
        "SELECT user_id FROM memberships WHERE org_id = $1 AND role = 'owner' \
         ORDER BY user_id FOR UPDATE",
    )
    .bind(org_id)
    .fetch_all(&mut *c)
    .await?
    .len();
    let mine = role_of(c, org_id, me).await?;
    if mine != before {
        return Err(ApiError::conflict(
            "the caller's membership changed during the request",
        ));
    }
    let theirs = role_of(c, org_id, target).await?;
    sql::query(
        "SELECT user_id FROM member_roles WHERE org_id = $1 AND user_id IN ($2, $3) \
         ORDER BY user_id FOR UPDATE",
    )
    .bind(org_id)
    .bind(me)
    .bind(target)
    .fetch_all(&mut *c)
    .await?;
    let mine = match mine {
        Some(role) => Some(Standing {
            role,
            held: roles.held(c, org_id, me).await?,
        }),
        None => None,
    };
    let theirs = match theirs {
        Some(role) => Some(Standing {
            role,
            held: roles.held(c, org_id, target).await?,
        }),
        None => None,
    };
    Ok(Locked {
        owners,
        mine,
        theirs,
    })
}

fn last_owner() -> ApiError {
    ApiError::conflict("the organization must keep at least one owner")
}

/// `GET /v1/orgs/current/members`: the members of the bound org, ordered by user id (the cursor).
#[utoipa::path(
    get,
    path = "/v1/orgs/current/members",
    operation_id = "list_members",
    tag = "members",
    summary = "List the bound org's members",
    params(PageParams),
    responses(
        (status = 200, description = "OK", body = Paged<Member>),
        ListErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn list(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiQuery(page): ApiQuery<PageParams>,
) -> Result<Json<Paged<Member>>, ApiError> {
    let page = page.resolve()?;
    let org_id = org.org_id;
    // Where the source gives every member every project there is nothing to tell apart.
    let by_project =
        state.project_access().applies_invite_access() && org.has(Permission::MembersView);
    let rows = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let rows = sql::query(concat!(
                    member_cols!(),
                    "\
                     FROM memberships m JOIN users u ON u.id = m.user_id \
                     WHERE m.org_id = $1 AND ($2::uuid IS NULL OR m.user_id > $2) \
                     ORDER BY m.user_id LIMIT $3"
                ))
                .bind(org_id)
                .bind(page.after)
                .bind(page.fetch())
                .fetch_all(&mut *c)
                .await?;
                let mut members = all(&rows, member_from_row)?;
                with_groups(c, &mut members).await?;
                if by_project {
                    with_projects(c, &mut members).await?;
                }
                Ok::<_, ApiError>(members)
            })
        })
        .await?;
    Ok(Json(Paged::new(rows, page, |m| m.key)))
}

/// `GET /v1/orgs/current/members/{user_id}`: one member, their groups and the projects they can
/// open. A member reads their own; another member's is for owners and admins.
#[utoipa::path(
    get,
    path = "/v1/orgs/current/members/{user_id}",
    operation_id = "get_member",
    tag = "members",
    summary = "One member, their groups and projects",
    params(("user_id" = String, Path, description = "The member's user public id")),
    responses(
        (status = 200, description = "OK", body = MemberDetail),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn read(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(target): ApiPath<String>,
) -> Result<Json<MemberDetail>, ApiError> {
    let target = resolve(&state, org, PublicKind::User, &target).await?;
    if org.user != Some(target) && !org.has(Permission::MembersView) {
        return Err(ApiError::forbidden());
    }
    let org_id = org.org_id;
    let source = state.project_access();
    let detail = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let member = read_member(c, org_id, target).await?;
                // Their reach as the API enforces it when they act: the installed project access
                // source, asked as them, plus what was given to them.
                let them = Caller {
                    org_id,
                    user: Some(target),
                    org_role: Some(member.role),
                    dev: false,
                    held: crate::authz::roles::Held::NONE,
                };
                let reach = Access::for_caller(source, them).reach(c).await?;
                let all_projects: Vec<(Uuid, String)> =
                    sql::query_as("SELECT id, name FROM projects ORDER BY name, id")
                        .fetch_all(c)
                        .await?;
                let projects = all_projects
                    .into_iter()
                    .filter(|(id, _)| reach.opens(*id))
                    .map(|(project_id, name)| MemberProject {
                        project_id,
                        name,
                        role: reach.scope.role_on(project_id),
                        granted: reach.grants.iter().any(|g| g.project_id == project_id),
                    })
                    .collect();
                Ok::<_, ApiError>(MemberDetail { member, projects })
            })
        })
        .await?;
    Ok(Json(detail))
}

#[cfg(test)]
mod tests;
