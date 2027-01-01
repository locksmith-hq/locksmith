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

/// A role on one project that an invite gives.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct InviteProject {
    /// The project's public id.
    pub project_id: String,
    pub role: ProjectRole,
}

/// The most groups, and the most project roles, one invite carries.
const MAX_INVITE_GROUPS: usize = 50;
const MAX_INVITE_PROJECTS: usize = 100;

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

/// `PATCH /v1/orgs/current/members/{user_id}`: change a member's role.
#[utoipa::path(
    patch,
    path = "/v1/orgs/current/members/{user_id}",
    operation_id = "set_member_role",
    tag = "members",
    summary = "Change a member's role",
    description = "Making someone an admin or owner asks for an email code entered in this sign-in in the last 10 minutes (`403` step-up-required: send one with `POST /v1/me/sign-in-code/step-up`, verify it and try again). An install that cannot send email does not ask.",
    params(("user_id" = String, Path, description = "The member's user public id")),
    request_body = PatchMember,
    responses(
        (status = 200, description = "OK", body = Member),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn set_role(
    State(state): State<AppState>,
    org: OrgBinding,
    session: HumanSession,
    ApiPath(target): ApiPath<String>,
    ApiJson(input): ApiJson<PatchMember>,
) -> Result<Json<Member>, ApiError> {
    let me = org.user.ok_or_else(ApiError::unauthenticated)?;
    let target = resolve(&state, org, PublicKind::User, &target).await?;
    let org_id = org.org_id;
    let next = input.role;
    let roles = state.roles().clone();
    // Read before the transaction, and answered only to who may make the change and only when it raises the role.
    let confirmed = if next == OrgRole::Member {
        Ok(())
    } else {
        second_step::require_step_up(&state, &session).await
    };
    let (member, change) = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let l = locked(c, &roles, org_id, me, target).await?;
                if !l.holds(&org, Permission::MembersRoles) {
                    return Err(org.refused(Permission::MembersRoles, ApiError::forbidden()));
                }
                let theirs = l.theirs.ok_or_else(ApiError::not_found)?.role;
                if !may_manage(l.mine.map(|m| m.role), theirs, Some(next)) {
                    return Err(org.refused(Permission::OwnersManage, ApiError::forbidden()));
                }
                if raises(theirs, next) {
                    confirmed?;
                }
                let mut change = None;
                if theirs != next {
                    if theirs == OrgRole::Owner && l.owners <= 1 {
                        return Err(last_owner());
                    }
                    if target != me {
                        change = Some(told::change(c, org_id, me, &[target]).await?);
                    }
                    sql::query(
                        "UPDATE memberships SET role = $3 WHERE org_id = $1 AND user_id = $2",
                    )
                    .bind(org_id)
                    .bind(target)
                    .bind(next.as_str())
                    .execute(&mut *c)
                    .await?;
                    let event = audit::member_role_changed(me, org_id, target, role_text(next)?);
                    audit::append(c, org_id, &event).await?;
                }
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
                Ok::<_, ApiError>((member, change))
            })
        })
        .await?;
    if let Some(change) = change {
        let console = state.emailed_console_url();
        told::tell(&state, &change, "role-changed", |c, _, when| {
            told::role_mail(c, next, when, console)
        })
        .await;
    }
    Ok(Json(member))
}

/// `DELETE /v1/orgs/current/members/{user_id}`: remove a member, or leave when the target is the
/// caller. The agents the person connected in this workspace are deleted with the membership.
#[utoipa::path(
    delete,
    path = "/v1/orgs/current/members/{user_id}",
    operation_id = "remove_member",
    tag = "members",
    summary = "Remove a member, or leave",
    description = "Also deletes the agents the person connected in this workspace, with their sessions and grants. Agent identities they registered stay with the workspace.",
    params(("user_id" = String, Path, description = "The member's user public id")),
    responses(
        (status = 204, description = "Removed"),
        DeleteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn remove(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(target): ApiPath<String>,
) -> Result<StatusCode, ApiError> {
    let me = org.user.ok_or_else(ApiError::unauthenticated)?;
    let target = resolve(&state, org, PublicKind::User, &target).await?;
    let org_id = org.org_id;
    let actor = org.actor();
    let roles = state.roles().clone();
    let change = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let l = locked(c, &roles, org_id, me, target).await?;
                let leaving = target == me;
                if !leaving && !l.holds(&org, Permission::MembersRemove) {
                    return Err(org.refused(Permission::MembersRemove, ApiError::forbidden()));
                }
                let theirs = l.theirs.ok_or_else(ApiError::not_found)?;
                if !leaving && !l.mine.is_some_and(|m| may_act_on(&m, &theirs)) {
                    return Err(org.refused(above(theirs.role), ApiError::forbidden()));
                }
                if theirs.role == OrgRole::Owner && l.owners <= 1 {
                    return Err(last_owner());
                }
                // Someone who leaves knows it; someone removed is told by email.
                let change = if leaving {
                    None
                } else {
                    Some(told::change(c, org_id, me, &[target]).await?)
                };
                let event = if leaving {
                    audit::member_left(me, org_id)
                } else {
                    audit::member_removed(me, org_id, target)
                };
                end_membership(c, org_id, target, actor, &event).await?;
                Ok::<_, ApiError>(change)
            })
        })
        .await?;
    if let Some(change) = change {
        told::tell(&state, &change, "member-removed", |c, _, when| {
            told::removed_mail(c, when)
        })
        .await;
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Ends `target`'s membership of the bound workspace and writes `event`. Their agents end with it (owner decision
/// 2026-12-14): deleted, not only hidden, so adding the user again does not bring them back.
pub(crate) async fn end_membership(
    c: &mut PgConnection,
    org_id: Uuid,
    target: Uuid,
    actor: ls_audit::Actor,
    event: &ls_audit::Event,
) -> Result<(), ApiError> {
    sql::query("DELETE FROM memberships WHERE org_id = $1 AND user_id = $2")
        .bind(org_id)
        .bind(target)
        .execute(&mut *c)
        .await?;
    audit::append(c, org_id, event).await?;
    super::access_requests::withdraw_all_of(c, org_id, target, actor).await?;
    agent_rights::delete_person_agents(c, org_id, target, actor).await?;
    Ok(())
}

/// How many invites one workspace may make in a day (abuse control, launch gap C-6): each may send an email. A plan may
/// allow fewer.
const MAX_INVITES_PER_DAY: i64 = 100;

/// `POST /v1/orgs/current/invites`: an owner or admin invites an address. Only the token's hash
/// is stored and the token is returned this once. The inviter passes the token on (T6 decision 4); a server that
/// sends email also mails the link to the address (`emailed`).
#[utoipa::path(
    post,
    path = "/v1/orgs/current/invites",
    operation_id = "create_invite",
    tag = "members",
    summary = "Invite a person to the bound org",
    description = "Inviting an admin or owner asks for an email code entered in this sign-in in the last 10 minutes, as making a member one does (`403` step-up-required).",
    request_body = NewInvite,
    responses(
        (status = 201, description = "Created. The only response that carries the invite token.", body = InviteCreated),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn invite(
    State(state): State<AppState>,
    org: OrgBinding,
    session: HumanSession,
    ApiJson(input): ApiJson<NewInvite>,
) -> Result<Response, ApiError> {
    let body = make_invite(&state, org, Some(&session), input).await?;
    Ok(no_store((StatusCode::CREATED, Json(body)).into_response()))
}

/// Makes the invite and mails its link where the server sends email. A role above member takes a fresh second step in
/// the console's `session`: with none (an app), the invite can only be a member's.
pub(crate) async fn make_invite(
    state: &AppState,
    org: OrgBinding,
    session: Option<&HumanSession>,
    input: NewInvite,
) -> Result<InviteCreated, ApiError> {
    let email = clean_email(&input.email)?;
    let me = org.require_user(Permission::MembersInvite)?;
    // Inviting someone into a role above member gives that role, so it takes the permission to give it.
    match input.role {
        OrgRole::Owner => org.require(Permission::OwnersManage)?,
        OrgRole::Admin => org.require(Permission::MembersRoles)?,
        OrgRole::Member => {}
    }
    if input.role != OrgRole::Member {
        second_step::require_step_up(state, session.ok_or_else(ApiError::forbidden)?).await?;
    }
    let org_id = org.org_id;
    let role = input.role;
    let policy = state.sign_in_policy();
    let wants_access = !input.groups.is_empty() || !input.projects.is_empty();
    if wants_access {
        // Groups and project roles open secrets, so they take more than inviting a plain member does.
        org.require(Permission::MembersRoles)?;
        if input.groups.len() > MAX_INVITE_GROUPS || input.projects.len() > MAX_INVITE_PROJECTS {
            return Err(ApiError::validation(format!(
                "an invite carries at most {MAX_INVITE_GROUPS} groups and {MAX_INVITE_PROJECTS} project roles"
            )));
        }
        // The open build gives every member every project: there is nothing for an invite to give.
        if !state.project_access().applies_invite_access() {
            return Err(ApiError::new(
                Kind::PlanFeature,
                format!(
                    "{} is not included in this plan",
                    ls_entitlements::Feature::Groups.label()
                ),
            ));
        }
    }
    let (groups, projects) = (input.groups, input.projects);
    let opened = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let access = if wants_access {
                    plans::require(c, org_id, ls_entitlements::Feature::Groups).await?;
                    invite_access(c, &groups, &projects).await?
                } else {
                    InviteAccess::default()
                };
                open_invite(c, &policy, org_id, me, &email, role, &access).await
            })
        })
        .await?;
    Ok(opened.send(state).await)
}

/// An invite written and not yet mailed. No `Debug`: it carries the token.
pub(crate) struct OpenedInvite {
    invite: Invite,
    token: InviteToken,
    from: InviteFrom,
}

/// Writes an invite of `email` to the bound workspace, from `me`: `409` when the address is a member, is invited already
/// or may not be invited, `403 plan-limit` when there is no room, `429` past the daily cap. The caller has checked who
/// may do it and the address ([`clean_email`]), and mails it after the commit ([`OpenedInvite::send`]).
pub(crate) async fn open_invite(
    c: &mut PgConnection,
    policy: &std::sync::Arc<dyn crate::sign_in_policy::SignInPolicy>,
    org_id: Uuid,
    me: Uuid,
    email: &str,
    role: OrgRole,
    access: &InviteAccess,
) -> Result<OpenedInvite, ApiError> {
    let (token, token_hash) =
        InviteToken::mint().ok_or_else(|| ApiError::bare(Kind::Unavailable))?;
    // One open invite per address, and none for a member: a second one would only
    // be a second seat and a second row for the same person.
    let taken = sql::query(
                    "SELECT EXISTS (SELECT 1 FROM memberships m JOIN users u ON u.id = m.user_id \
                       WHERE m.org_id = $1 AND lower(u.email) = $2) AS member, \
                     EXISTS (SELECT 1 FROM invites WHERE org_id = $1 AND lower(email) = $2 \
                       AND accepted_at IS NULL AND revoked_at IS NULL AND expires_at > now()) AS invited",
                )
                .bind(org_id)
                .bind(email)
                .fetch_one(&mut *c)
                .await?;
    if taken.try_get::<bool, _>("member")? {
        return Err(ApiError::conflict("this address is already a member"));
    }
    if taken.try_get::<bool, _>("invited")? {
        return Err(ApiError::conflict(
            "this address already has an open invite",
        ));
    }
    // A paid build refuses addresses a company's directory manages (they join by single sign-on).
    if let Some(why) = policy.invite_refusal(c, org_id, email).await? {
        return Err(ApiError::conflict(why));
    }
    // An expired invite no longer holds the address: it is revoked, so the new one may take its
    // place (the database keeps one open invite per address, migration 0091).
    sql::query(
        "UPDATE invites SET revoked_at = now() WHERE org_id = $1 AND email = $2 \
                     AND accepted_at IS NULL AND revoked_at IS NULL AND expires_at <= now()",
    )
    .bind(org_id)
    .bind(email)
    .execute(&mut *c)
    .await?;
    // Each invite may send an email: a workspace makes at most so many a day, revoked ones included. One
    // invite of the workspace at a time counts and inserts, so concurrent requests cannot pass the cap.
    sql::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!("invites-per-day:{org_id}"))
        .execute(&mut *c)
        .await?;
    let lately: i64 = sql::query_scalar(
        "SELECT count(*) FROM invites WHERE org_id = $1 AND created_at > now() - interval '1 day'",
    )
    .bind(org_id)
    .fetch_one(&mut *c)
    .await?;
    let most = plans::read(c, org_id)
        .await?
        .limits
        .invites_per_day
        .map_or(MAX_INVITES_PER_DAY, |n| n.min(MAX_INVITES_PER_DAY));
    if lately >= most {
        return Err(ApiError::new(
            Kind::TooManyRequests,
            format!("a workspace can send at most {most} invites a day; try again tomorrow"),
        ));
    }
    // An open invite holds a place: accepting it later is never refused.
    plans::room_for_user(c, org_id, email).await?;
    let row = sql::query(concat!(
                    "INSERT INTO invites (org_id, email, role, token_hash, invited_by, expires_at, access) \
                     VALUES ($1, $2, $3, $4, $5, now() + interval '7 days', $6::text::jsonb) RETURNING ",
                    invite_cols!()
                ))
                .bind(org_id)
                .bind(email)
                .bind(role.as_str())
                .bind(token_hash.as_slice())
                .bind(me)
                .bind(serde_json::to_string(access).map_err(|_| ApiError::bare(Kind::Internal))?)
                .fetch_one(&mut *c)
                .await
                .map_err(|e| {
                    // Another invite for the address was written at the same moment.
                    if e.as_database_error().is_some_and(|d| {
                        d.kind() == sqlx_core::error::ErrorKind::UniqueViolation
                            && d.constraint() == Some("invites_open_email_uidx")
                    }) {
                        ApiError::conflict("this address already has an open invite")
                    } else {
                        e.into()
                    }
                })?;
    let invite = invite_from_row(&row)?;
    let event = audit::member_invited(me, org_id, invite.key, role_text(role)?);
    audit::append(c, org_id, &event).await?;
    // Who invited, and to which workspace, for the email.
    let from = sql::query(
        "SELECT o.name AS workspace, coalesce(nullif(u.display_name, ''), u.email) AS inviter \
                       FROM orgs o LEFT JOIN users u ON u.id = $2 WHERE o.id = $1",
    )
    .bind(org_id)
    .bind(me)
    .fetch_optional(&mut *c)
    .await?;
    let from = InviteFrom {
        workspace: from.as_ref().and_then(|r| r.try_get("workspace").ok()),
        inviter: from.as_ref().and_then(|r| r.try_get("inviter").ok()),
    };
    Ok(OpenedInvite {
        invite,
        token,
        from,
    })
}

impl OpenedInvite {
    /// Mails the link where the server sends email.
    pub(crate) async fn send(self, state: &AppState) -> InviteCreated {
        let Self {
            invite,
            token,
            from,
        } = self;
        // A server that sends email mails the link too (the hosted service through its queue); the inviter can still pass
        // it on, and does when no email went (T6 decision 4).
        let mut emailed = false;
        if let (Some(mailer), Some(console)) =
            (state.mailer().cloned(), state.emailed_console_url())
        {
            let mail = invite_mail(console, token.link_text(), &from)
                .to(&invite.email, format!("invite-{}", invite.key));
            match mailer.send(&mail).await {
                Ok(()) => emailed = true,
                Err(e) => {
                    tracing::warn!(error.type = e.code.as_str(), "invite email not sent");
                }
            }
        }
        InviteCreated {
            invite,
            token,
            emailed,
        }
    }
}

/// `GET /v1/orgs/current/invites`: every invite of the org, pending or not, ordered by id, for
/// its owners and admins.
#[utoipa::path(
    get,
    path = "/v1/orgs/current/invites",
    operation_id = "list_invites",
    tag = "members",
    summary = "List the bound org's invites",
    params(PageParams),
    responses(
        (status = 200, description = "OK", body = Paged<Invite>),
        ListErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn invites(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiQuery(page): ApiQuery<PageParams>,
) -> Result<Json<Paged<Invite>>, ApiError> {
    let page = page.resolve()?;
    // A service account names itself in the log as a user does.
    if org.held.service_account().is_some() {
        org.require(Permission::MembersView)?;
    } else {
        org.require_user(Permission::MembersView)?;
    }
    let org_id = org.org_id;
    let rows = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let rows = sql::query(concat!(
                    "SELECT ",
                    invite_cols!(),
                    " FROM invites WHERE org_id = $1 AND ($2::uuid IS NULL OR id > $2) \
                     ORDER BY id LIMIT $3"
                ))
                .bind(org_id)
                .bind(page.after)
                .bind(page.fetch())
                .fetch_all(c)
                .await?;
                Ok::<_, ApiError>(rows)
            })
        })
        .await?;
    Ok(Json(Paged::new(all(&rows, invite_from_row)?, page, |i| {
        i.key
    })))
}

/// What an invite search looks for.
#[derive(Debug, Default, Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct CandidateQuery {
    /// Part of a name or email address, any case. Empty lists the first few.
    #[serde(default)]
    q: String,
}

/// A user an invite search found.
#[derive(Debug, Serialize, ToSchema)]
pub struct InviteCandidate {
    pub email: String,
    /// The user's display name, when they set one.
    pub name: Option<String>,
}

/// At most this many answers to one invite search.
const MAX_CANDIDATES: i32 = 10;
/// The longest search text.
const MAX_CANDIDATE_QUERY: usize = 100;

/// `GET /v1/orgs/current/invite-candidates`: for an owner or admin choosing whom to invite, the users they already
/// share another workspace with (one not deleted), and the addresses of this workspace's invites that expired unaccepted
/// (not revoked, and with no open invite since), whose name or email contains `q`. Members of the workspace are left
/// out. Nobody else is listed, so the search never tells whether an address has an account.
#[utoipa::path(
    get,
    path = "/v1/orgs/current/invite-candidates",
    operation_id = "list_invite_candidates",
    tag = "members",
    summary = "Find users to invite",
    params(CandidateQuery),
    responses(
        (status = 200, description = "OK", body = Vec<InviteCandidate>),
        ListErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn invite_candidates(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiQuery(query): ApiQuery<CandidateQuery>,
) -> Result<Json<Vec<InviteCandidate>>, ApiError> {
    let me = org.require_user(Permission::MembersView)?;
    let q = query.q.trim().to_lowercase();
    if q.chars().count() > MAX_CANDIDATE_QUERY {
        return Err(ApiError::validation("invalid field: q"));
    }
    let org_id = org.org_id;
    let rows = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let rows = sql::query(
                    "SELECT email, max(name) AS name FROM ( \
                       SELECT email, display_name AS name FROM invite_candidates($1, $2, $3) \
                       UNION ALL \
                       SELECT lower(i.email), NULL FROM invites i \
                        WHERE i.org_id = $4 AND i.accepted_at IS NULL AND i.revoked_at IS NULL \
                          AND i.expires_at <= now() \
                          AND NOT EXISTS (SELECT 1 FROM invites o WHERE o.org_id = $4 \
                                           AND lower(o.email) = lower(i.email) AND o.accepted_at IS NULL \
                                           AND o.revoked_at IS NULL AND o.expires_at > now()) \
                          AND ($2 = '' OR strpos(lower(i.email), $2) > 0) \
                          AND NOT EXISTS (SELECT 1 FROM memberships m JOIN users u ON u.id = m.user_id \
                                           WHERE m.org_id = $4 AND lower(u.email) = lower(i.email)) \
                     ) found GROUP BY email \
                     ORDER BY lower(coalesce(max(name), email)), email LIMIT $3",
                )
                .bind(me)
                .bind(&q)
                .bind(MAX_CANDIDATES)
                .bind(org_id)
                .fetch_all(c)
                .await?;
                Ok::<_, ApiError>(rows)
            })
        })
        .await?;
    rows.iter()
        .map(|r| {
            Ok(InviteCandidate {
                email: r.try_get("email")?,
                name: r.try_get("name")?,
            })
        })
        .collect::<sql::Result<Vec<_>>>()
        .map(Json)
        .map_err(Into::into)
}

/// `DELETE /v1/orgs/current/invites/{invite_id}`: only an invite that is still open can be
/// revoked.
#[utoipa::path(
    delete,
    path = "/v1/orgs/current/invites/{invite_id}",
    operation_id = "revoke_invite",
    tag = "members",
    summary = "Revoke an open invite",
    params(("invite_id" = String, Path, description = "Invite public id")),
    responses(
        (status = 204, description = "Revoked"),
        DeleteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn revoke(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(invite_id): ApiPath<String>,
) -> Result<StatusCode, ApiError> {
    let me = org.require_user(Permission::MembersInvite)?;
    let invite_id = resolve(&state, org, PublicKind::Invite, &invite_id).await?;
    let org_id = org.org_id;
    state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let invite = sql::query(
                    "SELECT role, access::text AS access FROM invites \
                     WHERE org_id = $1 AND id = $2 AND accepted_at IS NULL AND revoked_at IS NULL FOR UPDATE",
                )
                .bind(org_id)
                .bind(invite_id)
                .fetch_optional(&mut *c)
                .await?
                .ok_or_else(ApiError::not_found)?;
                // Taking back an invite takes what making it took.
                let access: InviteAccess = json_col(&invite, "access")?;
                if role_col(&invite, "role")? != OrgRole::Member || !access.is_empty() {
                    org.require(Permission::MembersRoles)?;
                }
                sql::query("UPDATE invites SET revoked_at = now() WHERE org_id = $1 AND id = $2")
                    .bind(org_id)
                    .bind(invite_id)
                    .execute(&mut *c)
                    .await?;
                audit::append(c, org_id, &audit::invite_revoked(me, org_id, invite_id)).await?;
                Ok::<_, ApiError>(())
            })
        })
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// What an invite link's page may show before its person signs in.
#[derive(Debug, Serialize, ToSchema)]
pub struct InvitePreview {
    /// The address the invite was sent to: the sign-in page fills it in.
    pub email: String,
    /// The name of the workspace the invite is to, as the invite email names it.
    pub workspace: String,
    /// The role the invite gives.
    pub role: OrgRole,
    /// `single_sign_on` when the workspace lets this person in only through its single sign-on, so the page offers
    /// no other way to make an account. Absent otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub sign_in: Option<InviteSignIn>,
}

/// The only way an invited person may sign in, when the workspace allows just one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum InviteSignIn {
    SingleSignOn,
}

/// `POST /v1/invites/preview`: the address an open invite is for, so the sign-in page can fill it
/// in. No sign-in needed: the link's token is the proof, and it shows only what its own invite
/// email already told its holder. Every failure is the same `404`, as for accept.
#[utoipa::path(
    post,
    path = "/v1/invites/preview",
    operation_id = "preview_invite",
    tag = "members",
    summary = "Read who an invite link is for, and to which workspace and role",
    description = "No sign-in needed. The token travels in the body. `404` for a token that is malformed, unknown, expired, revoked or used.",
    request_body = AcceptInvite,
    responses((status = 200, description = "The invite", body = InvitePreview), ReadErrors),
)]
pub async fn preview(
    State(state): State<AppState>,
    ApiJson(input): ApiJson<AcceptInvite>,
) -> Result<Response, ApiError> {
    let token_hash = invite_hash(&state, &input.token).await?;
    let policy = state.sign_in_policy();
    let preview = state
        .db()
        .without_org(move |c| {
            Box::pin(async move {
                sql::query("SELECT set_config('app.invite_hash', $1, true)")
                    .bind(hex::encode(token_hash))
                    .execute(&mut *c)
                    .await?;
                let Some(invite) = sql::query(
                    "SELECT org_id, email, role FROM invites WHERE token_hash = $1 \
                     AND accepted_at IS NULL AND revoked_at IS NULL AND expires_at > now()",
                )
                .bind(token_hash.as_slice())
                .fetch_optional(&mut *c)
                .await?
                else {
                    return Ok::<_, ApiError>(None);
                };
                // The workspace's name, which the invite email already told the link's holder: read bound to it.
                let org: Uuid = invite.try_get("org_id")?;
                bind_org(c, org).await?;
                let workspace: Option<String> =
                    sql::query_scalar("SELECT name FROM orgs WHERE id = $1 AND deleted_at IS NULL")
                        .bind(org)
                        .fetch_optional(&mut *c)
                        .await?;
                let Some(workspace) = workspace else {
                    return Ok(None);
                };
                let email: String = invite.try_get("email")?;
                let sso_only = policy
                    .invite_needs_single_sign_on(&mut *c, org, &email.to_lowercase())
                    .await?;
                Ok(Some(InvitePreview {
                    email,
                    workspace,
                    role: role_col(&invite, "role")?,
                    sign_in: sso_only.then_some(InviteSignIn::SingleSignOn),
                }))
            })
        })
        .await?;
    let preview = preview.ok_or_else(ApiError::not_found)?;
    Ok(no_store(Json(preview).into_response()))
}

/// `POST /v1/invites/accept`. The invite belongs to another org than the one bound, so it is
/// reached through the transaction-local `app.invite_hash` and `app.login_user` settings
/// (migration 0023), which show exactly that invite and allow exactly one membership for the
/// invited role. Every failure is the same `404` (T6 decision 3): a token that is malformed,
/// unknown, expired, revoked or used, an address that does not match, or a person who is a
/// member already.
#[utoipa::path(
    post,
    path = "/v1/invites/accept",
    operation_id = "accept_invite",
    tag = "members",
    summary = "Accept an invite",
    request_body = AcceptInvite,
    responses(
        (status = 200, description = "Joined", body = AcceptedInvite),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn accept(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    org: Result<OrgBinding, ApiError>,
    ApiJson(input): ApiJson<AcceptInvite>,
) -> Result<Json<AcceptedInvite>, ApiError> {
    let token_hash = invite_hash(&state, &input.token).await?;
    let single_workspace = state.single_workspace().is_some();
    // Who is accepting, and the identity a policy may vouch for. The acceptance runs in the user's own account
    // (migration 0121), so someone in no workspace yet (an invited user, decision WA-2) can accept too.
    let identity_of = async |headers: &axum::http::HeaderMap| -> Result<_, ApiError> {
        let identity = match headers.get(axum::http::header::AUTHORIZATION) {
            Some(a) => crate::auth::human_identity(&state, a.as_bytes()).await.ok(),
            None => None,
        };
        Ok(match identity {
            Some(i) => Some(
                crate::sign_in_policy::vouched(&state, &i)
                    .await?
                    .into_owned(),
            ),
            None => None,
        })
    };
    let (me, identity) = match org {
        Ok(org) => (
            org.user.ok_or_else(ApiError::unauthenticated)?,
            identity_of(&headers).await?,
        ),
        // A user in no workspace yet: the invite is what brings them into one.
        Err(e) if e.kind == crate::problem::Kind::NoWorkspace && !single_workspace => {
            let authorization = headers.get(axum::http::header::AUTHORIZATION).ok_or(e)?;
            let (_, user) = crate::auth::human_login(&state, authorization.as_bytes()).await?;
            (user.user_id, identity_of(&headers).await?)
        }
        // A self-hosted install: a person with no user yet (or whose issuer did not verify their
        // email) gets in through the link itself, which accepts the invite as they become a user.
        Err(refused) if single_workspace => {
            let authorization = headers
                .get(axum::http::header::AUTHORIZATION)
                .ok_or(refused)?;
            let identity = crate::auth::human_identity(&state, authorization.as_bytes()).await?;
            let identity = crate::sign_in_policy::vouched(&state, &identity)
                .await?
                .into_owned();
            let user = crate::sign_in_policy::resolve(
                &state,
                &identity,
                crate::users::Admission::InviteLink(token_hash),
            )
            .await?;
            (user.user_id, Some(identity))
        }
        Err(refused) => return Err(refused),
    };
    let policy = state.sign_in_policy();
    let source = state.project_access();
    let accepted = state
        .db()
        .with_account(me, move |c| {
            Box::pin(async move {
                let user = sql::query(
                    "SELECT email, email_verified, links_by_email FROM users WHERE id = $1",
                )
                .bind(me)
                .fetch_optional(&mut *c)
                .await?;
                // A user the sign-in policy kept from linking by email (a workspace's connection vouched for it) is
                // trusted with an invite to its address only in a workspace the policy vouches for it in.
                let linkable = match &user {
                    Some(u) => u.try_get::<bool, _>("links_by_email")?,
                    None => false,
                };
                sql::query(
                    "SELECT set_config('app.login_user', $1, true), \
                            set_config('app.invite_hash', $2, true)",
                )
                .bind(me.to_string())
                .bind(hex::encode(token_hash))
                .execute(&mut *c)
                .await?;
                // The row lock makes the invite single use: a second accept waits here, then
                // finds it accepted.
                let invite = sql::query(
                    "SELECT id, org_id, email, role, access::text AS access FROM invites \
                     WHERE token_hash = $1 AND accepted_at IS NULL AND revoked_at IS NULL \
                       AND expires_at > now() FOR UPDATE",
                )
                .bind(token_hash.as_slice())
                .fetch_optional(&mut *c)
                .await?;
                let matches = |invited: &str, vouched: bool| -> sql::Result<bool> {
                    Ok(vouched && match &user {
                        Some(u) => {
                            u.try_get::<bool, _>("email_verified")?
                                && u.try_get::<Option<String>, _>("email")?
                                    .is_some_and(|e| e.to_lowercase() == invited)
                        }
                        None => false,
                    })
                };
                let Some(invite) = invite else {
                    // A self-hosted install accepts an invite at its person's first sign-in
                    // (`users::resolve_with`), before the console sends the link's token: answer
                    // that person as if this call had accepted it. Anyone else, and anyone on a
                    // shared install, gets the `404`.
                    if !single_workspace {
                        return Err(ApiError::not_found());
                    }
                    let accepted = sql::query(
                        "SELECT i.org_id, i.email, m.role FROM invites i \
                         JOIN memberships m ON m.org_id = i.org_id AND m.user_id = $2 \
                         WHERE i.token_hash = $1 AND i.accepted_at IS NOT NULL AND i.revoked_at IS NULL",
                    )
                    .bind(token_hash.as_slice())
                    .bind(me)
                    .fetch_optional(&mut *c)
                    .await?
                    .ok_or_else(ApiError::not_found)?;
                    let vouched = vouched_in(
                        c,
                        &policy,
                        identity.as_ref(),
                        linkable,
                        accepted.try_get("org_id")?,
                    )
                    .await?;
                    if !matches(&accepted.try_get::<String, _>("email")?, vouched)?
                        || crate::install::workspace_in(c).await?
                            != Some(accepted.try_get("org_id")?)
                    {
                        return Err(ApiError::not_found());
                    }
                    let role = role_col(&accepted, "role")?;
                    let org_id = PublicKind::Org
                        .of(c, accepted.try_get("org_id")?)
                        .await?
                        .ok_or_else(ApiError::not_found)?;
                    return Ok((accepted.try_get("org_id")?, AcceptedInvite { org_id, role }));
                };
                let invited: String = invite.try_get("email")?;
                let invite_id: Uuid = invite.try_get("id")?;
                let invite_org: Uuid = invite.try_get("org_id")?;
                let vouched =
                    vouched_in(c, &policy, identity.as_ref(), linkable, invite_org).await?;
                if !matches(&invited, vouched)? {
                    return Err(ApiError::not_found());
                }
                // A self-hosted install: only an invite to its workspace means anything.
                if single_workspace && crate::install::workspace_in(c).await? != Some(invite_org) {
                    return Err(ApiError::not_found());
                }
                // An invite made before a company's directory began managing the address is refused too.
                // It reads the invite's workspace, so the transaction is bound to it while it asks, then back.
                bind_org(c, invite_org).await?;
                if let Some(why) = policy.invite_refusal(c, invite_org, &invited).await? {
                    return Err(ApiError::conflict(why));
                }
                let role = role_col(&invite, "role")?;
                // The membership goes in while the invite is still open: that is what its
                // insert policy checks.
                let joined = sql::query(
                    "INSERT INTO memberships (org_id, user_id, role) VALUES ($1, $2, $3) \
                     ON CONFLICT (org_id, user_id) DO NOTHING",
                )
                .bind(invite_org)
                .bind(me)
                .bind(role.as_str())
                .execute(&mut *c)
                .await?
                .rows_affected();
                if joined == 0 {
                    return Err(ApiError::not_found());
                }
                sql::query("UPDATE invites SET accepted_at = now() WHERE id = $1")
                    .bind(invite_id)
                    .execute(&mut *c)
                    .await?;
                // The ledger event belongs to the invite's org, so the rest of the transaction
                // is bound to it: its chain is only writable from inside that org.
                bind_org(c, invite_org).await?;
                let event = audit::invite_accepted(me, invite_org, invite_id, role_text(role)?);
                audit::append(c, invite_org, &event).await?;
                // The groups and project roles the invite gives, after the membership they hang on.
                let access: InviteAccess = json_col(&invite, "access")?;
                if !access.is_empty() {
                    source.joined(c, invite_org, me, &access).await?;
                }
                let org_id = PublicKind::Org
                    .of(c, invite_org)
                    .await?
                    .ok_or_else(ApiError::not_found)?;
                Ok((invite_org, AcceptedInvite { org_id, role }))
            })
        })
        .await?;
    let (joined_org, accepted) = accepted;
    // The workspace they just joined is where a request that names none acts next.
    crate::users::remember_last_org(state.db(), me, joined_org).await;
    Ok(Json(accepted))
}

/// Whether the user accepting an invite in `org` is trusted with an invite to their address: a user who links by email
/// always is, and one the sign-in policy kept from it (a workspace's connection vouched for it) only when the policy
/// vouches for this sign-in in `org` ([`crate::sign_in_policy::SignInPolicy::admits`]). Leaves the transaction bound to
/// `org`.
async fn vouched_in(
    c: &mut sql::PgConnection,
    policy: &std::sync::Arc<dyn crate::sign_in_policy::SignInPolicy>,
    identity: Option<&crate::auth::human::HumanIdentity>,
    linkable: bool,
    org: Uuid,
) -> Result<bool, ApiError> {
    if linkable {
        return Ok(true);
    }
    let Some(identity) = identity else {
        return Ok(false);
    };
    bind_org(c, org).await?;
    let admit = policy.admits(c, identity, org).await?;
    Ok(admit.invite)
}

/// The groups and project roles an invite asks for, by internal id: `400` for one that is not in the bound workspace,
/// or a project named twice. Run in the inviting transaction, so every lookup is the workspace's own.
async fn invite_access(
    c: &mut PgConnection,
    groups: &[String],
    projects: &[InviteProject],
) -> Result<InviteAccess, ApiError> {
    let mut access = InviteAccess::default();
    for g in groups {
        let id = body_id(
            c,
            PublicKind::Group,
            g,
            "`groups` names a group that is not in this workspace",
        )
        .await?;
        if !access.groups.contains(&id) {
            access.groups.push(id);
        }
    }
    for p in projects {
        let id = body_id(
            c,
            PublicKind::Project,
            &p.project_id,
            "`projects` names a project that is not in this workspace",
        )
        .await?;
        if access.projects.iter().any(|x| x.project == id) {
            return Err(ApiError::validation("`projects` names a project twice"));
        }
        access.projects.push(InviteProjectRole {
            project: id,
            role: p.role,
        });
    }
    // The public id registry is the workspace's own already; the rows themselves are checked too (tenant-bound).
    let gs: i64 = sql::query_scalar("SELECT count(*) FROM groups WHERE id = ANY($1)")
        .bind(&access.groups)
        .fetch_one(&mut *c)
        .await?;
    let ids: Vec<Uuid> = access.projects.iter().map(|p| p.project).collect();
    let ps: i64 = sql::query_scalar("SELECT count(*) FROM projects WHERE id = ANY($1)")
        .bind(&ids)
        .fetch_one(&mut *c)
        .await?;
    if gs != access.groups.len() as i64 || ps != ids.len() as i64 {
        return Err(ApiError::validation(
            "a group or project the invite names is not in this workspace",
        ));
    }
    Ok(access)
}

/// An id in a request body: the edge layer has already turned a public id into its uuid ([`crate::public_id_layer`]);
/// a caller that reaches the handler without it names the row by public id.
async fn body_id(
    c: &mut PgConnection,
    kind: PublicKind,
    s: &str,
    message: &str,
) -> Result<Uuid, ApiError> {
    match Uuid::parse_str(s) {
        Ok(id) => Ok(id),
        Err(_) => kind.resolve_input(c, s, message).await,
    }
}

const INVITE_FOOTER: &str = "Locksmith sent this because an owner or admin of a Locksmith workspace invited this \
                             address. If you did not expect it, ignore this email.";

/// Who sent an invite and to which workspace, as the email names them. Either may be missing.
#[derive(Default)]
pub(crate) struct InviteFrom {
    pub workspace: Option<String>,
    pub inviter: Option<String>,
}

/// The stored hash of the invite a presented link opens, whether it is the link of the invite or of its reminder.
async fn invite_hash(state: &AppState, presented: &PresentedInvite) -> Result<TokenHash, ApiError> {
    let hash = presented.hash().ok_or_else(ApiError::not_found)?;
    let stored: Vec<u8> = state
        .db()
        .without_org(move |c| {
            Box::pin(async move {
                sql::query_scalar("SELECT invite_hash_of($1)")
                    .bind(hash.as_slice())
                    .fetch_one(&mut *c)
                    .await
                    .map_err(ApiError::from)
            })
        })
        .await?;
    stored
        .try_into()
        .map_err(|_| ApiError::bare(Kind::Internal))
}

/// How many invites of a workspace one pass reminds; the next pass takes the rest.
const REMINDERS_PER_PASS: i64 = 20;

/// An invite whose reminder is this pass's to send.
struct Reminder {
    id: Uuid,
    email: String,
    token: InviteToken,
    from: InviteFrom,
}

/// Emails each user whose invite to `org_id` ends within two days, once ([`crate::notify::catch_up`]). Marked before
/// it is sent, so two servers never send two, and one that fails to go out is not tried again: the inviter still sees
/// the invite in the console. Nothing is marked while the links would not open for the reader.
pub(crate) async fn remind_invited(
    db: &crate::db::Database,
    org_id: Uuid,
    mailer: &dyn crate::notify::mailer::Mailer,
    console_url: Option<&str>,
) {
    let Some(console) = console_url.filter(|c| !crate::app::is_loopback_url(c)) else {
        return;
    };
    let due = db
        .with_org(org_id, move |c| {
            Box::pin(async move { claim_reminders(c, org_id).await })
        })
        .await;
    let due = match due {
        Ok(due) => due,
        Err(e) => {
            tracing::error!(org_id = %org_id, error.type = %crate::problem::db_error_type(&e), "invite reminders not read");
            return;
        }
    };
    for r in due {
        let mail = reminder_mail(console, r.token.link_text(), &r.from)
            .to(&r.email, format!("invite-reminder-{}", r.id));
        if let Err(e) = mailer.send(&mail).await {
            tracing::warn!(org_id = %org_id, error.type = e.code.as_str(), "invite reminder not sent");
        }
    }
}

async fn claim_reminders(c: &mut PgConnection, org_id: Uuid) -> sql::Result<Vec<Reminder>> {
    let rows = sql::query(
        "SELECT i.id, i.email, o.name AS workspace, coalesce(nullif(u.display_name, ''), u.email) AS inviter \
           FROM invites i JOIN orgs o ON o.id = i.org_id LEFT JOIN users u ON u.id = i.invited_by \
          WHERE i.org_id = $1 AND i.accepted_at IS NULL AND i.revoked_at IS NULL AND i.reminded_at IS NULL \
            AND i.expires_at > now() AND i.expires_at <= now() + interval '2 days' \
          ORDER BY i.expires_at LIMIT $2 FOR UPDATE OF i SKIP LOCKED",
    )
    .bind(org_id)
    .bind(REMINDERS_PER_PASS)
    .fetch_all(&mut *c)
    .await?;
    let mut due = Vec::with_capacity(rows.len());
    for r in rows {
        // No random source: left unmarked for the next pass.
        let Some((token, hash)) = InviteToken::mint() else {
            break;
        };
        let id: Uuid = r.try_get("id")?;
        sql::query("UPDATE invites SET reminder_hash = $2, reminded_at = now() WHERE id = $1")
            .bind(id)
            .bind(hash.as_slice())
            .execute(&mut *c)
            .await?;
        due.push(Reminder {
            id,
            email: r.try_get("email")?,
            token,
            from: InviteFrom {
                workspace: r.try_get("workspace")?,
                inviter: r.try_get("inviter")?,
            },
        });
    }
    Ok(due)
}

/// The one reminder of an invite that ends within two days, with a link of its own to the same invite.
pub(crate) fn reminder_mail(
    console: &str,
    token: &str,
    from: &InviteFrom,
) -> crate::notify::email::Message {
    let mut mail = invite_mail(console, token, from);
    let workspace = from.workspace.as_deref().unwrap_or("Locksmith");
    let title = format!("Your invite to {workspace} ends soon");
    let who = match &from.inviter {
        Some(i) => format!("{i} invited you to the {workspace} workspace on Locksmith. "),
        None => String::new(),
    };
    mail.content.body = format!(
        "{who}The invite works for less than two more days. Create your account with this email address to join. \
         This is the only reminder."
    );
    mail.subject.clone_from(&title);
    mail.content.title = title;
    mail
}

/// The email with an invite link, in the branded template: it names who invited and the workspace.
pub(crate) fn invite_mail(
    console: &str,
    token: &str,
    from: &InviteFrom,
) -> crate::notify::email::Message {
    use crate::notify::email::{Content, Message, Tone, icon_for};
    let link = format!("{}/#/invite/{token}", console.trim_end_matches('/'));
    let title = match &from.workspace {
        Some(w) => format!("Join {w} on Locksmith"),
        None => "You are invited to Locksmith".to_owned(),
    };
    let who = match (&from.inviter, &from.workspace) {
        (Some(i), Some(w)) => format!("{i} invited you to the {w} workspace on Locksmith. "),
        (Some(i), None) => format!("{i} invited you to a workspace on Locksmith. "),
        _ => String::new(),
    };
    let body = format!(
        "{who}Open this link and create your account with this email address to join the workspace. It works \
         once, for 7 days."
    );
    Message::new(
        Content {
            workspace: from
                .workspace
                .clone()
                .unwrap_or_else(|| "Locksmith".to_owned()),
            product: "Invite".to_owned(),
            icon: icon_for("Invite"),
            tone: Tone::Brand,
            title,
            body,
            rows: Vec::new(),
            href: Some(link),
            footer: INVITE_FOOTER.to_owned(),
        },
        "Join the workspace",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use OrgRole::{Admin, Member as Plain, Owner};

    #[test]
    fn the_invite_email_names_who_invited_and_the_workspace() {
        let from = InviteFrom {
            workspace: Some("Acme".to_owned()),
            inviter: Some("Olivia Owner".to_owned()),
        };
        let mail = invite_mail("https://ls.acme.test/", "tok", &from).rendered();
        assert_eq!(mail.subject, "Join Acme on Locksmith");
        assert!(
            mail.text
                .contains("Olivia Owner invited you to the Acme workspace on Locksmith.")
        );
        assert!(mail.text.contains("https://ls.acme.test/#/invite/tok"));
        let plain = invite_mail("https://ls.acme.test", "tok", &InviteFrom::default()).rendered();
        assert_eq!(plain.subject, "You are invited to Locksmith");
        assert!(plain.text.contains("\n\nOpen this link"));
    }

    #[test]
    fn an_owner_manages_everyone_an_admin_never_an_owner_a_member_nobody() {
        for target in [Owner, Admin, Plain] {
            for next in [None, Some(Owner), Some(Admin), Some(Plain)] {
                assert!(may_manage(Some(Owner), target, next));
                assert!(!may_manage(Some(Plain), target, next));
                assert!(!may_manage(None, target, next));
            }
        }
        assert!(may_manage(Some(Admin), Admin, Some(Plain)));
        assert!(may_manage(Some(Admin), Plain, None));
        assert!(!may_manage(Some(Admin), Owner, None));
        assert!(!may_manage(Some(Admin), Owner, Some(Plain)));
        assert!(!may_manage(Some(Admin), Plain, Some(Owner)));
    }

    #[test]
    fn email_follows_the_rule_invites_were_always_held_to() {
        for ok in [
            "a@b.co",
            "dave@acme.test",
            "first.last+tag@sub.example.com",
            "o'neil_1@x-y.io",
        ] {
            assert!(is_email(ok), "{ok}");
        }
        for bad in [
            "",
            "plain",
            "@acme.test",
            "a@",
            "a@acme",
            "a@acme.t",
            "a@.acme.test",
            "a@-acme.test",
            ".a@acme.test",
            "a.@acme.test",
            "a..b@acme.test",
            "a b@acme.test",
            "a@acme.t3st",
            "a@b@acme.test",
        ] {
            assert!(!is_email(bad), "{bad}");
        }
    }
}
