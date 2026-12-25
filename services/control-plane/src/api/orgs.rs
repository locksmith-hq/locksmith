//! Orgs: create, list, get (by id, or as `current` for a caller that does not know its org id,
//! such as the web console after sign-in), rename, delete and the icon.
//!
//! A signed-in person creates a team org and owns it; an owner or admin renames it and sets its
//! icon; only an owner deletes it. A delete is a soft delete, like every delete in Locksmith.
//! Each change is appended to the org's ledger in the same transaction, so nothing happens
//! unrecorded and a failed append undoes the change.

use axum::Json;
use axum::extract::State;
use axum::response::Response;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use axum::http::StatusCode;
use utoipa::IntoParams;

use super::extract::{ApiJson, ApiPath, ApiQuery};
use super::responses::{DeleteErrors, DevCreateErrors, ListErrors, ReadErrors, WriteErrors};
use super::{PageParams, Paged, created, one, utc, validate_name};
use crate::app::AppState;
use crate::audit;
use crate::auth::{OrgBinding, OrgRole, Person};
use crate::authz::Permission;
use crate::db::sql::{self, Row};
use crate::notify::told;
use crate::problem::ApiError;
use crate::public_id::Kind;

#[derive(Debug, Serialize, ToSchema)]
pub struct Org {
    /// The org's public id (`org_` and 14 characters).
    pub id: String,
    /// Opaque sealing data (the org's internal id, base64url): what a share link's value is bound to.
    pub seal_ref: String,
    pub name: String,
    pub region: String,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub updated_at: OffsetDateTime,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewOrg {
    pub name: String,
}

macro_rules! cols {
    () => {
        "id, public_id, name, region, created_at, updated_at"
    };
}

fn from_row(r: &sql::PgRow) -> sql::Result<Org> {
    Ok(Org {
        id: r.try_get("public_id")?,
        seal_ref: crate::public_id::to_ref(r.try_get("id")?),
        name: r.try_get("name")?,
        region: r.try_get("region")?,
        created_at: utc(r, "created_at")?,
        updated_at: utc(r, "updated_at")?,
    })
}

/// `POST /v1/orgs`. A signed-in person creates a team org and becomes its owner, and
/// `org.created` goes to the ledger; `X-Locksmith-Org` plays no part. Without a token it is the
/// dev-only create (design decision 7), which adds no member and records nothing: the body is
/// parsed first (`400`), then without dev auth there is no way to name an org, so the request
/// is `401` and no query runs. The app generates a UUIDv7, binds it as the org context, and
/// inserts through row-level security.
#[utoipa::path(
    post,
    path = "/v1/orgs",
    operation_id = "create_org",
    tag = "orgs",
    summary = "Create an org",
    request_body = NewOrg,
    responses(
        (status = 201, description = "Created", body = Org, headers(("Location" = String, description = "URL of the new resource"))),
        DevCreateErrors,
    ),
    security(("bearer" = [])),
)]
pub async fn create(
    State(state): State<AppState>,
    Person(owner): Person,
    ApiJson(input): ApiJson<NewOrg>,
) -> Result<Response, ApiError> {
    if owner.is_none() && !state.dev_auth() {
        return Err(ApiError::unauthenticated());
    }
    // A self-hosted single-workspace install has exactly the workspace its setup made.
    if owner.is_some() && state.single_workspace().is_some() {
        return Err(ApiError::conflict("this install has one workspace"));
    }
    validate_name(&input.name)?;
    let id = Uuid::now_v7();
    let max_owned = state.max_owned_workspaces();
    let org = state
        .db()
        .with_org(id, move |c| {
            Box::pin(async move {
                if let (Some(owner), Some(max)) = (owner, max_owned) {
                    refuse_past_owned_cap(c, owner, max).await?;
                }
                let row = sql::query(concat!(
                    "INSERT INTO orgs (id, name, created_by) VALUES ($1, $2, $3) RETURNING ",
                    cols!()
                ))
                .bind(id)
                .bind(input.name)
                .bind(owner)
                .fetch_one(&mut *c)
                .await?;
                if let Some(owner) = owner {
                    sql::query(
                        "INSERT INTO memberships (org_id, user_id, role) VALUES ($1, $2, 'owner')",
                    )
                    .bind(id)
                    .bind(owner)
                    .execute(&mut *c)
                    .await?;
                    audit::append(c, id, &audit::org_created(owner, id)).await?;
                }
                Ok::<_, ApiError>(from_row(&row)?)
            })
        })
        .await?;
    Ok(created(format!("/v1/orgs/{}", org.id), org))
}

/// `403 plan-limit` when `owner` already owns `max` workspaces they created that are not deleted, the first one made
/// at sign-up included (`LOCKSMITH_MAX_OWNED_WORKSPACES`, decision WA-3). A workspace they joined by invite never
/// counts, even once they own it, and neither does one they created and handed over. Concurrent creates by one person
/// wait on a per-person lock, so the cap holds.
async fn refuse_past_owned_cap(
    c: &mut sql::PgConnection,
    owner: Uuid,
    max: u32,
) -> Result<(), ApiError> {
    sql::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!("owned-workspaces:{owner}"))
        .execute(&mut *c)
        .await?;
    if created_count(c, owner).await? >= i64::from(max) {
        return Err(ApiError::new(
            crate::problem::Kind::PlanLimit,
            format!(
                "a user can create at most {max} workspaces; joining one by invite does not count"
            ),
        ));
    }
    Ok(())
}

/// How many workspaces `user` created and still owns, not deleted: what [`refuse_past_owned_cap`] counts.
/// `app.login_user` shows the user's own memberships, and the workspaces they name, for the count, and is cleared
/// again.
pub(crate) async fn created_count(c: &mut sql::PgConnection, user: Uuid) -> sql::Result<i64> {
    sql::query("SELECT set_config('app.login_user', $1, true)")
        .bind(user.to_string())
        .execute(&mut *c)
        .await?;
    let created: i64 = sql::query_scalar(
        "SELECT count(*) FROM memberships m JOIN orgs o ON o.id = m.org_id \
         WHERE m.user_id = $1 AND m.role = 'owner' AND o.created_by = $1 AND o.deleted_at IS NULL",
    )
    .bind(user)
    .fetch_one(&mut *c)
    .await?;
    sql::query("SELECT set_config('app.login_user', '', true)")
        .execute(&mut *c)
        .await?;
    Ok(created)
}

/// One org of `GET /v1/orgs`.
#[derive(Debug, Serialize, ToSchema)]
pub struct OrgListItem {
    /// The org's public id: the value of `X-Locksmith-Org` that selects it.
    pub id: String,
    pub name: String,
    /// The caller's role in it.
    pub role: OrgRole,
}

/// `GET /v1/orgs`: the orgs the signed-in person belongs to, with their role in each (T6
/// decision 7). `app.login_user` shows the caller's own memberships, and the orgs they name,
/// beyond the bound org. The dev header names an org but no person, so it lists the bound org
/// alone, as `owner` (the header already acts with full rights in that org).
#[utoipa::path(
    get,
    path = "/v1/orgs",
    operation_id = "list_orgs",
    tag = "orgs",
    summary = "List the caller's orgs",
    params(PageParams),
    responses(
        (status = 200, description = "OK", body = Paged<OrgListItem>),
        ListErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn list(
    State(state): State<AppState>,
    org: Result<OrgBinding, ApiError>,
    ApiQuery(page): ApiQuery<PageParams>,
) -> Result<Json<Paged<OrgListItem>>, ApiError> {
    let page = page.resolve()?;
    // A user in no workspace yet (decision WA-2) is in none: an empty list, so a console offers to create one.
    let org = match org {
        Err(e) if e.kind == crate::problem::Kind::NoWorkspace => {
            return Ok(Json(Paged::keyed(Vec::new(), page)));
        }
        other => other?,
    };
    let org_id = org.org_id;
    let user = org.user;
    // A self-hosted install lists its workspace alone (the request is always bound to it).
    let only = state.single_workspace().map(|_| org_id);
    let rows = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let Some(user) = user else {
                    let rows = sql::query(
                        "SELECT id, public_id, name, 'owner' AS role FROM orgs \
                         WHERE id = $1 AND ($2::uuid IS NULL OR id > $2)",
                    )
                    .bind(org_id)
                    .bind(page.after)
                    .fetch_all(c)
                    .await?;
                    return Ok::<_, ApiError>(rows);
                };
                sql::query("SELECT set_config('app.login_user', $1, true)")
                    .bind(user.to_string())
                    .execute(&mut *c)
                    .await?;
                let rows = sql::query(
                    "SELECT o.id, o.public_id, o.name, m.role \
                     FROM memberships m \
                     JOIN orgs o ON o.id = m.org_id \
                     WHERE m.user_id = $1 AND o.deleted_at IS NULL \
                       AND ($2::uuid IS NULL OR o.id > $2) \
                       AND ($4::uuid IS NULL OR o.id = $4) \
                     ORDER BY o.id LIMIT $3",
                )
                .bind(user)
                .bind(page.after)
                .bind(page.fetch())
                .bind(only)
                .fetch_all(c)
                .await?;
                Ok(rows)
            })
        })
        .await?;
    let items = super::all(&rows, |r| {
        Ok((
            r.try_get("id")?,
            OrgListItem {
                id: r.try_get("public_id")?,
                name: r.try_get("name")?,
                role: OrgRole::parse(r.try_get("role")?)
                    .ok_or_else(|| sql::Error::Decode("unknown org role".into()))?,
            },
        ))
    })?;
    Ok(Json(Paged::keyed(items, page)))
}

/// `GET /v1/orgs/current`: the org the request is bound to. A human's org is resolved on the
/// server from the verified user, so the console needs no org claim in the token to learn it.
#[utoipa::path(
    get,
    path = "/v1/orgs/current",
    operation_id = "get_current_org",
    tag = "orgs",
    summary = "Get the caller's org",
    responses(
        (status = 200, description = "OK", body = Org),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn get_current(
    State(state): State<AppState>,
    org: OrgBinding,
) -> Result<Json<Org>, ApiError> {
    Ok(Json(load(&state, org).await?))
}

/// `GET /v1/orgs/{org_id}`: only the bound org exists as far as a request can tell.
#[utoipa::path(
    get,
    path = "/v1/orgs/{org_id}",
    operation_id = "get_org",
    tag = "orgs",
    summary = "Get the bound org",
    params(("org_id" = String, Path, description = "Org public id")),
    responses(
        (status = 200, description = "OK", body = Org),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn get_one(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(org_id): ApiPath<String>,
) -> Result<Json<Org>, ApiError> {
    let found = load(&state, org).await?;
    if found.id != org_id {
        return Err(ApiError::not_found());
    }
    Ok(Json(found))
}

/// The bound org's row, read inside its own tenant transaction.
async fn load(state: &AppState, scope: impl Into<crate::db::Scope>) -> Result<Org, ApiError> {
    let scope = scope.into();
    let org_id = scope.org_id;
    state
        .db()
        .with_org(scope, move |c| {
            Box::pin(async move {
                let row = sql::query(concat!("SELECT ", cols!(), " FROM orgs WHERE id = $1"))
                    .bind(org_id)
                    .fetch_optional(c)
                    .await?;
                one(row, from_row)
            })
        })
        .await
}

/// The org a path names (by public id), when it is the bound one. Only the bound org exists as far as a request
/// can tell: another id, or a malformed one, is `404`.
async fn bound(state: &AppState, org: OrgBinding, path_id: &str) -> Result<Uuid, ApiError> {
    if !Kind::Org.is(path_id) {
        return Err(ApiError::not_found());
    }
    let path_id = path_id.to_owned();
    let org_id = org.org_id;
    state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                // The orgs policy shows the bound org alone: any other id is not found.
                let id = Kind::Org.resolve(c, &path_id).await?;
                if id == org_id {
                    Ok(id)
                } else {
                    Err(ApiError::not_found())
                }
            })
        })
        .await
}

/// Path of the org routes that change the bound org.
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Path)]
pub struct OrgPath {
    /// Org public id. It must be the org the request is bound to.
    org_id: String,
}

/// `PATCH /v1/orgs/{org_id}`: an owner or admin renames the bound org. The body is checked
/// before the path, so a bad body is `400` whatever the path names.
#[utoipa::path(
    patch,
    path = "/v1/orgs/{org_id}",
    operation_id = "rename_org",
    tag = "orgs",
    summary = "Rename the bound org",
    params(OrgPath),
    request_body = NewOrg,
    responses(
        (status = 200, description = "OK", body = Org),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn rename(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(path): ApiPath<OrgPath>,
    ApiJson(input): ApiJson<NewOrg>,
) -> Result<Json<Org>, ApiError> {
    let org_id = bound(&state, org, &path.org_id).await?;
    let me = org.require_user(Permission::WorkspaceSettings)?;
    validate_name(&input.name)?;
    let renamed = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let row = sql::query(concat!(
                    "UPDATE orgs SET name = $2, updated_at = now() WHERE id = $1 RETURNING ",
                    cols!()
                ))
                .bind(org_id)
                .bind(input.name)
                .fetch_optional(&mut *c)
                .await?;
                let renamed = one(row, from_row)?;
                audit::append(c, org_id, &audit::org_renamed(me, org_id)).await?;
                Ok::<_, ApiError>(renamed)
            })
        })
        .await?;
    Ok(Json(renamed))
}

/// `DELETE /v1/orgs/{org_id}`: an owner deletes the bound workspace, refused while it holds a secret. Any workspace
/// may be deleted, the first one included (one kind of workspace, decision WA-2): a request that names none then acts
/// in another of the user's, or gets `409` no-workspace.
///
/// It is a soft delete: the org is marked `deleted_at` and from then on no request can act in it
/// ([`crate::db::Database::with_org`] refuses to bind it), so it is on nobody's list and cannot
/// be selected. Its rows and its ledger stay until the retention purge that regulations require.
/// Open invites and MCP clients are revoked, because they are accepted or used without binding
/// the org first.
#[utoipa::path(
    delete,
    path = "/v1/orgs/{org_id}",
    operation_id = "delete_org",
    tag = "orgs",
    summary = "Delete the bound org",
    params(OrgPath),
    responses(
        (status = 204, description = "Deleted"),
        DeleteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn delete(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(path): ApiPath<OrgPath>,
) -> Result<StatusCode, ApiError> {
    let org_id = bound(&state, org, &path.org_id).await?;
    let me = org.require_user(Permission::WorkspaceDelete)?;
    let single = state.single_workspace().is_some();
    let change = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                // A self-hosted single-workspace install serves only its own workspace (migration 0125 marks it):
                // deleting it would leave the install with none and refuse every request.
                if single && crate::install::workspace_in(&mut *c).await? == Some(org_id) {
                    return Err(ApiError::conflict(
                        "this install's workspace cannot be deleted",
                    ));
                }
                let has = |query: &'static str| sql::query_scalar::<_, bool>(query).bind(org_id);
                if has("SELECT EXISTS (SELECT 1 FROM secrets WHERE org_id = $1)")
                    .fetch_one(&mut *c)
                    .await?
                {
                    return Err(ApiError::conflict("the organization still has secrets"));
                }
                // Read while the workspace can still be: every owner is told, the one who deletes it included.
                let owners: Vec<Uuid> = sql::query_scalar(
                    "SELECT user_id FROM memberships WHERE org_id = $1 AND role = 'owner'",
                )
                .bind(org_id)
                .fetch_all(&mut *c)
                .await?;
                let change = told::change(c, org_id, me, &owners).await?;
                for statement in [
                    "UPDATE invites SET revoked_at = now() \
                     WHERE org_id = $1 AND accepted_at IS NULL AND revoked_at IS NULL",
                    "UPDATE mcp_clients SET revoked_at = now() \
                     WHERE org_id = $1 AND revoked_at IS NULL",
                    "UPDATE orgs SET deleted_at = now() WHERE id = $1",
                ] {
                    sql::query(statement).bind(org_id).execute(&mut *c).await?;
                }
                audit::append(c, org_id, &audit::org_deleted(me, org_id)).await?;
                Ok::<_, ApiError>(change)
            })
        })
        .await?;
    told::tell(&state, &change, "workspace-deleted", told::deleted_mail).await;
    Ok(StatusCode::NO_CONTENT)
}

/// The longest icon data URL: 64 KB of image, base64, inside the API's body limit (migration 0033).
pub const MAX_ICON_CHARS: usize = 90_000;

/// The workspace's icon (its logo), or null when it has none.
#[derive(Debug, Serialize, ToSchema)]
pub struct OrgIcon {
    #[schema(required = true)]
    pub icon: Option<String>,
}

/// Body of `PUT /v1/orgs/current/icon`: an image data URL, or null to clear the icon. The field
/// must be present.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewOrgIcon {
    #[serde(deserialize_with = "present")]
    #[schema(required = true)]
    pub icon: Option<String>,
}

/// A nullable field that must still be sent: without a `default`, serde refuses its absence.
fn present<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    Option::<String>::deserialize(d)
}

/// An image data URL the console shows as an `<img>`: PNG, JPEG, WebP or SVG, base64, at most
/// [`MAX_ICON_CHARS`] long (the same rule as the column's check constraint).
fn is_icon_data_url(icon: &str) -> bool {
    let Some(rest) = icon.strip_prefix("data:image/") else {
        return false;
    };
    let Some(data) = ["png", "jpeg", "webp", "svg+xml"]
        .iter()
        .find_map(|kind| rest.strip_prefix(kind)?.strip_prefix(";base64,"))
    else {
        return false;
    };
    let body = data.trim_end_matches('=');
    icon.len() <= MAX_ICON_CHARS
        && data.len() - body.len() <= 2
        && !body.is_empty()
        && body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
}

/// `GET /v1/orgs/current/icon`: the bound org's icon, for anyone in it.
#[utoipa::path(
    get,
    path = "/v1/orgs/current/icon",
    operation_id = "get_org_icon",
    tag = "orgs",
    summary = "Get the bound org's icon",
    responses(
        (status = 200, description = "OK", body = OrgIcon),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn get_icon(
    State(state): State<AppState>,
    org: OrgBinding,
) -> Result<Json<OrgIcon>, ApiError> {
    let org_id = org.org_id;
    let icon = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let icon: Option<Option<String>> =
                    sql::query_scalar("SELECT icon FROM orgs WHERE id = $1")
                        .bind(org_id)
                        .fetch_optional(c)
                        .await?;
                Ok::<_, ApiError>(icon.flatten())
            })
        })
        .await?;
    Ok(Json(OrgIcon { icon }))
}

/// `PUT /v1/orgs/current/icon`: an owner or admin sets the bound org's icon, or clears it with
/// null. The icon is how the workspace looks, not who may do what, so it is not an audit event.
#[utoipa::path(
    put,
    path = "/v1/orgs/current/icon",
    operation_id = "set_org_icon",
    tag = "orgs",
    summary = "Set or clear the bound org's icon",
    request_body = NewOrgIcon,
    responses(
        (status = 200, description = "OK", body = OrgIcon),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn set_icon(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiJson(input): ApiJson<NewOrgIcon>,
) -> Result<Json<OrgIcon>, ApiError> {
    org.require_user(Permission::WorkspaceSettings)?;
    if input.icon.as_deref().is_some_and(|i| !is_icon_data_url(i)) {
        return Err(ApiError::validation(
            "`icon` must be a base64 PNG, JPEG, WebP or SVG data URL of at most 64 KB",
        ));
    }
    let org_id = org.org_id;
    let icon = input.icon;
    let stored = icon.clone();
    state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                sql::query("UPDATE orgs SET icon = $2, updated_at = now() WHERE id = $1")
                    .bind(org_id)
                    .bind(stored)
                    .execute(c)
                    .await?;
                Ok::<_, ApiError>(())
            })
        })
        .await?;
    Ok(Json(OrgIcon { icon }))
}

#[cfg(test)]
mod tests {
    use super::is_icon_data_url;

    #[test]
    fn icon_is_a_small_base64_image_data_url() {
        for ok in [
            "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAE=",
            "data:image/svg+xml;base64,PHN2Zy8+",
            "data:image/jpeg;base64,AA==",
            "data:image/webp;base64,AAAA",
        ] {
            assert!(is_icon_data_url(ok), "{ok}");
        }
        let long = format!("data:image/png;base64,{}", "A".repeat(90_000));
        for bad in [
            "https://example.com/logo.png",
            "data:text/html;base64,PHNjcmlwdD4=",
            "data:image/png;base64,not base64!",
            "data:image/png;base64,",
            "data:image/png;base64,AA===",
            "data:image/gif;base64,AAAA",
            long.as_str(),
        ] {
            assert!(!is_icon_data_url(bad), "{}", &bad[..bad.len().min(40)]);
        }
    }
}
