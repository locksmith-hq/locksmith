//! Who may use a key.

use super::*;

// ---- grants ----

#[utoipa::path(
    get,
    path = "/v1/kms/keys/{key_id}/grants",
    operation_id = "list_kms_grants",
    tag = "kms",
    summary = "The agents that may use a key (the project's viewers)",
    params(("key_id" = Uuid, Path, description = "Key id")),
    responses(
        (status = 200, description = "Oldest first", body = KmsGrantList),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn list_grants(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(key_id): ApiPath<Uuid>,
) -> Result<Json<KmsGrantList>, ApiError> {
    let access = state.access(org);
    let items = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let key = read_key(c, key_id, false).await?;
                require_viewer(c, &access, key.project_id).await?;
                let rows = sql::query(sqlx_core::sql_str::AssertSqlSafe(format!(
                    "SELECT {GRANT_COLS} FROM kms_key_grants WHERE key_id = $1 ORDER BY created_at, id"
                )))
                .bind(key_id)
                .fetch_all(&mut *c)
                .await?;
                rows.iter()
                    .map(grant_row)
                    .collect::<sql::Result<Vec<_>>>()
                    .map_err(ApiError::from)
            })
        })
        .await?;
    Ok(Json(KmsGrantList { items }))
}

#[utoipa::path(
    post,
    path = "/v1/kms/keys/{key_id}/grants",
    operation_id = "create_kms_grant",
    tag = "kms",
    summary = "Let an agent use a key for some operations (those who manage the project)",
    description = "The agent uses the key through the gateway and never receives it. One grant per agent and key; change it with `PATCH`.",
    params(("key_id" = Uuid, Path, description = "Key id")),
    request_body = NewKmsGrant,
    responses(
        (status = 201, description = "Given", body = KmsGrant),
        CreateErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn create_grant(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(key_id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<NewKmsGrant>,
) -> Result<Response, ApiError> {
    if input
        .expires_at
        .is_some_and(|t| t <= OffsetDateTime::now_utc())
    {
        return Err(ApiError::validation("`expires_at` must be in the future"));
    }
    let binder = org;
    let org_id = org.org_id;
    let actor = org.actor();
    let me = org.user;
    let access = state.access(org);
    let grant = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let key = read_key(c, key_id, false).await?;
                require_manager(c, &access, key.project_id).await?;
                let ops = op_strings(&check_operations(spec_of_key(&key)?, &input.operations)?);
                let people = crate::agent_rights::agent_people(c, input.agent_id)
                    .await?
                    .ok_or_else(|| ApiError::unprocessable("no such agent in this workspace"))?;
                crate::agent_rights::may_grant_to(&binder, &people)?;
                let row = sql::query(sqlx_core::sql_str::AssertSqlSafe(format!(
                    "INSERT INTO kms_key_grants (org_id, key_id, agent_id, operations, expires_at, created_by) \
                     VALUES ($1, $2, $3, $4, $5, $6) RETURNING {GRANT_COLS}"
                )))
                .bind(org_id)
                .bind(key_id)
                .bind(input.agent_id)
                .bind(&ops)
                .bind(input.expires_at)
                .bind(me)
                .fetch_one(&mut *c)
                .await
                .map_err(|e| {
                    let unique = e
                        .as_database_error()
                        .is_some_and(|d| d.kind() == sqlx_core::error::ErrorKind::UniqueViolation);
                    if unique {
                        ApiError::conflict("this agent already has a grant on this key; change it instead")
                    } else {
                        e.into()
                    }
                })?;
                let grant = grant_row(&row)?;
                crate::audit::append(
                    c,
                    org_id,
                    &grant_event(kind::KMS_GRANT_GIVEN, actor, &key, &grant),
                )
                .await?;
                Ok::<_, ApiError>(grant)
            })
        })
        .await?;
    Ok(created(
        format!("/v1/kms/keys/{key_id}/grants/{}", grant.id),
        grant,
    ))
}

#[utoipa::path(
    patch,
    path = "/v1/kms/keys/{key_id}/grants/{grant_id}",
    operation_id = "update_kms_grant",
    tag = "kms",
    summary = "Change what an agent may do with a key, or until when (those who manage the project)",
    params(
        ("key_id" = Uuid, Path, description = "Key id"),
        ("grant_id" = Uuid, Path, description = "Grant id"),
    ),
    request_body = KmsGrantUpdate,
    responses(
        (status = 200, description = "Changed", body = KmsGrant),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn update_grant(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath((key_id, grant_id)): ApiPath<(Uuid, Uuid)>,
    ApiJson(input): ApiJson<KmsGrantUpdate>,
) -> Result<Json<KmsGrant>, ApiError> {
    if input.clear_expiry && input.expires_at.is_some() {
        return Err(ApiError::validation(
            "send `expires_at` or `clear_expiry`, not both",
        ));
    }
    if input
        .expires_at
        .is_some_and(|t| t <= OffsetDateTime::now_utc())
    {
        return Err(ApiError::validation("`expires_at` must be in the future"));
    }
    let binder = org;
    let org_id = org.org_id;
    let actor = org.actor();
    let access = state.access(org);
    let grant = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let key = read_key(c, key_id, false).await?;
                require_manager(c, &access, key.project_id).await?;
                let ops = match &input.operations {
                    Some(o) => Some(op_strings(&check_operations(spec_of_key(&key)?, o)?)),
                    None => None,
                };
                let agent: Option<Uuid> = sql::query_scalar(
                    "SELECT agent_id FROM kms_key_grants WHERE id = $1 AND key_id = $2 FOR UPDATE",
                )
                .bind(grant_id)
                .bind(key_id)
                .fetch_optional(&mut *c)
                .await?;
                let agent = agent.ok_or_else(ApiError::not_found)?;
                if let Some(people) = crate::agent_rights::agent_people(c, agent).await? {
                    crate::agent_rights::may_grant_to(&binder, &people)?;
                }
                let row = sql::query(sqlx_core::sql_str::AssertSqlSafe(format!(
                    "UPDATE kms_key_grants SET operations = coalesce($2, operations), \
                       expires_at = CASE WHEN $4 THEN NULL ELSE coalesce($3, expires_at) END \
                     WHERE id = $1 RETURNING {GRANT_COLS}"
                )))
                .bind(grant_id)
                .bind(ops)
                .bind(input.expires_at)
                .bind(input.clear_expiry)
                .fetch_one(&mut *c)
                .await?;
                let grant = grant_row(&row)?;
                crate::audit::append(
                    c,
                    org_id,
                    &grant_event(kind::KMS_GRANT_CHANGED, actor, &key, &grant),
                )
                .await?;
                Ok::<_, ApiError>(grant)
            })
        })
        .await?;
    Ok(Json(grant))
}

#[utoipa::path(
    delete,
    path = "/v1/kms/keys/{key_id}/grants/{grant_id}",
    operation_id = "delete_kms_grant",
    tag = "kms",
    summary = "Stop an agent using a key (those who manage the project)",
    params(
        ("key_id" = Uuid, Path, description = "Key id"),
        ("grant_id" = Uuid, Path, description = "Grant id"),
    ),
    responses(
        (status = 204, description = "Removed"),
        super::super::responses::DeleteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn delete_grant(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath((key_id, grant_id)): ApiPath<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let org_id = org.org_id;
    let actor = org.actor();
    let access = state.access(org);
    state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let key = read_key(c, key_id, false).await?;
                require_manager(c, &access, key.project_id).await?;
                let row = sql::query(sqlx_core::sql_str::AssertSqlSafe(format!(
                    "DELETE FROM kms_key_grants WHERE id = $1 AND key_id = $2 RETURNING {GRANT_COLS}"
                )))
                .bind(grant_id)
                .bind(key_id)
                .fetch_optional(&mut *c)
                .await?;
                let grant = super::super::one(row, grant_row)?;
                crate::audit::append(
                    c,
                    org_id,
                    &grant_event(kind::KMS_GRANT_REMOVED, actor, &key, &grant),
                )
                .await?;
                Ok::<_, ApiError>(StatusCode::NO_CONTENT)
            })
        })
        .await
}
