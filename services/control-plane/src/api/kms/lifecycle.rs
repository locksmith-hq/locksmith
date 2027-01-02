//! Changing, rotating and deleting a key.

use super::*;

#[utoipa::path(
    patch,
    path = "/v1/kms/keys/{key_id}",
    operation_id = "update_kms_key",
    tag = "kms",
    summary = "Change a key's description, turn it off or on, set its rotation schedule or retire old versions (those who manage the project)",
    params(("key_id" = Uuid, Path, description = "Key id")),
    request_body = KmsKeyUpdate,
    responses(
        (status = 200, description = "Changed", body = KmsKey),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn update_key(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(key_id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<KmsKeyUpdate>,
) -> Result<Json<KmsKey>, ApiError> {
    if let Some(d) = &input.description {
        check_description(d)?;
    }
    if let Some(d) = input.rotation_days.filter(|d| *d != 0) {
        check_rotation(d)?;
    }
    let org_id = org.org_id;
    let actor = org.actor();
    let access = state.access(org);
    let key = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let before = read_key(c, key_id, true).await?;
                require_manager(c, &access, before.project_id).await?;
                if input.enabled.is_some() && before.state == "pending_deletion" {
                    return Err(ApiError::conflict(
                        "the key is pending deletion; cancel the deletion first",
                    ));
                }
                if let Some(m) = input.min_version
                    && (m < before.min_version || m > before.primary_version)
                {
                    return Err(ApiError::validation(format!(
                        "`min_version` must be {} to {}: retired versions stay retired",
                        before.min_version, before.primary_version
                    )));
                }
                let state_to = input
                    .enabled
                    .map(|on| if on { "enabled" } else { "disabled" });
                let rotation: Option<Option<i32>> =
                    input.rotation_days.map(|d| (d != 0).then_some(d as i32));
                sql::query(
                    "UPDATE kms_keys SET \
                       description = coalesce($2, description), \
                       state = coalesce($3, state), \
                       min_version = coalesce($4, min_version), \
                       rotation_days = CASE WHEN $5 THEN $6::int ELSE rotation_days END, \
                       next_rotation_at = CASE WHEN NOT $5 THEN next_rotation_at \
                                               WHEN $6::int IS NULL THEN NULL \
                                               ELSE now() + make_interval(days => $6::int) END, \
                       updated_at = now() \
                     WHERE id = $1",
                )
                .bind(key_id)
                .bind(input.description.as_deref())
                .bind(state_to)
                .bind(input.min_version.map(|m| m as i32))
                .bind(rotation.is_some())
                .bind(rotation.flatten())
                .execute(&mut *c)
                .await?;
                let key = read_key(c, key_id, false).await?;
                let state_changed = (key.state != before.state)
                    .then(|| Text::parse(&key.state).ok())
                    .flatten();
                let retired_to = (key.min_version != before.min_version).then_some(key.min_version);
                let extra = move |mut a: Attrs| {
                    if let Some(t) = state_changed {
                        a = a.text(attr::STATE, t);
                    }
                    if let Some(m) = retired_to {
                        a = a.int(attr::VERSION, i64::from(m));
                    }
                    a
                };
                crate::audit::append(
                    c,
                    org_id,
                    &key_event(kind::KMS_KEY_CHANGED, actor, org_id, &key, extra),
                )
                .await?;
                Ok::<_, ApiError>(key)
            })
        })
        .await?;
    Ok(Json(key))
}

#[utoipa::path(
    post,
    path = "/v1/kms/keys/{key_id}/rotate",
    operation_id = "rotate_kms_key",
    tag = "kms",
    summary = "Give a key a new version now (those who manage the project)",
    description = "The new version encrypts and signs from now on; older versions keep decrypting and verifying until retired with `min_version`.",
    params(("key_id" = Uuid, Path, description = "Key id")),
    responses(
        (status = 200, description = "Rotated", body = KmsKey),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn rotate_key(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(key_id): ApiPath<Uuid>,
) -> Result<Json<KmsKey>, ApiError> {
    let kms = wrapper(&state)?;
    let org_id = org.org_id;
    let actor = org.actor();
    let access = state.access(org);
    let key = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let before = read_key(c, key_id, true).await?;
                require_manager(c, &access, before.project_id).await?;
                if before.state == "pending_deletion" {
                    return Err(ApiError::conflict("the key is pending deletion"));
                }
                let key = rotate_locked(c, kms.as_ref(), org_id, &before).await?;
                crate::audit::append(
                    c,
                    org_id,
                    &key_event(kind::KMS_KEY_ROTATED, actor, org_id, &key, |a| {
                        a.int(attr::VERSION, i64::from(key.primary_version))
                    }),
                )
                .await?;
                Ok::<_, ApiError>(key)
            })
        })
        .await?;
    Ok(Json(key))
}

#[utoipa::path(
    post,
    path = "/v1/kms/keys/{key_id}/deletion",
    operation_id = "schedule_kms_key_deletion",
    tag = "kms",
    summary = "Schedule a key's deletion (those who manage the project)",
    description = "The key stops working at once. Until the date (7 to 30 days out; the workspace's default wait when left out) the deletion can be cancelled; after it, nothing the key encrypted can be read again.",
    params(("key_id" = Uuid, Path, description = "Key id")),
    request_body = KmsKeyDeletion,
    responses(
        (status = 200, description = "Scheduled", body = KmsKey),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn schedule_deletion(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(key_id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<KmsKeyDeletion>,
) -> Result<Json<KmsKey>, ApiError> {
    if input
        .waiting_days
        .is_some_and(|d| !(MIN_DELETION_DAYS..=MAX_DELETION_DAYS).contains(&d))
    {
        return Err(ApiError::validation("`waiting_days` must be 7 to 30"));
    }
    let org_id = org.org_id;
    let actor = org.actor();
    let access = state.access(org);
    let key = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let before = read_key(c, key_id, true).await?;
                require_manager(c, &access, before.project_id).await?;
                if before.state == "pending_deletion" {
                    return Err(ApiError::conflict("the key is already pending deletion"));
                }
                let days = match input.waiting_days {
                    Some(d) => d,
                    None => defaults(c, org_id).await?.deletion_days,
                };
                sql::query(
                    "UPDATE kms_keys SET state = 'pending_deletion', \
                       deletion_at = now() + make_interval(days => $2), updated_at = now() \
                     WHERE id = $1",
                )
                .bind(key_id)
                .bind(days as i32)
                .execute(&mut *c)
                .await?;
                let key = read_key(c, key_id, false).await?;
                crate::audit::append(
                    c,
                    org_id,
                    &key_event(kind::KMS_KEY_DELETION_SCHEDULED, actor, org_id, &key, |a| {
                        a.int(attr::DAYS, i64::from(days))
                    }),
                )
                .await?;
                Ok::<_, ApiError>(key)
            })
        })
        .await?;
    Ok(Json(key))
}

#[utoipa::path(
    delete,
    path = "/v1/kms/keys/{key_id}/deletion",
    operation_id = "cancel_kms_key_deletion",
    tag = "kms",
    summary = "Take back a key's scheduled deletion before its date (those who manage the project)",
    description = "The key comes back turned off (`disabled`); turn it on with `PATCH`.",
    params(("key_id" = Uuid, Path, description = "Key id")),
    responses(
        (status = 200, description = "Cancelled", body = KmsKey),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn cancel_deletion(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(key_id): ApiPath<Uuid>,
) -> Result<Json<KmsKey>, ApiError> {
    let org_id = org.org_id;
    let actor = org.actor();
    let access = state.access(org);
    let key = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let before = read_key(c, key_id, true).await?;
                require_manager(c, &access, before.project_id).await?;
                let n = sql::query(concat!(
                    "UPDATE kms_keys SET state = 'disabled', deletion_at = NULL, updated_at = now() \
                     WHERE id = $1 AND state = 'pending_deletion' AND ",
                    key_exists!()
                ))
                .bind(key_id)
                .execute(&mut *c)
                .await?
                .rows_affected();
                if n == 0 {
                    return Err(ApiError::conflict(
                        "the key is not pending deletion, or its deletion date has passed",
                    ));
                }
                let key = read_key(c, key_id, false).await?;
                crate::audit::append(
                    c,
                    org_id,
                    &key_event(
                        kind::KMS_KEY_DELETION_CANCELLED,
                        actor,
                        org_id,
                        &key,
                        |a| a,
                    ),
                )
                .await?;
                Ok::<_, ApiError>(key)
            })
        })
        .await?;
    Ok(Json(key))
}
