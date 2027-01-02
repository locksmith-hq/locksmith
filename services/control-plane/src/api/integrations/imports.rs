//! Importing a provider's values into an environment.

use super::*;

/// Why nothing is imported into an environment whose changes wait for approval ([`crate::secret_changes`]).
const IMPORT_NEEDS_APPROVAL: &str = "Changes to this environment's secrets need approval, so values can't be imported into it. Turn that off first.";

/// What to do with keys the environment already has when importing.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewImport {
    /// Replace a key the environment already has with the other system's value (a new version). Off: keep ours.
    #[serde(default)]
    pub overwrite: bool,
}

/// How an import went: counts, and a short code when it failed.
#[derive(Debug, Serialize, ToSchema)]
pub struct ImportResult {
    /// Keys that were not in the environment and are now.
    pub created: u32,
    /// Keys the environment had, given the other system's value as a new version.
    pub updated: u32,
    /// Keys whose value is the same in both places.
    pub unchanged: u32,
    /// Keys left as they were: the environment already has them, or their name does not fit.
    pub skipped: u32,
    /// A short code when nothing was imported (`auth`, `unsupported`, `egress_denied`, ...).
    pub error: Option<String>,
}

#[utoipa::path(
    post,
    path = "/v1/syncs/{sync_id}/import",
    operation_id = "import_sync",
    tag = "integrations",
    summary = "Copy the keys a sync's place in the other system holds into its environment (those who manage the project and may change the environment)",
    description = "The gateway reads the values there, seals each one to the environment key and stores it, so the API never sees a value. Keys whose names start and end with the sync's prefix and suffix are imported, without them; with no prefix or suffix, every key is. A key the environment already has keeps its value unless `overwrite` is set.",
    params(("sync_id" = Uuid, Path, description = "Sync id")),
    request_body = NewImport,
    responses(
        (status = 200, description = "It ran; `error` says why when nothing was imported", body = ImportResult),
        (status = 409, description = "The sync is running, or its system cannot give values back"),
        (status = 503, description = "This server is not connected to a gateway"),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn import_sync(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(sync_id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<NewImport>,
) -> Result<Json<ImportResult>, ApiError> {
    let Some(runner) = state.sync_runner().cloned() else {
        return Err(ApiError::new(
            Kind::Unavailable,
            "Importing needs the gateway, and this server is not connected to one.",
        ));
    };
    let org_id = org.org_id;
    let actor = org.actor();
    let by = match actor {
        Actor::User(u) => Some(u),
        _ => None,
    };
    let access = state.access(org);
    let mode = if input.overwrite { "overwrite" } else { "skip" };
    // 1. Mark it running as an import, keeping what its own runs showed so the import leaves no trace there.
    let (facts, before) = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let sync = read_sync(c, sync_id).await?;
                require_manager(c, &access, sync.project_id).await?;
                // New values land in the environment: the person must be allowed to change it (production too).
                access
                    .require_environment_write(c, sync.project_id, sync.environment_id, true)
                    .await?;
                if !manifest(&sync.provider)?.capabilities.import {
                    return Err(ApiError::conflict(
                        "this system does not give values back, so nothing can be imported from it",
                    ));
                }
                crate::secret_changes::refuse_in_bulk(
                    c,
                    sync.project_id,
                    Some(sync.environment_id),
                    IMPORT_NEEDS_APPROVAL,
                )
                .await?;
                // It takes no lease, unlike a run (`begin`): the retry would be a run, which writes over the values the
                // person wanted to import. One that stops half way reads as failed (SYNC_COLS). A run that had stopped
                // before this import goes back to failed, not to running.
                let before: Option<(String, Option<OffsetDateTime>, OffsetDateTime)> = sql::query_as(concat!(
                    "WITH prev AS (SELECT id, state, last_run_at, removing, importing FROM integration_syncs WHERE id = $1 FOR UPDATE) \
                     UPDATE integration_syncs y SET state = 'running', last_run_at = now(), removing = false, \
                         importing = $3, import_by = $4, \
                         last_error = CASE WHEN prev.state = 'running' THEN ",
                    stopped_as!("prev"),
                    " ELSE y.last_error END \
                     FROM prev WHERE y.id = prev.id \
                       AND (prev.state <> 'running' OR prev.last_run_at < now() - make_interval(secs => $2)) \
                     RETURNING CASE WHEN prev.state = 'running' THEN 'failed' ELSE prev.state END, prev.last_run_at, \
                         y.last_run_at",
                ))
                .bind(sync_id)
                .bind(RUN_WINDOW_SECS)
                .bind(mode)
                .bind(by)
                .fetch_optional(&mut *c)
                .await?;
                let before = before.ok_or_else(|| ApiError::conflict("this sync is running; import once the run is over"))?;
                live::note(org_id, Topic::Syncs);
                Ok::<_, ApiError>((sync_facts(org_id, &sync), before))
            })
        })
        .await?;
    // 2. The gateway imports (it reads the spec and stores the values), and 3. the sync goes back to how it was, with
    // one ledger event. In their own task, as a run is.
    let db = state.db().clone();
    let result = tokio::spawn(async move {
        let outcome = runner.run(org_id, sync_id).await;
        let (result, failure) = match outcome {
            Ok(r) => {
                let code = r
                    .error
                    .clone()
                    .or_else(|| (!r.failed.is_empty()).then(|| "some_keys_failed".to_owned()));
                (
                    ImportResult {
                        created: r.created,
                        updated: r.updated,
                        unchanged: r.unchanged,
                        skipped: r.skipped,
                        error: r.error,
                    },
                    code,
                )
            }
            Err(e) => {
                tracing::warn!(reason = e.reason(), sync_id = %sync_id, "sync import failed");
                (
                    ImportResult {
                        created: 0,
                        updated: 0,
                        unchanged: 0,
                        skipped: 0,
                        error: Some(e.reason().to_owned()),
                    },
                    Some(e.reason().to_owned()),
                )
            }
        };
        let counts = RunCounts {
            created: result.created.into(),
            updated: result.updated.into(),
            deleted: 0,
            failed: i64::from(failure.is_some()),
        };
        db.with_org(org_id, move |c| {
            Box::pin(async move {
                sql::query(
                    "UPDATE integration_syncs SET state = $2, last_run_at = $3, importing = NULL, import_by = NULL \
                     WHERE id = $1 AND importing IS NOT NULL AND last_run_at = $4",
                )
                .bind(sync_id)
                .bind(&before.0)
                .bind(before.1)
                // Only the import that holds the row ends it, not one that took too long and was replaced.
                .bind(before.2)
                .execute(&mut *c)
                .await?;
                let reason = failure.as_deref().map(static_code);
                audit::append(c, org_id, &audit::integration_sync_imported(actor, &facts, counts, reason)).await?;
                Ok::<_, ApiError>(())
            })
        })
        .await?;
        Ok::<_, ApiError>(result)
    })
    .await
    .map_err(|_| ApiError::bare(Kind::Internal))??;
    Ok(Json(result))
}

/// One value the gateway imported: sealed to the environment's active X-Wing key, bound to `secret_id` and `version`.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ImportedValue {
    /// The key's name in the environment.
    pub name: String,
    /// The environment's secret of that name, or a new id the gateway chose when it has none.
    pub secret_id: Uuid,
    /// The secret's next version (1 for a new one).
    pub version: u32,
    /// The environment's active X-Wing seal key the data key is sealed to.
    pub key_id: Uuid,
    /// Base64 of the AES-256-GCM payload.
    pub ciphertext: String,
    /// Base64 of the data key sealed to `key_id`.
    pub wrapped_dek: String,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ImportedValues {
    pub entries: Vec<ImportedValue>,
}

/// Most values stored in one import.
pub const MAX_IMPORTED: usize = 500;

#[utoipa::path(
    put,
    path = "/internal/v1/syncs/{sync_id}/imported",
    operation_id = "store_imported_values",
    tag = "internal",
    summary = "Store the values an import read from the other system (gateway only)",
    description = "Accepted only while a person's import of this sync runs. All or nothing: a name that is not new and not the environment's, a version that is not the next one, a key that already exists when the import keeps ours, or a key other than the environment's active X-Wing key refuses the whole set with `409`.",
    params(
        ("sync_id" = Uuid, Path, description = "Sync id"),
        ("X-Locksmith-Org" = Uuid, Header, description = "The org the gateway acts for"),
    ),
    request_body = ImportedValues,
    responses(
        (status = 204, description = "Stored"),
        (status = 404, description = "No import of this sync is running in the org", body = crate::problem::Problem, content_type = "application/problem+json"),
        (status = 409, description = "Refused; nothing was stored", body = crate::problem::Problem, content_type = "application/problem+json"),
        super::super::responses::InternalWriteErrors,
    ),
    security(("service_token" = []))
)]
pub async fn store_imported(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
    ApiPath(sync_id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<ImportedValues>,
) -> Result<StatusCode, ApiError> {
    if input.entries.len() > MAX_IMPORTED {
        return Err(ApiError::validation(format!(
            "at most {MAX_IMPORTED} values in one import"
        )));
    }
    // Shapes first, outside the transaction.
    let mut values = Vec::with_capacity(input.entries.len());
    let mut names = BTreeSet::new();
    for e in input.entries {
        super::super::validate_name_length(&e.name)?;
        if !names.insert(e.name.clone()) || e.version == 0 {
            return Err(ApiError::validation("each name once, each version from 1"));
        }
        let ciphertext = super::super::version_restore::payload(&e.ciphertext)?;
        let wrapped = super::super::reseal::check(&super::super::reseal::ResealedDek {
            key_id: e.key_id,
            wrapped_dek: e.wrapped_dek,
        })?;
        values.push((
            e.name,
            e.secret_id,
            e.version,
            e.key_id,
            ciphertext,
            wrapped,
        ));
    }
    // The order of locks `sealed_versions::store` takes, so the two never wait for each other.
    values.sort_by_key(|v| v.1);
    let org_id = org.org_id;
    let stored = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                let row = sql::query(
                    "SELECT y.project_id, y.environment_id, y.importing, y.import_by, c.credentials::text AS credentials \
                     FROM integration_syncs y \
                     JOIN integration_connections c ON c.org_id = y.org_id AND c.id = y.connection_id \
                     WHERE y.id = $1 AND y.org_id = $2 AND y.state = 'running' AND y.importing IS NOT NULL \
                       AND y.last_run_at > now() - make_interval(secs => $3) \
                     FOR UPDATE OF y",
                )
                .bind(sync_id)
                .bind(org_id)
                .bind(RUN_WINDOW_SECS)
                .fetch_optional(&mut *c)
                .await?
                .ok_or_else(ApiError::not_found)?;
                let project_id: Uuid = row.try_get("project_id")?;
                let environment_id: Uuid = row.try_get("environment_id")?;
                // Turned on while the import ran.
                crate::secret_changes::refuse_in_bulk(
                    c,
                    project_id,
                    Some(environment_id),
                    IMPORT_NEEDS_APPROVAL,
                )
                .await?;
                let overwrite = row.try_get::<String, _>("importing")? == "overwrite";
                let by: Option<Uuid> = row.try_get("import_by")?;
                let actor = by.map_or(audit::DEV_AUTH_ACTOR, Actor::User);
                let creds: BTreeMap<String, CredentialRef> = from_json(row.try_get("credentials")?);
                let sign_in: Vec<Uuid> = creds.values().filter_map(|c| c.secret_id).collect();
                let key = super::super::reseal::active_xwing(c, environment_id).await?.map(|k| k.key_id);
                let refuse = |why: &str| Err(ApiError::conflict(format!("nothing was stored: {why}")));
                let mut stored = 0usize;
                for (name, secret_id, version, key_id, ciphertext, wrapped) in values {
                    if key != Some(key_id) {
                        return refuse("a value is not sealed to the environment's active X-Wing seal key");
                    }
                    // The environment's secret of that name, locked so its next version is ours.
                    let have: Option<(Uuid, String, i32)> = sql::query_as(
                        "SELECT s.id, s.kind, COALESCE((SELECT max(v.version) FROM secret_versions v \
                                         WHERE v.org_id = s.org_id AND v.secret_id = s.id), 0) \
                         FROM secrets s WHERE s.environment_id = $1 AND s.name = $2 FOR UPDATE OF s",
                    )
                    .bind(environment_id)
                    .bind(&name)
                    .fetch_optional(&mut *c)
                    .await?;
                    match have {
                        Some((id, kind, latest)) => {
                            // A decoy, a dynamic secret or the connection's own sign-in secret is never replaced from
                            // outside.
                            if id != secret_id || kind != "standard" || sign_in.contains(&id) {
                                return refuse("a name belongs to another secret of the environment");
                            }
                            if !overwrite {
                                return refuse("the environment already has a key, and this import keeps its values");
                            }
                            if i64::from(version) != i64::from(latest) + 1 {
                                return refuse("a secret has a newer version");
                            }
                        }
                        None => {
                            if version != 1 {
                                return refuse("a new secret starts at version 1");
                            }
                            let made = sql::query(
                                "INSERT INTO secrets (id, org_id, project_id, environment_id, name) \
                                 VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING",
                            )
                            .bind(secret_id)
                            .bind(org_id)
                            .bind(project_id)
                            .bind(environment_id)
                            .bind(&name)
                            .execute(&mut *c)
                            .await?
                            .rows_affected();
                            if made != 1 {
                                return refuse("a new secret's id is taken");
                            }
                            audit::append(c, org_id, &audit::secret_created(actor, project_id, environment_id, secret_id)).await?;
                        }
                    }
                    sql::query(
                        "INSERT INTO secret_versions (org_id, secret_id, version, ciphertext, wrapped_dek, key_id) \
                         VALUES ($1, $2, $3, $4, $5, $6)",
                    )
                    .bind(org_id)
                    .bind(secret_id)
                    .bind(i32::try_from(version).map_err(|_| ApiError::validation("version too large"))?)
                    .bind(ciphertext)
                    .bind(wrapped)
                    .bind(format!("seal:{key_id}"))
                    .execute(&mut *c)
                    .await?;
                    audit::append(c, org_id, &audit::secret_version_created(actor, secret_id, version)).await?;
                    stored += 1;
                }
                Ok::<_, ApiError>(stored)
            })
        })
        .await?;
    // Counts only: never a name or the material.
    tracing::info!(sync_id = %sync_id, stored, "imported values stored");
    Ok(StatusCode::NO_CONTENT)
}
