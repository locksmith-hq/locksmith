//! Syncs: their settings, and making, changing and deleting them.

use super::*;

// ---- syncs ----

/// How a sync names and writes entries on the other side.
#[derive(Debug, Clone, Default, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SyncSettings {
    /// Put before every key name. `{env}` and `{project}` stand for the environment's and project's names.
    #[serde(default)]
    pub prefix: String,
    /// Put after every key name, the same way.
    #[serde(default)]
    pub suffix: String,
    /// `per-key` (default) or `json-blob` (the whole environment as one JSON entry), as the provider offers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<String>)]
    pub granularity: Option<Granularity>,
    /// The entry's name for `json-blob`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blob_name: Option<String>,
    /// An entry already there that this sync did not write: `skip` (default), `take-over` or `fail`.
    #[serde(default)]
    #[schema(value_type = String)]
    pub existing: Existing,
    /// A key removed from the environment: `delete-managed` (default) deletes what this sync wrote, `keep` leaves it.
    #[serde(default)]
    #[schema(value_type = String)]
    pub deletion: Deletion,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Sync {
    pub id: Uuid,
    pub project_id: Uuid,
    pub environment_id: Uuid,
    pub connection_id: Uuid,
    pub name: String,
    pub provider: String,
    /// Where on the provider's side (a repository, an app, a path).
    pub scope: BTreeMap<String, String>,
    pub options: SyncSettings,
    /// Run by itself when a value of the environment changes.
    pub auto_sync: bool,
    /// `pending` (never ran), `running`, `ok` or `failed`.
    pub state: String,
    /// A value changed, or the sync changed, after the last run started.
    pub stale: bool,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub last_run_at: Option<OffsetDateTime>,
    /// A short code when the last run failed (`auth`, `egress_denied`, `rate_limited`, ...).
    pub last_error: Option<String>,
    /// The last run's counts and the names it could not write.
    #[schema(value_type = Option<Object>)]
    pub last_report: Option<Value>,
    /// Runs in a row that failed (0 after one that worked, or after a change).
    pub attempts: i32,
    /// When it runs by itself next: a short while after a change, or the next try after a failure that may pass.
    /// Unset when nothing is planned (it is up to date, `auto_sync` is off, or it stopped retrying).
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub next_run_at: Option<OffsetDateTime>,
    /// How many entries this sync manages on the other side.
    pub managed: i64,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub updated_at: OffsetDateTime,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SyncList {
    pub items: Vec<Sync>,
    /// More exist than one answer lists (at most 500).
    pub truncated: bool,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewSync {
    pub project_id: Uuid,
    /// The environment to copy.
    pub environment_id: Uuid,
    /// A connection of the same project.
    pub connection_id: Uuid,
    /// 1 to 100 characters, unique in the project.
    pub name: String,
    #[serde(default)]
    pub scope: BTreeMap<String, String>,
    #[serde(default)]
    pub options: SyncSettings,
    #[serde(default = "yes")]
    pub auto_sync: bool,
}

pub(super) fn yes() -> bool {
    true
}

/// Only the fields given change.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SyncUpdate {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub scope: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub options: Option<SyncSettings>,
    #[serde(default)]
    pub auto_sync: Option<bool>,
}

fn check_affix(s: &str, what: &str) -> Result<(), ApiError> {
    let ok = s.chars().count() <= MAX_AFFIX_CHARS
        && s.chars().all(|ch| {
            ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.' | '/' | '{' | '}')
        });
    if !ok {
        return Err(ApiError::validation(format!(
            "`options.{what}` takes at most 64 letters, digits, `_ - . /`, `{{env}}` and `{{project}}`"
        )));
    }
    Ok(())
}

pub(super) fn check_settings(m: &Manifest, o: &SyncSettings) -> Result<(), ApiError> {
    if !m.capabilities.sync_out {
        return Err(ApiError::validation("this provider cannot be synced to"));
    }
    check_affix(&o.prefix, "prefix")?;
    check_affix(&o.suffix, "suffix")?;
    let g = o.granularity.unwrap_or(Granularity::PerKey);
    if !m.capabilities.granularity.contains(&g) {
        return Err(ApiError::validation(
            "`options.granularity` is not offered by this provider",
        ));
    }
    match (g, &o.blob_name) {
        (Granularity::JsonBlob, None) => Err(ApiError::validation(
            "`options.blob_name` is required for `json-blob`",
        )),
        (Granularity::JsonBlob, Some(n)) if n.trim().is_empty() || n.len() > 200 => Err(
            ApiError::validation("`options.blob_name` must be 1 to 200 characters"),
        ),
        (Granularity::PerKey, Some(_)) => Err(ApiError::validation(
            "`options.blob_name` is only for `json-blob`",
        )),
        _ => Ok(()),
    }
}

/// A run still marked running after its window ([`RUN_WINDOW_SECS`]) stopped without a result, so it reads as failed.
pub(super) const SYNC_COLS: &str = concat!(
    "y.id, y.project_id, y.environment_id, y.connection_id, y.name, c.provider, \
     y.scope::text AS scope, y.options::text AS options, y.auto_sync, y.stale, y.last_run_at, \
     CASE WHEN y.state = 'running' AND y.last_run_at < now() - interval '120 seconds' THEN 'failed' \
          ELSE y.state END AS state, \
     CASE WHEN y.state = 'running' AND y.last_run_at < now() - interval '120 seconds' THEN ",
    stopped_as!("y"),
    " ELSE y.last_error END AS last_error, \
     y.last_report::text AS last_report, y.attempts, \
     CASE WHEN NOT y.auto_sync THEN NULL \
          WHEN y.stale THEN y.stale_since + make_interval(secs => 10) \
          ELSE y.retry_at END AS next_run_at, \
     jsonb_array_length(y.managed)::bigint AS managed, y.created_at, y.updated_at \
     FROM integration_syncs y JOIN integration_connections c ON c.org_id = y.org_id AND c.id = y.connection_id"
);

fn sync_row(r: &PgRow) -> sql::Result<Sync> {
    Ok(Sync {
        id: r.try_get("id")?,
        project_id: r.try_get("project_id")?,
        environment_id: r.try_get("environment_id")?,
        connection_id: r.try_get("connection_id")?,
        name: r.try_get("name")?,
        provider: r.try_get("provider")?,
        scope: from_json(r.try_get("scope")?),
        options: from_json(r.try_get("options")?),
        auto_sync: r.try_get("auto_sync")?,
        state: r.try_get("state")?,
        stale: r.try_get("stale")?,
        last_run_at: r
            .try_get::<Option<OffsetDateTime>, _>("last_run_at")?
            .map(|t| t.to_offset(time::UtcOffset::UTC)),
        last_error: r.try_get("last_error")?,
        last_report: r
            .try_get::<Option<String>, _>("last_report")?
            .and_then(|t| serde_json::from_str(&t).ok()),
        attempts: r.try_get("attempts")?,
        next_run_at: r
            .try_get::<Option<OffsetDateTime>, _>("next_run_at")?
            .map(|t| t.to_offset(time::UtcOffset::UTC)),
        managed: r.try_get("managed")?,
        created_at: utc(r, "created_at")?,
        updated_at: utc(r, "updated_at")?,
    })
}

pub(super) async fn read_sync(c: &mut PgConnection, id: Uuid) -> Result<Sync, ApiError> {
    let row = sql::query(AssertSqlSafe(format!("SELECT {SYNC_COLS} WHERE y.id = $1")))
        .bind(id)
        .fetch_optional(&mut *c)
        .await?
        .ok_or_else(ApiError::not_found)?;
    Ok(sync_row(&row)?)
}

pub(super) fn sync_facts(org_id: Uuid, s: &Sync) -> IntegrationFacts {
    IntegrationFacts {
        org_id,
        project_id: Some(s.project_id),
        connection_id: s.connection_id,
        provider: s.provider.clone(),
        sync: Some((s.environment_id, s.id)),
    }
}

#[utoipa::path(
    get,
    path = "/v1/projects/{project_id}/syncs",
    operation_id = "list_syncs",
    tag = "integrations",
    summary = "A project's syncs to other systems, with their last run (those who manage the project)",
    params(("project_id" = Uuid, Path, description = "Project id")),
    responses(
        (status = 200, description = "By name", body = SyncList),
        ListErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn list_syncs(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(project_id): ApiPath<Uuid>,
) -> Result<Json<SyncList>, ApiError> {
    let access = state.access(org);
    let (items, truncated) = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                require_manager(c, &access, project_id).await?;
                let mut rows = sql::query(AssertSqlSafe(format!(
                    "SELECT {SYNC_COLS} WHERE y.project_id = $1 ORDER BY lower(y.name), y.id LIMIT $2"
                )))
                .bind(project_id)
                .bind(MAX_LIST + 1)
                .fetch_all(&mut *c)
                .await?;
                let truncated = super::super::cap(&mut rows, MAX_LIST);
                let items = rows.iter().map(sync_row).collect::<sql::Result<Vec<_>>>()?;
                Ok::<_, ApiError>((items, truncated))
            })
        })
        .await?;
    Ok(Json(SyncList { items, truncated }))
}

#[utoipa::path(
    post,
    path = "/v1/syncs",
    operation_id = "create_sync",
    tag = "integrations",
    summary = "Sync an environment to a place in a connected system (those who manage the project). Run it with `POST /v1/syncs/{sync_id}/run`.",
    request_body = NewSync,
    responses(
        (status = 201, description = "Created; it has not run yet", body = Sync),
        CreateErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn create_sync(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiJson(input): ApiJson<NewSync>,
) -> Result<Response, ApiError> {
    let name = super::super::visible_name(&input.name)?;
    let org_id = org.org_id;
    let actor = org.actor();
    let me = org.user;
    let access = state.access(org);
    let sync = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                require_manager(c, &access, input.project_id).await?;
                lock_connection(c, input.connection_id).await?;
                let conn = read_connection(c, input.connection_id)
                    .await
                    .ok()
                    .filter(|x| usable_in(x, input.project_id))
                    .ok_or_else(|| {
                        ApiError::validation("`connection_id` is not a connection of this project or shared with it")
                    })?;
                let env: Option<Uuid> =
                    sql::query_scalar("SELECT id FROM environments WHERE project_id = $1 AND id = $2")
                        .bind(input.project_id)
                        .bind(input.environment_id)
                        .fetch_optional(&mut *c)
                        .await?;
                if env.is_none() {
                    return Err(ApiError::validation("`environment_id` is not an environment of this project"));
                }
                let m = manifest(&conn.provider)?;
                let scope = check_plain(&m.scope.fields, &input.scope, "scope")?;
                check_settings(&m, &input.options)?;
                crate::plans::room(c, org_id, crate::plans::Counted::Syncs).await?;
                let id: Uuid = sql::query_scalar(
                    "INSERT INTO integration_syncs \
                         (org_id, project_id, environment_id, connection_id, name, scope, options, auto_sync, created_by) \
                     VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7::jsonb, $8, $9) RETURNING id",
                )
                .bind(org_id)
                .bind(input.project_id)
                .bind(input.environment_id)
                .bind(input.connection_id)
                .bind(&name)
                .bind(to_json(&scope)?)
                .bind(to_json(&input.options)?)
                .bind(input.auto_sync)
                .bind(me)
                .fetch_one(&mut *c)
                .await?;
                let sync = read_sync(c, id).await?;
                audit::append(
                    c,
                    org_id,
                    &audit::integration_event(
                        ls_audit::kind::INTEGRATION_SYNC_CREATED,
                        actor,
                        &sync_facts(org_id, &sync),
                    ),
                )
                .await?;
                Ok::<_, ApiError>(sync)
            })
        })
        .await?;
    Ok(created(format!("/v1/syncs/{}", sync.id), sync))
}

#[utoipa::path(
    patch,
    path = "/v1/syncs/{sync_id}",
    operation_id = "update_sync",
    tag = "integrations",
    summary = "Rename a sync or change where and how it writes (those who manage the project)",
    params(("sync_id" = Uuid, Path, description = "Sync id")),
    request_body = SyncUpdate,
    responses(
        (status = 200, description = "Changed", body = Sync),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn update_sync(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(sync_id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<SyncUpdate>,
) -> Result<Json<Sync>, ApiError> {
    let org_id = org.org_id;
    let actor = org.actor();
    let access = state.access(org);
    let sync = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let current = read_sync(c, sync_id).await?;
                require_manager(c, &access, current.project_id).await?;
                let m = manifest(&current.provider)?;
                let name = match &input.name {
                    Some(n) if n.trim() != current.name => super::super::visible_name(n)?,
                    _ => current.name.clone(),
                };
                let scope = match &input.scope {
                    Some(s) => check_plain(&m.scope.fields, s, "scope")?,
                    None => current.scope.clone(),
                };
                let options = input.options.clone().unwrap_or(current.options.clone());
                check_settings(&m, &options)?;
                // A new place: what the sync wrote before is no longer its to manage.
                let moved = scope != current.scope;
                sql::query(
                    "UPDATE integration_syncs SET name = $2, scope = $3::jsonb, options = $4::jsonb, auto_sync = $5, \
                         stale = true, updated_at = now(), \
                         managed = CASE WHEN $6 THEN '[]'::jsonb ELSE managed END \
                     WHERE id = $1",
                )
                .bind(sync_id)
                .bind(&name)
                .bind(to_json(&scope)?)
                .bind(to_json(&options)?)
                .bind(input.auto_sync.unwrap_or(current.auto_sync))
                .bind(moved)
                .execute(&mut *c)
                .await?;
                let sync = read_sync(c, sync_id).await?;
                audit::append(
                    c,
                    org_id,
                    &audit::integration_event(
                        ls_audit::kind::INTEGRATION_SYNC_CHANGED,
                        actor,
                        &sync_facts(org_id, &sync),
                    ),
                )
                .await?;
                Ok::<_, ApiError>(sync)
            })
        })
        .await?;
    Ok(Json(sync))
}

/// How a sync is removed.
#[derive(Debug, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct RemoveSync {
    /// Also delete, in the other system, every key this sync wrote. Without it they stay there.
    #[serde(default)]
    pub remove_keys: bool,
}

#[utoipa::path(
    delete,
    path = "/v1/syncs/{sync_id}",
    operation_id = "delete_sync",
    tag = "integrations",
    summary = "Remove a sync, and with `remove_keys` the keys it wrote in the other system (those who manage the project)",
    params(("sync_id" = Uuid, Path, description = "Sync id"), RemoveSync),
    responses(
        (status = 204, description = "Removed"),
        (status = 409, description = "It is running, or the keys it wrote could not all be removed: the sync is kept"),
        (status = 503, description = "`remove_keys` needs the gateway, and this server is not connected to one"),
        DeleteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn delete_sync(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(sync_id): ApiPath<Uuid>,
    ApiQuery(how): ApiQuery<RemoveSync>,
) -> Result<StatusCode, ApiError> {
    let org_id = org.org_id;
    let actor = org.actor();
    if how.remove_keys {
        let Some(runner) = state.sync_runner().cloned() else {
            return Err(ApiError::new(
                Kind::Unavailable,
                "Removing the keys a sync wrote needs the gateway, and this server is not connected to one.",
            ));
        };
        // 1. Mark it running as a removal: its spec now lists no secrets and deletes every key it manages.
        let access = state.access(org);
        let facts = state
            .db()
            .with_org(org, move |c| {
                Box::pin(async move {
                    let sync = read_sync(c, sync_id).await?;
                    require_manager(c, &access, sync.project_id).await?;
                    if !begin(c, sync_id, true).await? {
                        return Err(ApiError::conflict(
                            "this sync is running; remove it once the run is over",
                        ));
                    }
                    Ok::<_, ApiError>(sync_facts(org_id, &sync))
                })
            })
            .await?;
        // 2. The gateway deletes them, and 3. the run is recorded; in their own task, as a person's run is.
        let db = state.db().clone();
        let done = tokio::spawn(async move {
            let outcome = runner.run(org_id, sync_id).await;
            let clean = matches!(&outcome, Ok(r) if r.error.is_none() && r.failed.is_empty());
            let sync = finish_run(&db, org_id, sync_id, actor, facts, outcome).await?;
            if !clean {
                db.with_org(org_id, move |c| {
                    Box::pin(async move {
                        sql::query("UPDATE integration_syncs SET removing = false WHERE id = $1")
                            .bind(sync_id)
                            .execute(&mut *c)
                            .await?;
                        Ok::<_, ApiError>(())
                    })
                })
                .await?;
            }
            Ok::<_, ApiError>((clean, sync))
        })
        .await
        .map_err(|_| ApiError::bare(Kind::Internal))??;
        let (clean, sync) = done;
        if !clean {
            let code = sync.last_error.as_deref().unwrap_or("failed");
            return Err(ApiError::conflict(format!(
                "Not every key this sync wrote could be removed ({code}). The sync was kept; run it, or remove it and leave its keys."
            )));
        }
        // 4. Then the sync itself, as without `remove_keys`.
    }
    let access = state.access(org);
    state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let sync = read_sync(c, sync_id).await?;
                require_manager(c, &access, sync.project_id).await?;
                sql::query("DELETE FROM integration_syncs WHERE id = $1")
                    .bind(sync_id)
                    .execute(&mut *c)
                    .await?;
                audit::append(
                    c,
                    org_id,
                    &audit::integration_event(
                        ls_audit::kind::INTEGRATION_SYNC_DELETED,
                        actor,
                        &sync_facts(org_id, &sync),
                    ),
                )
                .await?;
                Ok::<_, ApiError>(())
            })
        })
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
