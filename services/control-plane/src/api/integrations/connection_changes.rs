//! Making, changing, sharing and deleting a connection.

use super::*;

#[utoipa::path(
    post,
    path = "/v1/connections",
    operation_id = "create_connection",
    tag = "integrations",
    summary = "Connect the workspace or one project to another system (those who manage the project; with no project or for every project, owners and admins)",
    request_body = NewConnection,
    responses(
        (status = 201, description = "Created", body = Connection),
        CreateErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn create_connection(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiJson(input): ApiJson<NewConnection>,
) -> Result<Response, ApiError> {
    let m = manifest(&input.provider)?;
    let name = super::super::visible_name(&input.name)?;
    let config = check_plain(&m.config, &input.config, "config")?;
    let creds = check_credentials(&m, &input.auth_method, &input.credentials)?;
    // No sync yet, so no target.
    let target = BTreeMap::new();
    let (config_json, creds_json) = (to_json(&config)?, to_json(&creds)?);
    // Global or one project's: a connection with no project serves every project, a project's own only that project.
    let all_projects = match input.all_projects {
        Some(true) if !org.has(Permission::ConnectionsManage) => {
            return Err(org.refused(Permission::ConnectionsManage, workspace_admins_only()));
        }
        Some(wanted) => wanted,
        None => input.project_id.is_none(),
    };
    // Connect means verified (CV-1): the gateway signs in with it before anything is saved, wherever it can.
    let checked = can_check(&m, &target);
    if checked {
        verify(
            &state,
            org,
            &m,
            Draft {
                project_id: input.project_id,
                connection_id: None,
                provider: input.provider.clone(),
                auth_method: input.auth_method.clone(),
                config: config.clone(),
                credentials: creds.clone(),
                scope: target,
                options_field: None,
                target_by_admin: decides_targets(org),
                health: false,
            },
        )
        .await?;
    }
    let binder = org;
    let org_id = org.org_id;
    let actor = org.actor();
    let me = org.user;
    let access = state.access(org);
    let conn = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                require_home_manager(c, &access, binder, input.project_id).await?;
                check_credential_secrets(
                    c,
                    input.project_id,
                    SignIn {
                        provider: &input.provider,
                        method: &input.auth_method,
                        config: &config,
                        creds: &creds,
                        caller: me,
                        connection_id: None,
                    },
                )
                .await?;
                let id: Uuid = sql::query_scalar(
                    "INSERT INTO integration_connections \
                         (org_id, project_id, name, provider, auth_method, config, credentials, created_by, \
                          target_by_admin, all_projects, checked_at, status, status_at) \
                     VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7::jsonb, $8, $9, $10, \
                         CASE WHEN $11 THEN now() END, CASE WHEN $11 THEN 'ok' ELSE 'unchecked' END, \
                         CASE WHEN $11 THEN now() END) RETURNING id",
                )
                .bind(org_id)
                .bind(input.project_id)
                .bind(&name)
                .bind(&input.provider)
                .bind(&input.auth_method)
                .bind(&config_json)
                .bind(&creds_json)
                .bind(me)
                .bind(decides_targets(binder))
                .bind(all_projects)
                .bind(checked)
                .fetch_one(&mut *c)
                .await?;
                follow_instance(c, binder, &m, &config, &creds).await?;
                drop_unused_tokens(c, input.project_id).await?;
                let conn = read_connection(c, id).await?;
                audit::append(
                    c,
                    org_id,
                    &audit::integration_event(
                        ls_audit::kind::INTEGRATION_CONNECTION_CREATED,
                        actor,
                        &connection_facts(org_id, &conn),
                    ),
                )
                .await?;
                Ok::<_, ApiError>(conn)
            })
        })
        .await?;
    Ok(created(format!("/v1/connections/{}", conn.id), conn))
}

/// A token typed in the connect dialog, sealed in the browser to the workspace's own seal key
/// (`GET /v1/projects/{project_id}/integration-seal-key`, or `GET /v1/integrations/seal-key` for owners and admins),
/// as a secret's first version is: the A0-7 payload under a fresh data key, and that key sealed with HPKE (X-Wing). The seal binds `credential_ref` as the secret and version 1. This API never sees the
/// token.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewIntegrationCredential {
    /// A fresh 16 bytes made in the browser before sealing, base64url: the token's id from now on.
    #[schema(max_length = 24)]
    pub credential_ref: String,
    /// The seal key the data key was sealed to (`SealKey.key_ref`).
    pub key_ref: String,
    /// A0-7 `secret-payload` blob, base64.
    #[schema(max_length = 100000)]
    pub ciphertext: String,
    /// A0-7 `dek-wrap` blob with alg_id 4 (HPKE with X-Wing), 1188 bytes, base64.
    #[schema(max_length = 1600)]
    pub wrapped_dek: String,
}

/// A stored token, by the ref a connection's sign-in field names it with. Never a value.
#[derive(Debug, Serialize, ToSchema)]
pub struct IntegrationCredential {
    pub credential_ref: String,
}

#[utoipa::path(
    post,
    path = "/v1/projects/{project_id}/integration-credentials",
    operation_id = "create_integration_credential",
    tag = "integrations",
    summary = "Store the token of a project's connection, sealed in the browser to the workspace's seal key (those who manage the project)",
    params(("project_id" = Uuid, Path, description = "Project id")),
    request_body = NewIntegrationCredential,
    responses(
        (status = 201, description = "Stored; the ref only", body = IntegrationCredential),
        CreateErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn create_integration_credential(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(project_id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<NewIntegrationCredential>,
) -> Result<Response, ApiError> {
    let stored = store_credential(&state, org, Some(project_id), input).await?;
    Ok(created(
        format!("/v1/projects/{project_id}/integration-credentials"),
        stored,
    ))
}

#[utoipa::path(
    post,
    path = "/v1/integrations/credentials",
    operation_id = "create_workspace_integration_credential",
    tag = "integrations",
    summary = "Store the token of a connection with no project, sealed in the browser to the workspace's seal key (owners and admins)",
    request_body = NewIntegrationCredential,
    responses(
        (status = 201, description = "Stored; the ref only", body = IntegrationCredential),
        CreateErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn create_workspace_integration_credential(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiJson(input): ApiJson<NewIntegrationCredential>,
) -> Result<Response, ApiError> {
    org.require(Permission::ConnectionsManage)?;
    let stored = store_credential(&state, org, None, input).await?;
    Ok(created("/v1/integrations/credentials".to_owned(), stored))
}

/// Stores a token sealed to the workspace's key, for the connections of `project_id` or, with none, the global ones.
async fn store_credential(
    state: &AppState,
    org: OrgBinding,
    project_id: Option<Uuid>,
    input: NewIntegrationCredential,
) -> Result<IntegrationCredential, ApiError> {
    let id = credential_id(&input.credential_ref)
        .ok_or_else(|| ApiError::validation("`credential_ref` is not a fresh 16-byte ref"))?;
    let credential_ref = crate::public_id::to_ref(id);
    let sealed = super::super::sealed::check(super::super::sealed::NewSealedVersion {
        version: 1,
        key_ref: input.key_ref,
        ciphertext: input.ciphertext,
        wrapped_dek: input.wrapped_dek,
        service: None,
        client_ref: None,
    })?;
    let org_id = org.org_id;
    let me = org.user;
    let access = state.access(org);
    state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                require_home_manager(c, &access, org, project_id).await?;
                let active = super::super::sealed::active(c, org_id)
                    .await?
                    .map(|a| a.key.key_ref);
                if active.as_deref() != Some(crate::public_id::to_ref(sealed.key_id).as_str()) {
                    return Err(ApiError::conflict(
                        "the seal key changed; fetch it again and re-seal",
                    ));
                }
                // The gateway asks for a secret's version and a token alike by id: an id is one or the other.
                let taken: bool = sql::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM secrets WHERE id = $1) \
                         OR EXISTS (SELECT 1 FROM integration_credentials WHERE id = $1)",
                )
                .bind(id)
                .fetch_one(&mut *c)
                .await?;
                if taken {
                    return Err(ApiError::conflict(
                        "`credential_ref` is taken; make a new one and re-seal",
                    ));
                }
                sql::query(
                    "INSERT INTO integration_credentials \
                         (id, org_id, project_id, ciphertext, wrapped_dek, key_id, created_by) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7)",
                )
                .bind(id)
                .bind(org_id)
                .bind(project_id)
                .bind(sealed.ciphertext)
                .bind(sealed.wrapped_dek)
                .bind(format!("seal:{}", sealed.key_id))
                .bind(me)
                .execute(&mut *c)
                .await?;
                Ok::<_, ApiError>(())
            })
        })
        .await?;
    // The project only: the ref names a token, and the log never needs it.
    tracing::info!(
        project_id = project_id.map(tracing::field::display),
        "integration credential stored"
    );
    Ok(IntegrationCredential { credential_ref })
}

#[utoipa::path(
    patch,
    path = "/v1/connections/{connection_id}",
    operation_id = "update_connection",
    tag = "integrations",
    summary = "Rename a connection or change its settings or sign-in (those who manage the project)",
    params(("connection_id" = Uuid, Path, description = "Connection id")),
    request_body = ConnectionUpdate,
    responses(
        (status = 200, description = "Changed", body = Connection),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn update_connection(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(connection_id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<ConnectionUpdate>,
) -> Result<Json<Connection>, ApiError> {
    let org_id = org.org_id;
    let actor = org.actor();
    let me = org.user;
    let binder = org;
    // A change of settings or sign-in is checked first (CV-1): the gateway signs in with the new ones before they are
    // saved. A rename alone needs no check.
    let changed = input.config.is_some() || input.credentials.is_some();
    let mut checked = false;
    if changed {
        let access = state.access(org);
        let (config, credentials) = (input.config.clone(), input.credentials.clone());
        let (m, draft) = state
            .db()
            .with_org(org, move |c| {
                Box::pin(async move {
                    let current = read_connection(c, connection_id).await?;
                    require_home_manager(c, &access, org, current.project_id).await?;
                    let m = manifest(&current.provider)?;
                    // The saved permission changes only with the settings (see the UPDATE below), so a check of new
                    // credentials alone runs with the permission the connection already has.
                    let target_by_admin = if config.is_some() {
                        decides_targets(org)
                    } else {
                        sql::query_scalar::<_, bool>(
                            "SELECT target_by_admin FROM integration_connections WHERE id = $1",
                        )
                        .bind(connection_id)
                        .fetch_one(&mut *c)
                        .await?
                    };
                    let config = match &config {
                        Some(cfg) => check_plain(&m.config, cfg, "config")?,
                        None => current.config.clone(),
                    };
                    let creds = match &credentials {
                        Some(cr) => check_credentials(&m, &current.auth_method, cr)?,
                        None => current.credentials.clone(),
                    };
                    let scope = check_target(&m, &first_sync_scope(c, connection_id).await?);
                    Ok::<_, ApiError>((
                        m,
                        Draft {
                            project_id: current.project_id,
                            connection_id: Some(connection_id),
                            provider: current.provider,
                            auth_method: current.auth_method,
                            config,
                            credentials: creds,
                            scope,
                            options_field: None,
                            target_by_admin,
                            health: false,
                        },
                    ))
                })
            })
            .await?;
        checked = can_check(&m, &draft.scope);
        if checked {
            verify(&state, org, &m, draft).await?;
        }
    }
    let access = state.access(org);
    let conn = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let current = read_connection(c, connection_id).await?;
                require_home_manager(c, &access, binder, current.project_id).await?;
                let m = manifest(&current.provider)?;
                let name = match &input.name {
                    Some(n) if n.trim() != current.name => super::super::visible_name(n)?,
                    _ => current.name.clone(),
                };
                let config = match &input.config {
                    Some(cfg) => check_plain(&m.config, cfg, "config")?,
                    None => current.config.clone(),
                };
                let creds = match &input.credentials {
                    Some(cr) => check_credentials(&m, &current.auth_method, cr)?,
                    None => current.credentials.clone(),
                };
                check_credential_secrets(
                    c,
                    current.project_id,
                    SignIn {
                        provider: &current.provider,
                        method: &current.auth_method,
                        config: &config,
                        creds: &creds,
                        caller: me,
                        connection_id: Some(connection_id),
                    },
                )
                .await?;
                sql::query(
                    "UPDATE integration_connections SET name = $2, config = $3::jsonb, credentials = $4::jsonb, \
                         target_by_admin = CASE WHEN $5::boolean IS NULL THEN target_by_admin ELSE $5 END, \
                         checked_at = CASE WHEN $6 THEN now() WHEN $7 THEN NULL ELSE checked_at END, \
                         status = CASE WHEN $6 THEN 'ok' WHEN $7 THEN 'unchecked' ELSE status END, \
                         status_reason = CASE WHEN $7 THEN NULL ELSE status_reason END, \
                         status_at = CASE WHEN $6 THEN now() WHEN $7 THEN NULL ELSE status_at END, updated_at = now() \
                     WHERE id = $1",
                )
                .bind(connection_id)
                .bind(&name)
                .bind(to_json(&config)?)
                .bind(to_json(&creds)?)
                // A change of settings (where the connection points) takes the role of whoever made it.
                .bind(input.config.as_ref().map(|_| decides_targets(binder)))
                .bind(checked)
                // New settings or sign-in that could not be tried: what was known of the old ones no longer holds.
                .bind(changed)
                .execute(&mut *c)
                .await?;
                follow_instance(c, binder, &m, &config, &creds).await?;
                // A token the new sign-in replaced is no longer named: it goes (after the grace a connect needs).
                drop_unused_tokens(c, current.project_id).await?;
                // New sign-in or settings: every sync of the connection should run again.
                sql::query("UPDATE integration_syncs SET stale = true WHERE connection_id = $1")
                    .bind(connection_id)
                    .execute(&mut *c)
                    .await?;
                let conn = read_connection(c, connection_id).await?;
                audit::append(
                    c,
                    org_id,
                    &audit::integration_event(
                        ls_audit::kind::INTEGRATION_CONNECTION_CHANGED,
                        actor,
                        &connection_facts(org_id, &conn),
                    ),
                )
                .await?;
                Ok::<_, ApiError>(conn)
            })
        })
        .await?;
    Ok(Json(conn))
}

/// A picker's choices: what a sync's scope field may name.
#[derive(Debug, Serialize, ToSchema)]
pub struct ChoiceList {
    pub items: Vec<Choice>,
}

/// One choice: what the scope field stores (the provider's id for it) and the name shown.
#[derive(Debug, Serialize, ToSchema)]
pub struct Choice {
    pub id: String,
    pub name: String,
}

#[utoipa::path(
    post,
    path = "/v1/connections/{connection_id}/check",
    operation_id = "check_connection",
    tag = "integrations",
    summary = "Check now: the gateway signs in with the saved connection and records its status (those who manage the project)",
    params(("connection_id" = Uuid, Path, description = "Connection id")),
    responses(
        (status = 200, description = "Checked; the connection with its status (a refused sign-in is `failing`, not an error)", body = Connection),
        ReadErrors,
        (status = 503, description = "No gateway answered; the status is unchanged", body = crate::problem::Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn check_connection(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(connection_id): ApiPath<Uuid>,
) -> Result<Json<Connection>, ApiError> {
    let access = state.access(org);
    let (m, draft) = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let current = read_connection(c, connection_id).await?;
                require_user_of(c, &access, org, &current).await?;
                let m = manifest(&current.provider)?;
                let target_by_admin: bool = sql::query_scalar(
                    "SELECT target_by_admin FROM integration_connections WHERE id = $1",
                )
                .bind(connection_id)
                .fetch_one(&mut *c)
                .await?;
                let scope = check_target(&m, &first_sync_scope(c, connection_id).await?);
                if !can_check(&m, &scope) {
                    return Err(ApiError::unprocessable(format!(
                        "{} checks the sign-in on what a sync writes to: add a sync first",
                        m.name
                    )));
                }
                Ok::<_, ApiError>((
                    m,
                    Draft {
                        project_id: current.project_id,
                        connection_id: Some(connection_id),
                        provider: current.provider,
                        auth_method: current.auth_method,
                        config: current.config,
                        credentials: current.credentials,
                        scope,
                        options_field: None,
                        target_by_admin,
                        health: true,
                    },
                ))
            })
        })
        .await?;
    // A refused sign-in is the answer, recorded as the connection's status: only a gateway that did not answer is an
    // error here.
    if let Err(e) = verify(&state, org, &m, draft).await
        && e.kind == Kind::Unavailable
    {
        return Err(e);
    }
    let conn = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move { read_connection(c, connection_id).await })
        })
        .await?;
    tracing::info!(connection.status = %conn.status, "connection checked");
    Ok(Json(conn))
}

/// Whose choices are listed, for a list that belongs to one repository.
#[derive(Debug, Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct ChoicesOf {
    /// `owner/name`. Needed for `environment`, and for nothing else.
    repository: Option<String>,
}

impl ChoicesOf {
    fn scope(&self, field: &str) -> Result<BTreeMap<String, String>, ApiError> {
        let refuse = |why: &'static str| Err(ApiError::validation(why));
        let Some(repository) = &self.repository else {
            return if field == "environment" {
                refuse("`repository` is needed: an environment belongs to one")
            } else {
                Ok(BTreeMap::new())
            };
        };
        if field != "environment" {
            return refuse("`repository` is only for `environment`");
        }
        let part = |s: &str| {
            (1..=100).contains(&s.len())
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
                && !s.bytes().all(|b| b == b'.')
        };
        match repository.split_once('/') {
            Some((owner, name)) if part(owner) && part(name) => Ok(BTreeMap::from([
                ("owner".to_owned(), owner.to_owned()),
                ("repository".to_owned(), name.to_owned()),
            ])),
            _ => refuse("`repository` must be `owner/name`"),
        }
    }
}

#[utoipa::path(
    get,
    path = "/v1/connections/{connection_id}/options/{field}",
    operation_id = "connection_options",
    tag = "integrations",
    summary = "List what a sync's target field or a service account's trust may name, through the connection (those who manage the project)",
    params(
        ("connection_id" = Uuid, Path, description = "Connection id"),
        ("field" = String, Path, description = "A scope field the provider lists in `options`. For GitHub also `repository_id` (each repository by its number) and `environment` (those of `repository`)"),
        ChoicesOf,
    ),
    responses(
        (status = 200, description = "The choices, sorted by name", body = ChoiceList),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn connection_options(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath((connection_id, field)): ApiPath<(Uuid, String)>,
    ApiQuery(of): ApiQuery<ChoicesOf>,
) -> Result<Json<ChoiceList>, ApiError> {
    let scope = of.scope(&field)?;
    let access = state.access(org);
    let (m, draft) = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let current = read_connection(c, connection_id).await?;
                require_user_of(c, &access, org, &current).await?;
                let m = manifest(&current.provider)?;
                if !m.lists(&field) {
                    return Err(ApiError::not_found());
                }
                // The run reaches only as far as the connection's syncs may.
                let target_by_admin: bool = sql::query_scalar(
                    "SELECT target_by_admin FROM integration_connections WHERE id = $1",
                )
                .bind(connection_id)
                .fetch_one(&mut *c)
                .await?;
                Ok::<_, ApiError>((
                    m,
                    Draft {
                        project_id: current.project_id,
                        connection_id: Some(connection_id),
                        provider: current.provider,
                        auth_method: current.auth_method,
                        config: current.config,
                        credentials: current.credentials,
                        scope,
                        options_field: Some(field),
                        target_by_admin,
                        health: true,
                    },
                ))
            })
        })
        .await?;
    let items = verify(&state, org, &m, draft)
        .await?
        .into_iter()
        .map(|c| Choice {
            id: c.value,
            name: c.label,
        })
        .collect();
    Ok(Json(ChoiceList { items }))
}

#[utoipa::path(
    delete,
    path = "/v1/connections/{connection_id}",
    operation_id = "delete_connection",
    tag = "integrations",
    summary = "Remove a connection and its syncs, in every project it is shared with; what they wrote stays in the other system (those who manage the project and each project with a sync on it)",
    params(("connection_id" = Uuid, Path, description = "Connection id")),
    responses(
        (status = 204, description = "Removed"),
        DeleteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn delete_connection(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(connection_id): ApiPath<Uuid>,
) -> Result<StatusCode, ApiError> {
    let org_id = org.org_id;
    let actor = org.actor();
    let access = state.access(org);
    state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                lock_connection(c, connection_id).await?;
                let conn = read_connection(c, connection_id).await?;
                require_home_manager(c, &access, org, conn.project_id).await?;
                // Removing it removes the syncs of every project it is shared with: as when it is taken off one
                // project's list, the caller must manage each project that has a sync on it.
                let others: Vec<Uuid> = sql::query_scalar(
                    "SELECT DISTINCT project_id FROM integration_syncs WHERE connection_id = $1 \
                       AND project_id IS DISTINCT FROM $2",
                )
                .bind(connection_id)
                .bind(conn.project_id)
                .fetch_all(&mut *c)
                .await?;
                for project in others {
                    require_manager(c, &access, project).await?;
                }
                sql::query("DELETE FROM integration_connections WHERE id = $1")
                    .bind(connection_id)
                    .execute(&mut *c)
                    .await?;
                drop_unused_tokens(c, conn.project_id).await?;
                audit::append(
                    c,
                    org_id,
                    &audit::integration_event(
                        ls_audit::kind::INTEGRATION_CONNECTION_DELETED,
                        actor,
                        &connection_facts(org_id, &conn),
                    ),
                )
                .await?;
                Ok::<_, ApiError>(())
            })
        })
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The projects a connection is shared with, as a whole list.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ConnectionProjects {
    /// Projects of the workspace, other than the connection's home, whose syncs may use it. At most 100.
    pub project_ids: Vec<Uuid>,
    /// Whether every project of the workspace may use it, those made later included. Without it, unchanged. Only
    /// workspace owners and admins change it; turning it off is refused while a project that would lose it has syncs
    /// on the connection.
    #[serde(default)]
    pub all_projects: Option<bool>,
}

/// How many projects one connection may be shared with.
const MAX_SHARED: usize = 100;

#[utoipa::path(
    put,
    path = "/v1/connections/{connection_id}/projects",
    operation_id = "share_connection",
    tag = "integrations",
    summary = "Share a connection with other projects or every project, so their syncs use it (those who manage its project and each project added or taken off; for every project, owners and admins)",
    params(("connection_id" = Uuid, Path, description = "Connection id")),
    request_body = ConnectionProjects,
    responses(
        (status = 200, description = "Shared; the connection with its new list", body = Connection),
        WriteErrors,
        (status = 409, description = "A project taken off the list still has syncs on the connection", body = crate::problem::Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn share_connection(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(connection_id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<ConnectionProjects>,
) -> Result<Json<Connection>, ApiError> {
    let org_id = org.org_id;
    let actor = org.actor();
    let me = org.user;
    let admin = org.has(Permission::ConnectionsManage);
    let access = state.access(org);
    let wanted: BTreeSet<Uuid> = input.project_ids.into_iter().collect();
    if wanted.len() > MAX_SHARED {
        return Err(ApiError::validation(format!(
            "a connection is shared with at most {MAX_SHARED} projects"
        )));
    }
    let conn = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                lock_connection(c, connection_id).await?;
                let conn = read_connection(c, connection_id).await?;
                require_home_manager(c, &access, org, conn.project_id).await?;
                if conn.project_id.is_some_and(|home| wanted.contains(&home)) {
                    return Err(ApiError::validation(
                        "`project_ids` names the connection's own project; list only the others",
                    ));
                }
                let all_projects = input.all_projects.unwrap_or(conn.all_projects);
                if all_projects != conn.all_projects && !admin {
                    return Err(org.refused(Permission::ConnectionsManage, workspace_admins_only()));
                }
                let had: BTreeSet<Uuid> = conn.shared_with.iter().copied().collect();
                let added: Vec<Uuid> = wanted.difference(&had).copied().collect();
                let removed: Vec<Uuid> = had.difference(&wanted).copied().collect();
                for &project in &added {
                    let known: Option<Uuid> = sql::query_scalar("SELECT id FROM projects WHERE id = $1")
                        .bind(project)
                        .fetch_optional(&mut *c)
                        .await?;
                    if known.is_none() {
                        return Err(ApiError::validation(
                            "`project_ids` names a project that is not in this workspace",
                        ));
                    }
                }
                // Sharing lends the connection's sign-in to another project, and taking it back stops that project's
                // syncs: either way the caller must manage that project too.
                for &project in added.iter().chain(&removed) {
                    require_manager(c, &access, project).await?;
                }
                // A project keeps the connection while it is for every project; once it is not, only the home and
                // the listed projects do, and none that loses it may still have syncs on it.
                let losing: Vec<Uuid> = if all_projects {
                    Vec::new()
                } else if conn.all_projects {
                    sql::query_scalar(
                        "SELECT DISTINCT project_id FROM integration_syncs \
                         WHERE connection_id = $1 AND project_id IS DISTINCT FROM $2 AND project_id <> ALL($3)",
                    )
                    .bind(connection_id)
                    .bind(conn.project_id)
                    .bind(wanted.iter().copied().collect::<Vec<Uuid>>())
                    .fetch_all(&mut *c)
                    .await?
                } else {
                    removed.clone()
                };
                for &project in &losing {
                    let using: i64 = sql::query_scalar(
                        "SELECT count(*) FROM integration_syncs WHERE connection_id = $1 AND project_id = $2",
                    )
                    .bind(connection_id)
                    .bind(project)
                    .fetch_one(&mut *c)
                    .await?;
                    if using > 0 {
                        return Err(ApiError::conflict(format!(
                            "a project still has {} on this connection; remove them there first",
                            if using == 1 { "a sync".to_owned() } else { format!("{using} syncs") }
                        )));
                    }
                }
                for &project in &added {
                    sql::query(
                        "INSERT INTO integration_connection_projects (org_id, connection_id, project_id, created_by) \
                         VALUES ($1, $2, $3, $4)",
                    )
                    .bind(org_id)
                    .bind(connection_id)
                    .bind(project)
                    .bind(me)
                    .execute(&mut *c)
                    .await?;
                }
                if !removed.is_empty() {
                    sql::query(
                        "DELETE FROM integration_connection_projects WHERE connection_id = $1 AND project_id = ANY($2)",
                    )
                    .bind(connection_id)
                    .bind(&removed)
                    .execute(&mut *c)
                    .await?;
                }
                if all_projects != conn.all_projects {
                    sql::query("UPDATE integration_connections SET all_projects = $2, updated_at = now() WHERE id = $1")
                        .bind(connection_id)
                        .bind(all_projects)
                        .execute(&mut *c)
                        .await?;
                    audit::append(
                        c,
                        org_id,
                        &audit::integration_event(
                            ls_audit::kind::INTEGRATION_CONNECTION_CHANGED,
                            actor,
                            &connection_facts(org_id, &conn),
                        ),
                    )
                    .await?;
                }
                for (kind, list) in [
                    (ls_audit::kind::INTEGRATION_CONNECTION_SHARED, &added),
                    (ls_audit::kind::INTEGRATION_CONNECTION_UNSHARED, &removed),
                ] {
                    for &project in list {
                        let facts = IntegrationFacts {
                            project_id: Some(project),
                            ..connection_facts(org_id, &conn)
                        };
                        audit::append(c, org_id, &audit::integration_event(kind, actor, &facts)).await?;
                    }
                }
                read_connection(c, connection_id).await
            })
        })
        .await?;
    Ok(Json(conn))
}
