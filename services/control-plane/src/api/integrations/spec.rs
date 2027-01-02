//! What the gateway reads to run a sync.

use super::*;

/// The host a connection's syncs write to: the provider's API address, with the connection's settings (or their
/// defaults) filled in. None when the manifest has no address or it does not resolve to a host.
pub(crate) fn target_host(
    provider: &str,
    config: &BTreeMap<String, String>,
) -> Option<ls_audit::Host> {
    let m = ls_providers::registry::find(provider)?;
    let mut base = m.base_url.clone()?;
    for f in &m.config {
        if let Some(v) = config.get(&f.name).or(f.default.as_ref()) {
            base = base.replace(
                &format!("{{{{config.{}}}}}", f.name),
                v.trim_end_matches('/'),
            );
        }
    }
    if base.contains("{{") {
        return None;
    }
    let url = reqwest::Url::parse(&base).ok()?;
    ls_audit::Host::parse(url.host_str()?).ok()
}

/// What the automatic job needs to run a sync and record it: the facts the ledger takes.
pub(crate) async fn facts_of(
    c: &mut PgConnection,
    org_id: Uuid,
    sync_id: Uuid,
) -> Result<IntegrationFacts, ApiError> {
    Ok(sync_facts(org_id, &read_sync(c, sync_id).await?))
}

/// The ledger takes static codes only: the known failure codes, anything else `error`.
pub(super) fn static_code(s: &str) -> ls_audit::Code {
    const KNOWN: &[&str] = &[
        "auth",
        "not_found",
        "rate_limited",
        "conflict",
        "invalid",
        "transient",
        "unsupported",
        "egress_denied",
        "decrypt",
        "spec",
        "some_keys_failed",
        "too_many_entries",
        "gateway_setup",
        "gateway_unavailable",
        "gateway_malformed",
        "not_configured",
    ];
    KNOWN
        .iter()
        .find(|k| **k == s)
        .map_or(ls_audit::Code::new("error"), |k| ls_audit::Code::new(k))
}

// ---- the gateway's read ----

/// A sign-in field as the gateway gets it: the secret and its current version, or a plain value.
#[derive(Debug, Serialize, ToSchema)]
pub struct SpecCredential {
    pub field: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

/// A secret of the environment to write: its name and current version. Never a value.
#[derive(Debug, Serialize, ToSchema)]
pub struct SpecSecret {
    pub name: String,
    pub secret_id: Uuid,
    pub version: u32,
}

/// What the gateway needs to run a sync. Ids, names and settings only.
#[derive(Debug, Serialize, ToSchema)]
pub struct SyncSpec {
    pub sync_id: Uuid,
    /// The connection it signs in with: an OAuth sign-in's expired token is refreshed for it.
    pub connection_id: Uuid,
    /// The sync's and its workspace's public ids, for the gateway's log (never a uuid there).
    pub sync_public_id: String,
    pub org_public_id: String,
    pub provider: String,
    pub auth_method: String,
    pub config: BTreeMap<String, String>,
    pub credentials: Vec<SpecCredential>,
    pub scope: BTreeMap<String, String>,
    pub options: SyncSettings,
    pub environment_name: String,
    pub project_name: String,
    /// The environment's keys to write, by secret id and version.
    pub entries: Vec<SpecSecret>,
    /// Remote names the sync wrote before.
    pub managed: Vec<String>,
    /// An owner or admin set where the connection points, so the gateway may reach a host on the
    /// install's internal list for it (as it does for a binding an owner or admin saved).
    pub internal_allowed: bool,
    /// Set while a person imports: `skip` keeps the environment's values, `overwrite` replaces them. The gateway then
    /// reads the other system instead of writing to it, and `entries` are the keys the environment has.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub import: Option<String>,
    /// The environment an import stores into (its seal key seals the values).
    pub environment_id: Uuid,
}

/// The sign-in fields as the gateway gets them: each secret with its current version (a decoy or a secret with no
/// value cannot sign in), or the plain value.
pub(super) async fn spec_credentials(
    c: &mut PgConnection,
    creds: &BTreeMap<String, CredentialRef>,
) -> Result<Vec<SpecCredential>, ApiError> {
    let cred_ids: Vec<Uuid> = creds.values().filter_map(|c| c.secret_id).collect();
    let versions: Vec<(Uuid, i32)> = sql::query_as(
        "SELECT s.id, max(v.version) FROM secrets s \
                     JOIN secret_versions v ON v.org_id = s.org_id AND v.secret_id = s.id \
                     WHERE s.id = ANY($1) AND s.kind <> 'honey' GROUP BY s.id",
    )
    .bind(&cred_ids)
    .fetch_all(&mut *c)
    .await?;
    let version_of = |id: Uuid| {
        versions
            .iter()
            .find(|(s, _)| *s == id)
            .and_then(|(_, v)| u32::try_from(*v).ok())
    };
    let mut credentials = Vec::new();
    for (field, cr) in creds {
        // A typed-in token is the one version of its row (`integration_credentials`), which the gateway opens as it
        // opens a secret's version.
        if let Some(id) = cr.credential_ref.as_deref().and_then(credential_id) {
            credentials.push(SpecCredential {
                field: field.clone(),
                secret_id: Some(id),
                version: Some(1),
                text: None,
            });
            continue;
        }
        match (cr.secret_id, &cr.text) {
            (Some(id), _) => credentials.push(SpecCredential {
                field: field.clone(),
                secret_id: Some(id),
                // A sign-in secret with no value (or since deleted) cannot run.
                version: Some(version_of(id).ok_or_else(|| {
                    ApiError::unprocessable("a sign-in secret of this connection has no value")
                })?),
                text: None,
            }),
            (None, Some(v)) => credentials.push(SpecCredential {
                field: field.clone(),
                secret_id: None,
                version: None,
                text: Some(v.clone()),
            }),
            (None, None) => {}
        }
    }
    Ok(credentials)
}

#[utoipa::path(
    get,
    path = "/internal/v1/syncs/{sync_id}/spec",
    operation_id = "get_sync_spec",
    tag = "internal",
    summary = "A running sync, for the gateway to carry out (gateway only)",
    params(
        ("sync_id" = Uuid, Path, description = "Sync id"),
        ("X-Locksmith-Org" = Uuid, Header, description = "The org the gateway acts for"),
    ),
    responses(
        (status = 200, description = "What to write and where", body = SyncSpec),
        (status = 404, description = "No such sync running in this org"),
    ),
    security(("service_token" = []))
)]
pub async fn sync_spec(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
    ApiPath(sync_id): ApiPath<Uuid>,
) -> Result<Json<SyncSpec>, ApiError> {
    let org_id = org.org_id;
    let spec = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                let row = sql::query(
                    "SELECT y.environment_id, y.connection_id, y.public_id AS sync_public_id, o.public_id AS org_public_id, \
                         y.scope::text AS scope, y.options::text AS options, \
                         y.managed::text AS managed, y.removing, y.importing, c.provider, c.auth_method, c.config::text AS config, \
                         c.credentials::text AS credentials, c.target_by_admin, e.name AS environment_name, p.name AS project_name \
                     FROM integration_syncs y \
                     JOIN integration_connections c ON c.org_id = y.org_id AND c.id = y.connection_id \
                     JOIN environments e ON e.org_id = y.org_id AND e.id = y.environment_id \
                     JOIN projects p ON p.org_id = y.org_id AND p.id = y.project_id \
                     JOIN orgs o ON o.id = y.org_id \
                     WHERE y.id = $1 AND y.org_id = $2 AND y.state = 'running' \
                       AND y.last_run_at > now() - make_interval(secs => $3) \
                       AND (c.project_id = y.project_id OR c.all_projects OR EXISTS ( \
                           SELECT 1 FROM integration_connection_projects s \
                           WHERE s.org_id = y.org_id AND s.connection_id = c.id AND s.project_id = y.project_id))",
                )
                .bind(sync_id)
                .bind(org_id)
                .bind(RUN_WINDOW_SECS)
                .fetch_optional(&mut *c)
                .await?
                .ok_or_else(ApiError::not_found)?;
                let environment_id: Uuid = row.try_get("environment_id")?;
                let creds: BTreeMap<String, CredentialRef> = from_json(row.try_get("credentials")?);
                let cred_ids: Vec<Uuid> = creds.values().filter_map(|c| c.secret_id).collect();
                let credentials = spec_credentials(c, &creds).await?;
                // A person removing the sync with its keys: nothing to write, and every key it manages goes.
                let removing: bool = row.try_get("removing")?;
                // Every secret of the environment with a value, except the connection's own sign-in secrets and
                // decoys: a decoy is never pushed to a provider, and the gateway's fetch of it would trip it. (A decoy
                // picked as a sign-in secret reads as having no value, above.)
                let secrets: Vec<(String, Uuid, i32)> = sql::query_as(
                    "SELECT s.name, s.id, max(v.version) FROM secrets s \
                     JOIN secret_versions v ON v.org_id = s.org_id AND v.secret_id = s.id \
                     WHERE s.environment_id = $1 AND NOT (s.id = ANY($2)) AND s.kind <> 'honey' \
                     GROUP BY s.id, s.name ORDER BY s.name",
                )
                .bind(environment_id)
                .bind(&cred_ids)
                .fetch_all(&mut *c)
                .await?;
                let secrets = if removing { Vec::new() } else { secrets };
                let mut options: SyncSettings = from_json(row.try_get("options")?);
                if removing {
                    options.deletion = Deletion::DeleteManaged;
                }
                Ok::<_, ApiError>(SyncSpec {
                    sync_id,
                    connection_id: row.try_get("connection_id")?,
                    sync_public_id: row.try_get("sync_public_id")?,
                    org_public_id: row.try_get("org_public_id")?,
                    provider: row.try_get("provider")?,
                    auth_method: row.try_get("auth_method")?,
                    config: from_json(row.try_get("config")?),
                    credentials,
                    scope: from_json(row.try_get("scope")?),
                    options,
                    environment_name: row.try_get("environment_name")?,
                    project_name: row.try_get("project_name")?,
                    internal_allowed: row.try_get("target_by_admin")?,
                    entries: secrets
                        .into_iter()
                        .filter_map(|(name, secret_id, v)| {
                            Some(SpecSecret {
                                name,
                                secret_id,
                                version: u32::try_from(v).ok()?,
                            })
                        })
                        .collect(),
                    managed: from_json(row.try_get("managed")?),
                    import: row.try_get("importing")?,
                    environment_id,
                })
            })
        })
        .await?;
    tracing::info!(
        sync_id = %spec.sync_public_id,
        entries = spec.entries.len(),
        "sync spec served"
    );
    Ok(Json(spec))
}
