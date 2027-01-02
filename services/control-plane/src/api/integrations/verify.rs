//! A connection is checked before it is saved: the gateway signs in to the provider.

use super::*;

// ---- connect means verified (CV-1) ----

/// How long the gateway may take to read a check after it was written.
const CHECK_WINDOW_SECS: f64 = 60.0;

/// The target a check signs in on, from `used`, a sync's scope: the fields the provider's check has to name
/// ([`Manifest::check_scope_fields`]). Empty for nearly every provider: the sign-in is checked alone.
pub(super) fn check_target(
    m: &Manifest,
    used: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    m.check_scope_fields()
        .into_iter()
        .filter_map(|f| {
            let v = used.get(&f).filter(|v| !v.is_empty())?.clone();
            Some((f, v))
        })
        .collect()
}

/// Whether the gateway can try the sign-in now. It cannot for a provider whose check has to name a target before a
/// sync gives one: that connection is saved `unchecked`, and its first sync says whether the sign-in works.
pub(super) fn can_check(m: &Manifest, target: &BTreeMap<String, String>) -> bool {
    m.check_scope_fields()
        .iter()
        .all(|f| target.contains_key(f))
}

/// The scope of the connection's oldest sync, empty when it has none: where the connection is used.
pub(super) async fn first_sync_scope(
    c: &mut PgConnection,
    connection_id: Uuid,
) -> Result<BTreeMap<String, String>, ApiError> {
    Ok(sql::query_scalar::<_, String>(
        "SELECT scope::text FROM integration_syncs WHERE connection_id = $1 ORDER BY created_at LIMIT 1",
    )
    .bind(connection_id)
    .fetch_optional(&mut *c)
    .await?
    .map(|t| from_json(Some(t)))
    .unwrap_or_default())
}

/// What a person reads when the gateway could not sign in: the provider's name and what to look at, never the
/// provider's own text.
pub(super) fn check_refused(provider: &str, reason: &str) -> String {
    match reason {
        "auth" => format!(
            "{provider} refused the sign-in: check that the token is right, has not expired and may reach these settings"
        ),
        "not_found" => format!(
            "{provider} found nothing at these settings: check the account, team or project id"
        ),
        "rate_limited" => format!("{provider} is limiting requests: try again in a minute"),
        "transient" => format!("{provider} did not answer in time: try again"),
        "egress_denied" => {
            "that address is private or internal, and Locksmith may not reach it".to_owned()
        }
        "decrypt" => {
            "Locksmith could not open the sign-in secret: check that it has a value".to_owned()
        }
        "expired" => "the check took too long to start: try again".to_owned(),
        "unsupported" => format!("{provider} connections cannot be checked by this gateway yet"),
        "not_configured" => format!(
            "this gateway is not set up for this sign-in to {provider}: an administrator gives it the app or cloud identity it signs in with"
        ),
        _ => format!("Locksmith could not sign in to {provider}"),
    }
}

/// What the check signs in with: a draft of a connection, owned by `project_id` or by the workspace.
pub(super) struct Draft {
    pub(super) project_id: Option<Uuid>,
    pub(super) connection_id: Option<Uuid>,
    pub(super) provider: String,
    pub(super) auth_method: String,
    pub(super) config: BTreeMap<String, String>,
    pub(super) credentials: BTreeMap<String, CredentialRef>,
    pub(super) scope: BTreeMap<String, String>,
    /// Set for a picker's run (`ops.options`): the scope field whose choices are listed.
    pub(super) options_field: Option<String>,
    /// Whether the check may reach the install's internal hosts: what the saved connection will allow, so a check
    /// never reaches further, or less far, than the syncs that follow it.
    pub(super) target_by_admin: bool,
    /// The run signs in with the saved connection as it is (Check now, a picker): its outcome is the connection's
    /// health ([`HEALTH_FAILS`]).
    pub(super) health: bool,
}

/// The check outcomes that mean the saved connection is broken: the provider refused the sign-in or found nothing at
/// its settings, the gateway could not open its sign-in secret, or may not reach its address. A slow or busy
/// provider, or a gateway that did not answer, says nothing about the connection.
const HEALTH_FAILS: &[&str] = &["auth", "not_found", "decrypt", "egress_denied"];

/// Records what a run with the saved connection learned about it: `ok` (it signed in), `failing` with a reason from
/// [`HEALTH_FAILS`], or nothing.
pub(crate) async fn record_health(
    c: &mut PgConnection,
    connection_id: Uuid,
    outcome: &str,
) -> Result<(), sql::Error> {
    let (status, reason) = match outcome {
        "ok" => ("ok", None),
        r if HEALTH_FAILS.contains(&r) => ("failing", Some(r)),
        _ => return Ok(()),
    };
    sql::query(
        "UPDATE integration_connections SET status = $2, status_reason = $3, status_at = now(), \
             checked_at = CASE WHEN $2 = 'ok' THEN now() ELSE checked_at END \
         WHERE id = $1",
    )
    .bind(connection_id)
    .bind(status)
    .bind(reason)
    .execute(c)
    .await?;
    Ok(())
}

/// A Google Cloud service account that signs in without a key must carry this workspace's suffix in its name. The
/// gateway refuses any other; here the refusal can say what is wrong with it.
async fn check_gcp_account(
    c: &mut PgConnection,
    org_id: Uuid,
    method: &str,
    creds: &BTreeMap<String, CredentialRef>,
) -> Result<(), ApiError> {
    if method != ls_providers::gcp::IMPERSONATION {
        return Ok(());
    }
    let email = creds
        .get(ls_providers::gcp::ACCOUNT_FIELD)
        .and_then(|f| f.text.as_deref())
        .unwrap_or_default();
    let public_id: String = sql::query_scalar("SELECT public_id FROM orgs WHERE id = $1")
        .bind(org_id)
        .fetch_one(&mut *c)
        .await?;
    let suffix = ls_providers::gcp::account_suffix(&public_id);
    if ls_providers::gcp::is_workspace_account(email, &suffix) {
        return Ok(());
    }
    Err(ApiError::validation(format!(
        "the service account's name must end with -{suffix}, which shows it was made for this workspace: \
         create one named locksmith-{suffix}"
    )))
}

/// Has the gateway sign in with `draft` (CV-1): `Ok` when it did, a 422 naming what to fix when the provider refused,
/// a 503 when no gateway answered. The try is kept in `integration_checks`.
pub(super) async fn verify(
    state: &AppState,
    org: OrgBinding,
    m: &Manifest,
    draft: Draft,
) -> Result<Vec<ls_providers::Choice>, ApiError> {
    let checker = state.integration_check().cloned().ok_or_else(|| {
        ApiError::new(
            Kind::Unavailable,
            "connecting another system needs the gateway, and none is set up (LOCKSMITH_GATEWAY_URL)",
        )
    })?;
    let org_id = org.org_id;
    let me = org.user;
    let access = state.access(org);
    let picker = draft.options_field.is_some();
    let health = draft.health.then_some(draft.connection_id).flatten();
    let check_id = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                require_home_manager(c, &access, org, draft.project_id).await?;
                check_credential_secrets(
                    c,
                    draft.project_id,
                    SignIn {
                        provider: &draft.provider,
                        method: &draft.auth_method,
                        config: &draft.config,
                        creds: &draft.credentials,
                        caller: me,
                        connection_id: draft.connection_id,
                    },
                )
                .await?;
                check_gcp_account(c, org_id, &draft.auth_method, &draft.credentials).await?;
                let id: Uuid = sql::query_scalar(
                    "INSERT INTO integration_checks (org_id, project_id, connection_id, provider, auth_method, \
                         config, credentials, scope, target_by_admin, created_by, options_field) \
                     VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7::jsonb, $8::jsonb, $9, $10, $11) RETURNING id",
                )
                .bind(org_id)
                .bind(draft.project_id)
                .bind(draft.connection_id)
                .bind(&draft.provider)
                .bind(&draft.auth_method)
                .bind(to_json(&draft.config)?)
                .bind(to_json(&draft.credentials)?)
                .bind(to_json(&draft.scope)?)
                .bind(draft.target_by_admin)
                .bind(org.user)
                .bind(&draft.options_field)
                .fetch_one(&mut *c)
                .await?;
                Ok::<_, ApiError>(id)
            })
        })
        .await?;
    let (outcome, result) = match checker.run(org_id, check_id).await {
        // A gateway older than pickers ignores the field and only checks: that is no list, not an empty one.
        Ok(crate::integration_check::Outcome::Passed) if picker => (
            "gateway_outdated".to_owned(),
            Err(ApiError::new(
                Kind::Unavailable,
                "this gateway is older than the API and cannot list choices: update it, or type the id",
            )),
        ),
        Ok(crate::integration_check::Outcome::Passed) => ("ok".to_owned(), Ok(Vec::new())),
        Ok(crate::integration_check::Outcome::Listed(choices)) => ("ok".to_owned(), Ok(choices)),
        Ok(crate::integration_check::Outcome::Failed(reason)) => {
            let msg = check_refused(&m.name, &reason);
            (reason, Err(ApiError::unprocessable(msg)))
        }
        Err(e) => {
            tracing::warn!(reason = e.reason(), "integration check failed");
            (
                "gateway_unavailable".to_owned(),
                Err(ApiError::new(
                    Kind::Unavailable,
                    "Locksmith did not answer, so the connection could not be checked: try again",
                )),
            )
        }
    };
    state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                sql::query("UPDATE integration_checks SET outcome = $2 WHERE id = $1")
                    .bind(check_id)
                    .bind(&outcome)
                    .execute(&mut *c)
                    .await?;
                if let Some(connection_id) = health {
                    record_health(c, connection_id, &outcome).await?;
                }
                Ok::<_, ApiError>(())
            })
        })
        .await?;
    result
}

/// A connection being checked, as the gateway gets it: settings and sign-in secrets by id, never a value.
#[derive(Debug, Serialize, ToSchema)]
pub struct CheckSpec {
    pub check_id: Uuid,
    /// The workspace's public id, for the gateway's log (never a uuid there).
    pub org_public_id: String,
    pub provider: String,
    pub auth_method: String,
    pub config: BTreeMap<String, String>,
    pub credentials: Vec<SpecCredential>,
    /// The target the check signs in on, when the provider checks on one.
    pub scope: BTreeMap<String, String>,
    /// An owner or admin set where the connection points, so the gateway may reach a host on the install's internal
    /// list for it.
    pub internal_allowed: bool,
    /// Set when the run lists a picker's choices (`ops.options`) rather than checks the sign-in.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub options_field: Option<String>,
    /// The saved connection it signs in as, when the check uses that connection's own sign-in: an OAuth sign-in's
    /// expired token is refreshed for it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connection_id: Option<Uuid>,
}

#[utoipa::path(
    get,
    path = "/internal/v1/integration-checks/{check_id}",
    operation_id = "get_integration_check",
    tag = "internal",
    summary = "A connection being checked, for the gateway to sign in with (gateway only)",
    params(
        ("check_id" = Uuid, Path, description = "Check id"),
        ("X-Locksmith-Org" = Uuid, Header, description = "The org the gateway acts for"),
    ),
    responses(
        (status = 200, description = "What to sign in with", body = CheckSpec),
        (status = 404, description = "No such check waiting in this org"),
    ),
    security(("service_token" = []))
)]
pub async fn integration_check_spec(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
    ApiPath(check_id): ApiPath<Uuid>,
) -> Result<Json<CheckSpec>, ApiError> {
    let org_id = org.org_id;
    let spec = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                // Served once per check (claimed in the same statement), while it waits for its answer and within
                // the minute after it was written.
                let row = sql::query(
                    "UPDATE integration_checks k SET served_at = now() FROM orgs o \
                     WHERE o.id = k.org_id AND k.id = $1 AND k.org_id = $2 \
                       AND k.served_at IS NULL AND k.outcome IS NULL \
                       AND k.created_at > now() - make_interval(secs => $3) \
                     RETURNING k.provider, k.auth_method, k.config::text AS config, \
                         k.credentials::text AS credentials, k.scope::text AS scope, k.target_by_admin, \
                         k.options_field, o.public_id AS org_public_id, \
                         (SELECT n.id FROM integration_connections n \
                          WHERE n.id = k.connection_id AND n.credentials = k.credentials) AS same_sign_in",
                )
                .bind(check_id)
                .bind(org_id)
                .bind(CHECK_WINDOW_SECS)
                .fetch_optional(&mut *c)
                .await?
                .ok_or_else(ApiError::not_found)?;
                let creds: BTreeMap<String, CredentialRef> = from_json(row.try_get("credentials")?);
                Ok::<_, ApiError>(CheckSpec {
                    check_id,
                    org_public_id: row.try_get("org_public_id")?,
                    provider: row.try_get("provider")?,
                    auth_method: row.try_get("auth_method")?,
                    config: from_json(row.try_get("config")?),
                    credentials: spec_credentials(c, &creds).await?,
                    scope: from_json(row.try_get("scope")?),
                    internal_allowed: row.try_get("target_by_admin")?,
                    options_field: row.try_get("options_field")?,
                    connection_id: row.try_get("same_sign_in")?,
                })
            })
        })
        .await?;
    tracing::info!(provider = %spec.provider, "integration check served");
    Ok(Json(spec))
}
