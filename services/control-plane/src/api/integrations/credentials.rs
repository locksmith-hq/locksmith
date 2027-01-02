//! What a connection signs in with, and the checks connections and syncs share.

use super::*;

// ---- checks shared by connections and syncs ----

/// A field's value: required, pattern, choices and length.
fn check_value(f: &Field, v: &str, what: &str) -> Result<(), ApiError> {
    if v.chars().count() > MAX_FIELD_CHARS {
        return Err(ApiError::validation(format!(
            "`{what}.{}` is too long",
            f.name
        )));
    }
    if let Some(p) = &f.pattern {
        let re =
            Regex::new(&format!("^(?:{p})$")).map_err(|_| ApiError::validation("bad pattern"))?;
        if !re.is_match(v) {
            return Err(ApiError::validation(format!(
                "`{what}.{}` does not have the expected form",
                f.name
            )));
        }
    }
    if let Some(choices) = &f.choices
        && !choices.iter().any(|c| c == v)
    {
        return Err(ApiError::validation(format!(
            "`{what}.{}` must be one of: {}",
            f.name,
            choices.join(", ")
        )));
    }
    Ok(())
}

/// Plain values for `fields`: unknown names refused, defaults filled in, required ones present.
pub(super) fn check_plain(
    fields: &[Field],
    given: &BTreeMap<String, String>,
    what: &str,
) -> Result<BTreeMap<String, String>, ApiError> {
    if let Some(k) = given.keys().find(|k| !fields.iter().any(|f| &f.name == *k)) {
        return Err(ApiError::validation(format!(
            "`{what}.{k}` is not a field of this provider"
        )));
    }
    let mut out = BTreeMap::new();
    for f in fields {
        let v = given
            .get(&f.name)
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .or_else(|| f.default.clone());
        match v {
            Some(v) => {
                check_value(f, &v, what)?;
                out.insert(f.name.clone(), v);
            }
            None if f.required => {
                return Err(ApiError::validation(format!(
                    "`{what}.{}` is required",
                    f.name
                )));
            }
            None => {}
        }
    }
    Ok(out)
}

/// One sign-in field of a connection: a token typed in and sealed in the browser, a secret of the project, or a plain
/// value for a field that is not secret.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CredentialRef {
    /// A secret of the same project whose current value is the field (for a secret field).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_id: Option<Uuid>,
    /// A token typed in for this project and sealed in the browser (`POST
    /// .../integration-credentials`), by the ref it was sealed to (for a secret field).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_ref: Option<String>,
    /// The field itself, for a field that is not secret (a user name, an account id).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

/// The connection's sign-in fields against the auth method's.
pub(super) fn check_credentials(
    m: &Manifest,
    method: &str,
    given: &BTreeMap<String, CredentialRef>,
) -> Result<BTreeMap<String, CredentialRef>, ApiError> {
    let auth = m
        .auth
        .iter()
        .find(|a| a.method.as_str() == method)
        .ok_or_else(|| ApiError::validation("`auth_method` is not offered by this provider"))?;
    if !matches!(m.adapter, Adapter::Http) && auth.fields.is_empty() {
        // Keyless sign-in (cloud federation) has nothing to check here.
        return Ok(BTreeMap::new());
    }
    if let Some(k) = given
        .keys()
        .find(|k| !auth.fields.iter().any(|f| &f.name == *k))
    {
        return Err(ApiError::validation(format!(
            "`credentials.{k}` is not a sign-in field of this method"
        )));
    }
    let mut out = BTreeMap::new();
    for f in &auth.fields {
        match given.get(&f.name) {
            None if f.required => {
                return Err(ApiError::validation(format!(
                    "`credentials.{}` is required",
                    f.name
                )));
            }
            None => {}
            Some(c) => {
                let c = match (f.secret, &c.secret_id, &c.credential_ref, &c.text) {
                    // An OAuth sign-in is the token set the sign-in stored, never a secret of the project.
                    (true, Some(_), None, None) if auth.method.is_brokered() => {
                        return Err(ApiError::validation(format!(
                            "`credentials.{}` is an OAuth sign-in: give the `credential_ref` the sign-in made",
                            f.name
                        )));
                    }
                    (true, Some(id), None, None) => CredentialRef {
                        secret_id: Some(*id),
                        credential_ref: None,
                        text: None,
                    },
                    (true, None, Some(r), None) if credential_id(r).is_some() => CredentialRef {
                        secret_id: None,
                        credential_ref: Some(r.clone()),
                        text: None,
                    },
                    (true, _, _, _) => {
                        return Err(ApiError::validation(format!(
                            "`credentials.{}` is secret: give `credential_ref`, a token sealed for the project, \
                             or `secret_id`, a secret of the project",
                            f.name
                        )));
                    }
                    (false, None, None, Some(v)) => {
                        check_value(f, v.trim(), "credentials")?;
                        CredentialRef {
                            secret_id: None,
                            credential_ref: None,
                            text: Some(v.trim().to_owned()),
                        }
                    }
                    (false, _, _, _) => {
                        return Err(ApiError::validation(format!(
                            "`credentials.{}` takes `text`",
                            f.name
                        )));
                    }
                };
                out.insert(f.name.clone(), c);
            }
        }
    }
    Ok(out)
}

/// `404` unless the caller may open the project; `PolicyDenied` unless they manage it.
pub(crate) async fn require_manager(
    c: &mut PgConnection,
    access: &Access,
    project_id: Uuid,
) -> Result<(), ApiError> {
    super::super::project_exists(c, project_id).await?;
    policy::require_project_manager(c, access, project_id, |_| {
        ApiError::new(
            Kind::PolicyDenied,
            "Only the workspace owner or admins, or the project's admins, manage its integrations.",
        )
    })
    .await?;
    Ok(())
}

/// Refuses unless the caller manages what belongs to `project_id`: the project's managers, or, for what belongs to the
/// workspace (`None`), those who manage its connections (owners and admins).
pub(crate) async fn require_home_manager(
    c: &mut PgConnection,
    access: &Access,
    org: OrgBinding,
    project_id: Option<Uuid>,
) -> Result<(), ApiError> {
    match project_id {
        Some(project) => require_manager(c, access, project).await,
        None => org.require(Permission::ConnectionsManage),
    }
}

/// SQL for the `credential_ref` of `integration_credentials` row `t` ([`crate::public_id::to_ref`]).
const TOKEN_REF_SQL: &str = "rtrim(translate(encode(uuid_send(t.id), 'base64'), '+/', '-_'), '=')";

/// Whether a `credentials` column `col` names the token of row `t`.
pub(crate) fn names_token(col: &str) -> String {
    format!(
        "jsonb_path_exists({col}, '$.*.credential_ref ? (@ == $r)', jsonb_build_object('r', {TOKEN_REF_SQL}))"
    )
}

/// Deletes the project's (`None`: the workspace's own) typed-in tokens that no connection names and that are older than `grace_secs` (a connect
/// that failed, a token since replaced). `deleted_rows` keeps the copy. An MCP server's sign-ins are not a
/// connection's: `mcp_oauth.rs` keeps and drops those.
pub(super) async fn drop_unused_tokens(
    c: &mut PgConnection,
    project_id: Option<Uuid>,
) -> Result<(), ApiError> {
    let named = names_token("n.credentials");
    sql::query(AssertSqlSafe(format!(
        "DELETE FROM integration_credentials t \
         WHERE t.project_id IS NOT DISTINCT FROM $1 \
           AND t.created_at < now() - make_interval(secs => $2) AND t.provider IS DISTINCT FROM 'mcp' \
           AND NOT EXISTS (SELECT 1 FROM integration_connections n WHERE n.org_id = t.org_id AND {named})"
    )))
    .bind(project_id)
    .bind(UNUSED_TOKEN_GRACE_SECS)
    .execute(&mut *c)
    .await?;
    Ok(())
}

/// Whether a connection still signs in with a token sealed to a key of this environment. Since migration 0168 every
/// sign-in is sealed to the workspace's key; one sealed before opens only with the environment's until it is replaced.
pub(crate) async fn signs_in_with_key_of(
    c: &mut PgConnection,
    environment_id: Uuid,
) -> Result<bool, ApiError> {
    let named = names_token("n.credentials");
    Ok(sql::query_scalar(AssertSqlSafe(format!(
        "SELECT EXISTS (SELECT 1 FROM environment_seal_keys k \
             JOIN integration_credentials t ON t.org_id = k.org_id AND t.key_id = 'seal:' || k.id::text \
             JOIN integration_connections n ON n.org_id = t.org_id AND {named} \
             WHERE k.environment_id = $1)"
    )))
    .bind(environment_id)
    .fetch_one(&mut *c)
    .await?)
}

/// How long a typed-in token no connection names yet is kept: the connect that stored it runs its check in this time.
const UNUSED_TOKEN_GRACE_SECS: f64 = 600.0;

/// The id a typed-in token was sealed to, from its `credential_ref`.
pub(crate) fn credential_id(r: &str) -> Option<Uuid> {
    crate::public_id::from_ref(r).filter(|id| !id.is_nil())
}

/// What a connection signs in with, as [`check_credential_secrets`] checks it.
pub(crate) struct SignIn<'a> {
    pub provider: &'a str,
    pub method: &'a str,
    pub config: &'a BTreeMap<String, String>,
    pub creds: &'a BTreeMap<String, CredentialRef>,
    /// Who saves or checks it: an OAuth sign-in acts as the person who signed in, so only they may name it.
    pub caller: Option<Uuid>,
    /// The saved connection it replaces or checks, whose own OAuth sign-ins stay usable by any manager.
    pub connection_id: Option<Uuid>,
}

/// Whether `method` of `m` is a sign-in made through the gateway's broker (OAuth or a GitHub App install).
fn is_brokered(m: &Manifest, method: &str) -> bool {
    m.auth
        .iter()
        .any(|a| a.method.as_str() == method && a.method.is_brokered())
}

/// An OAuth sign-in reaches only the provider's own hosts: a setting that names where requests go (`config:` in the
/// manifest's `egress`) keeps its default, so no one who manages the project can point a token set someone else signed
/// in for at a host of their own.
fn check_oauth_config(
    m: &Manifest,
    method: &str,
    config: &BTreeMap<String, String>,
) -> Result<(), ApiError> {
    if !is_brokered(m, method) {
        return Ok(());
    }
    for name in m.egress.iter().filter_map(|e| e.strip_prefix("config:")) {
        let default = m
            .config
            .iter()
            .find(|f| f.name == name)
            .and_then(|f| f.default.as_deref());
        if let Some(v) = config.get(name)
            && Some(v.trim_end_matches('/')) != default.map(|d| d.trim_end_matches('/'))
        {
            return Err(ApiError::validation(format!(
                "`config.{name}` cannot change for an OAuth sign-in: it signs in to the provider's own service only"
            )));
        }
    }
    Ok(())
}

/// Every secret a credential names is a secret of `project_id`, and every typed-in token was sealed for it. A token
/// set an OAuth sign-in made is used only by an OAuth sign-in to its own provider, and a typed-in token never by one.
/// Without a project, the tokens are the workspace's own and no secret may be named: a secret belongs to a project.
pub(super) async fn check_credential_secrets(
    c: &mut PgConnection,
    project_id: Option<Uuid>,
    sign_in: SignIn<'_>,
) -> Result<(), ApiError> {
    let SignIn {
        provider,
        method,
        config,
        creds,
        caller,
        connection_id,
    } = sign_in;
    check_oauth_config(&*manifest(provider)?, method, config)?;
    let oauth = is_brokered(&*manifest(provider)?, method).then_some(provider);
    let mut typed: Vec<Uuid> = creds
        .values()
        .filter_map(|c| c.credential_ref.as_deref().and_then(credential_id))
        .collect();
    typed.sort_unstable();
    typed.dedup();
    if !typed.is_empty() {
        // An OAuth sign-in is a whole account at the provider: only the person who signed in may name it in a
        // connection, or point it at another target. One the saved connection already names stays usable as it is.
        let kept: Vec<Uuid> = match connection_id {
            Some(id) if oauth.is_some() => {
                let saved: Option<String> = sql::query_scalar(
                    "SELECT credentials::text FROM integration_connections WHERE id = $1",
                )
                .bind(id)
                .fetch_optional(&mut *c)
                .await?;
                let saved: serde_json::Value = saved
                    .and_then(|t| serde_json::from_str(&t).ok())
                    .unwrap_or_default();
                saved
                    .as_object()
                    .into_iter()
                    .flat_map(|o| o.values())
                    .filter_map(|v| v.get("credential_ref").and_then(|r| r.as_str()))
                    .filter_map(credential_id)
                    .collect()
            }
            _ => Vec::new(),
        };
        let found: i64 = sql::query_scalar(
            "SELECT count(*) FROM integration_credentials \
             WHERE project_id IS NOT DISTINCT FROM $1 AND id = ANY($2) AND provider IS NOT DISTINCT FROM $3 \
               AND ($3 IS NULL OR created_by IS NOT DISTINCT FROM $4 OR id = ANY($5))",
        )
        .bind(project_id)
        .bind(&typed)
        .bind(oauth)
        .bind(caller)
        .bind(&kept)
        .fetch_one(&mut *c)
        .await?;
        if usize::try_from(found).unwrap_or_default() != typed.len() {
            return Err(ApiError::validation(match (oauth, project_id) {
                (Some(_), Some(_)) => {
                    "a `credential_ref` in `credentials` is not your own sign-in to this provider for this project"
                }
                (Some(_), None) => {
                    "a `credential_ref` in `credentials` is not your own sign-in to this provider for the workspace"
                }
                (None, Some(_)) => {
                    "a `credential_ref` in `credentials` is not a token sealed for this project"
                }
                (None, None) => {
                    "a `credential_ref` in `credentials` is not a token sealed for the workspace"
                }
            }));
        }
    }
    let ids: Vec<Uuid> = creds.values().filter_map(|c| c.secret_id).collect();
    if ids.is_empty() {
        return Ok(());
    }
    let Some(project_id) = project_id else {
        return Err(ApiError::validation(
            "a connection with no project cannot sign in with a project's secret: give a `credential_ref`",
        ));
    };
    let found: i64 =
        sql::query_scalar("SELECT count(*) FROM secrets WHERE project_id = $1 AND id = ANY($2)")
            .bind(project_id)
            .bind(&ids)
            .fetch_one(&mut *c)
            .await?;
    let mut unique = ids.clone();
    unique.sort_unstable();
    unique.dedup();
    if usize::try_from(found).unwrap_or_default() != unique.len() {
        return Err(ApiError::validation(
            "a `secret_id` in `credentials` is not a secret of this project",
        ));
    }
    Ok(())
}

/// JSON text for a `jsonb` column (bound as text, cast in SQL).
pub(super) fn to_json<T: Serialize>(v: &T) -> Result<String, ApiError> {
    serde_json::to_string(v)
        .map_err(|_| ApiError::new(Kind::Internal, "could not store the settings"))
}

/// A `jsonb` column read as text (`col::text`).
pub(super) fn from_json<T: for<'de> Deserialize<'de> + Default>(v: Option<String>) -> T {
    v.and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default()
}

/// A provider's self-managed instance, when the connection names one: the first `config:<field>` of its egress list
/// that holds a URL other than the field's default (a GitLab on the company's own host, not gitlab.com).
fn instance_url(m: &Manifest, config: &BTreeMap<String, String>) -> Option<String> {
    m.egress.iter().find_map(|e| {
        let field = e.strip_prefix("config:")?;
        let value = config.get(field)?;
        let default = m
            .config
            .iter()
            .find(|f| f.name == field)
            .and_then(|f| f.default.as_deref());
        (Some(value.as_str()) != default).then(|| value.clone())
    })
}

/// Point the catalog bindings of the connection's sign-in secrets at its self-managed instance
/// ([`gateway_bindings::follow_instance`]).
pub(super) async fn follow_instance(
    c: &mut PgConnection,
    org: OrgBinding,
    m: &Manifest,
    config: &BTreeMap<String, String>,
    creds: &BTreeMap<String, CredentialRef>,
) -> Result<(), ApiError> {
    let Some(instance) = instance_url(m, config) else {
        return Ok(());
    };
    for id in creds.values().filter_map(|cr| cr.secret_id) {
        super::super::gateway_bindings::follow_instance(c, org, id, &instance).await?;
    }
    Ok(())
}
