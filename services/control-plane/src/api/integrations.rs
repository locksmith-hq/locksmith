//! Secrets-provider integrations (roadmap docs/design/secrets-provider-integrations.md, slices IN3 and IN4).
//!
//! - `GET /v1/integrations/providers`: the built-in providers (`ls_providers::registry`), with the fields a
//!   connection and a sync ask for. Anyone signed in may read it.
//! - Connections: how Locksmith signs in to another system, for the workspace (no project: owners and admins manage
//!   it) or for one project. A secret sign-in field names a token
//!   typed in the connect dialog and sealed in the browser for the project (`{"credential_ref": ...}`,
//!   `integration_credentials`), or a secret of the same project (`{"secret_id": ...}`); the value stays sealed and
//!   only the gateway opens it when it signs in.
//!   Fields that are not secret are plain (`{"text": ...}`), like the provider's settings (`config`).
//! - Syncs: one environment of the project copied one way to a place in that system (`scope`). The gateway runs
//!   them ([`crate::sync_run`]); this API records the result: a state, a short error code and counts.
//!
//! Only those who manage the project (workspace owners and admins, the project's admins) see and change a project's
//! connections and syncs, and run them. Nothing here reads, logs or returns a value; the ledger gets
//! `integration.*` events with ids and the provider only.

use std::collections::{BTreeMap, BTreeSet};

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;
use ls_providers::Manifest;
use ls_providers::manifest::{Adapter, Field, Granularity};
use ls_providers::runtime::{Deletion, Existing};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx_core::sql_str::AssertSqlSafe;
use time::OffsetDateTime;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::extract::{ApiJson, ApiPath, ApiQuery};
use super::responses::{CreateErrors, DeleteErrors, ListErrors, ReadErrors, WriteErrors};
use super::{created, utc};
use crate::app::AppState;
use crate::audit::{self, IntegrationFacts, RunCounts};
use crate::auth::{OrgBinding, ServiceOrgBinding};
use crate::authz::Permission;
use crate::db::Database;
use crate::db::sql::{self, PgConnection, PgRow, Row};
use crate::live::{self, Topic};
use crate::policy;
use crate::problem::{ApiError, Kind};
use crate::project_access::Access;
use crate::sync_run::{RunError, RunReport};
use ls_audit::Actor;

const MAX_NAME_CHARS: usize = 100;
const MAX_FIELD_CHARS: usize = 2000;
const MAX_AFFIX_CHARS: usize = 64;
/// How long the gateway may take to read a run's spec after the run started.
pub(crate) const RUN_WINDOW_SECS: f64 = 120.0;
/// Most entries a sync's report keeps by name.
const MAX_REPORT_NAMES: usize = 200;
/// Most connections or syncs one list returns.
const MAX_LIST: i64 = 500;

// ---- providers ----

/// One form field of a provider: a sign-in field, a setting or a scope choice.
#[derive(Debug, Serialize, ToSchema)]
pub struct ProviderField {
    pub name: String,
    pub label: String,
    /// A sign-in secret: the connection names a secret of the project for it.
    pub sealed: bool,
    pub required: bool,
    pub default: Option<String>,
    /// A regex the value must match.
    pub pattern: Option<String>,
    /// The only values allowed, when the field is a choice.
    pub choices: Option<Vec<String>>,
    pub example: Option<String>,
    pub help: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ProviderAuth {
    /// `api-key`, `basic`, `oauth2`, `github-app`, `aws-role`, ...
    pub method: String,
    pub label: Option<String>,
    pub fields: Vec<ProviderField>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ProviderCapabilities {
    pub import: bool,
    pub sync_out: bool,
    pub delete: bool,
    pub write_only: bool,
    /// `per-key` and/or `json-blob`.
    pub granularity: Vec<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ProviderInfo {
    /// The provider's id (`github`, `vercel`, ...).
    pub id: String,
    pub name: String,
    /// `cloud`, `ci`, `hosting`, `vault`, `database`, `platform` or `other`.
    pub category: String,
    pub docs: Option<String>,
    pub capabilities: ProviderCapabilities,
    pub auth: Vec<ProviderAuth>,
    /// Settings of a connection that are not secret (an instance URL, a region).
    pub config: Vec<ProviderField>,
    /// What a sync picks on the provider's side (a repository, an app, a path).
    pub scope: Vec<ProviderField>,
    /// The scope fields with a picker: `GET /v1/connections/{id}/options/{field}` lists their choices.
    pub options: Vec<String>,
    /// The gateway can run syncs for it today.
    pub available: bool,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ProviderList {
    pub items: Vec<ProviderInfo>,
}

fn field_info(f: &Field) -> ProviderField {
    ProviderField {
        name: f.name.clone(),
        label: f.label.clone(),
        sealed: f.secret,
        required: f.required,
        default: f.default.clone(),
        pattern: f.pattern.clone(),
        choices: f.choices.clone(),
        example: f.example.clone(),
        help: f.help.clone(),
    }
}

fn wire<T: Serialize>(v: T) -> String {
    serde_json::to_value(v)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

fn provider_info(m: &Manifest) -> ProviderInfo {
    ProviderInfo {
        id: m.id.clone(),
        name: m.name.clone(),
        category: wire(m.category),
        docs: m.docs.clone(),
        capabilities: ProviderCapabilities {
            import: m.capabilities.import,
            sync_out: m.capabilities.sync_out,
            delete: m.capabilities.delete,
            write_only: m.capabilities.write_only,
            granularity: m
                .capabilities
                .granularity
                .iter()
                .map(|g| wire(*g))
                .collect(),
        },
        auth: m
            .auth
            .iter()
            .map(|a| ProviderAuth {
                method: a.method.as_str().to_owned(),
                label: a.label.clone(),
                fields: a.fields.iter().map(field_info).collect(),
            })
            .collect(),
        config: m.config.iter().map(field_info).collect(),
        scope: m.scope.fields.iter().map(field_info).collect(),
        options: m.option_fields(),
        available: ls_providers::runs(m),
    }
}

pub(super) fn manifest(provider: &str) -> Result<std::sync::Arc<Manifest>, ApiError> {
    ls_providers::registry::find(provider)
        .ok_or_else(|| ApiError::validation("`provider` is not a provider Locksmith knows"))
}

#[utoipa::path(
    get,
    path = "/v1/integrations/providers",
    operation_id = "list_integration_providers",
    tag = "integrations",
    summary = "The systems Locksmith can connect to, with the fields a connection and a sync ask for",
    responses(
        (status = 200, description = "Sorted by id", body = ProviderList),
        ListErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn providers(_org: OrgBinding) -> Result<Json<ProviderList>, ApiError> {
    let all = ls_providers::registry::builtin().map_err(|_| {
        tracing::error!("a built-in provider manifest does not parse");
        ApiError::new(Kind::Internal, "the provider list is unavailable")
    })?;
    Ok(Json(ProviderList {
        items: all.iter().map(|m| provider_info(m)).collect(),
    }))
}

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
fn check_plain(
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
fn check_credentials(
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

fn check_name(name: &str) -> Result<String, ApiError> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > MAX_NAME_CHARS {
        return Err(ApiError::validation("`name` must be 1 to 100 characters"));
    }
    super::validate_visible("name", name)?;
    Ok(name.to_owned())
}

/// `404` unless the caller may open the project; `PolicyDenied` unless they manage it.
pub(super) async fn require_manager(
    c: &mut PgConnection,
    access: &Access,
    project_id: Uuid,
) -> Result<(), ApiError> {
    super::project_exists(c, project_id).await?;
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
pub(super) async fn require_home_manager(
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
async fn drop_unused_tokens(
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
pub(super) fn credential_id(r: &str) -> Option<Uuid> {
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
async fn check_credential_secrets(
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
fn to_json<T: Serialize>(v: &T) -> Result<String, ApiError> {
    serde_json::to_string(v)
        .map_err(|_| ApiError::new(Kind::Internal, "could not store the settings"))
}

/// A `jsonb` column read as text (`col::text`).
fn from_json<T: for<'de> Deserialize<'de> + Default>(v: Option<String>) -> T {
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
async fn follow_instance(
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
        super::gateway_bindings::follow_instance(c, org, id, &instance).await?;
    }
    Ok(())
}

// ---- connections ----

#[derive(Debug, Serialize, ToSchema)]
pub struct Connection {
    pub id: Uuid,
    /// The project it belongs to; `null` for a connection of the workspace, which owners and admins manage.
    pub project_id: Option<Uuid>,
    pub name: String,
    pub provider: String,
    pub auth_method: String,
    /// The provider's settings (not secret).
    pub config: BTreeMap<String, String>,
    /// Sign-in fields: secrets by id, plain values for fields that are not secret.
    pub credentials: BTreeMap<String, CredentialRef>,
    /// How many syncs use it, in every project it is shared with.
    pub syncs: i64,
    /// The other projects whose syncs may use it (its home is `project_id`). Only the home project's managers change
    /// or remove the connection; with no home, workspace owners and admins do.
    pub shared_with: Vec<Uuid>,
    /// Every project of the workspace may use it, those made later included; `shared_with` then adds nothing.
    pub all_projects: bool,
    /// When the gateway last signed in with its current settings. Unset for a connection saved before connections
    /// were checked.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub checked_at: Option<OffsetDateTime>,
    /// Whether the gateway can still sign in with it: `ok`, `failing` (see `status_reason`) or `unchecked`.
    #[schema(example = "ok")]
    pub status: String,
    /// Why it is failing, as a fixed code (`auth`, `decrypt`, `not_found`...).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_reason: Option<String>,
    /// What to fix, in words, when it is failing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_message: Option<String>,
    /// When the status was last learned.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub status_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub updated_at: OffsetDateTime,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ConnectionList {
    pub items: Vec<Connection>,
    /// More exist than one answer lists (at most 500).
    pub truncated: bool,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewConnection {
    /// The project it belongs to. Without it the connection belongs to the workspace and needs no project at all: only
    /// owners and admins make one, and it signs in with a token or sign-in sealed for the workspace
    /// (`/v1/integrations/credentials`, `/v1/integrations/oauth-flows`), never with a project's secret.
    #[serde(default)]
    pub project_id: Option<Uuid>,
    /// 1 to 100 characters, unique in the project, or among the connections with no project.
    pub name: String,
    /// A provider id from `GET /v1/integrations/providers`.
    pub provider: String,
    /// One of the provider's sign-in methods.
    pub auth_method: String,
    #[serde(default)]
    pub config: BTreeMap<String, String>,
    #[serde(default)]
    pub credentials: BTreeMap<String, CredentialRef>,
    /// Whether every project of the workspace may use it, in any environment. Without it: yes for a connection with no
    /// project, otherwise only `project_id`. Only owners and admins may set it.
    #[serde(default)]
    pub all_projects: Option<bool>,
}

/// Only the fields given change; `config` and `credentials` are replaced as a whole.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ConnectionUpdate {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub config: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub credentials: Option<BTreeMap<String, CredentialRef>>,
}

const CONNECTION_COLS: &str = "c.id, c.project_id, c.name, c.provider, c.auth_method, c.config::text AS config, \
     c.credentials::text AS credentials, \
     c.checked_at, c.status, c.status_reason, c.status_at, c.created_at, c.updated_at, c.all_projects, \
     (SELECT count(*) FROM integration_syncs y WHERE y.org_id = c.org_id AND y.connection_id = c.id) AS syncs, \
     ARRAY(SELECT s.project_id FROM integration_connection_projects s \
           WHERE s.org_id = c.org_id AND s.connection_id = c.id ORDER BY s.created_at, s.project_id) AS shared_with \
     FROM integration_connections c";

fn connection_row(r: &PgRow) -> sql::Result<Connection> {
    Ok(Connection {
        id: r.try_get("id")?,
        project_id: r.try_get("project_id")?,
        name: r.try_get("name")?,
        provider: r.try_get("provider")?,
        auth_method: r.try_get("auth_method")?,
        config: from_json(r.try_get("config")?),
        credentials: from_json(r.try_get("credentials")?),
        syncs: r.try_get("syncs")?,
        shared_with: r.try_get("shared_with")?,
        all_projects: r.try_get("all_projects")?,
        checked_at: r
            .try_get::<Option<OffsetDateTime>, _>("checked_at")?
            .map(|t| t.to_offset(time::UtcOffset::UTC)),
        status: r.try_get("status")?,
        status_message: r
            .try_get::<Option<String>, _>("status_reason")?
            .map(|reason| {
                let provider: String = r.try_get("provider").unwrap_or_default();
                let name =
                    ls_providers::registry::find(&provider).map_or(provider, |m| m.name.clone());
                check_refused(&name, &reason)
            }),
        status_reason: r.try_get("status_reason")?,
        status_at: r
            .try_get::<Option<OffsetDateTime>, _>("status_at")?
            .map(|t| t.to_offset(time::UtcOffset::UTC)),
        created_at: utc(r, "created_at")?,
        updated_at: utc(r, "updated_at")?,
    })
}

async fn read_connection(c: &mut PgConnection, id: Uuid) -> Result<Connection, ApiError> {
    let row = sql::query(AssertSqlSafe(format!(
        "SELECT {CONNECTION_COLS} WHERE c.id = $1"
    )))
    .bind(id)
    .fetch_optional(&mut *c)
    .await?
    .ok_or_else(ApiError::not_found)?;
    Ok(connection_row(&row)?)
}

/// Locks connection `id` until the transaction ends, so a change to the projects it is shared with and a sync made on
/// it in one of them do not both pass on what the other is about to change.
pub(super) async fn lock_connection(c: &mut PgConnection, id: Uuid) -> Result<(), ApiError> {
    sql::query("SELECT 1 FROM integration_connections WHERE id = $1 FOR UPDATE")
        .bind(id)
        .execute(&mut *c)
        .await?;
    Ok(())
}

/// Whether `project_id` (a project of the workspace) may use connection `conn`: it is the connection's home, the
/// connection is for every project, or it is shared with this one.
fn usable_in(conn: &Connection, project_id: Uuid) -> bool {
    conn.all_projects
        || conn.project_id == Some(project_id)
        || conn.shared_with.contains(&project_id)
}

/// The most projects [`require_user_of`] tries for a connection of the whole workspace.
const MAX_USER_PROJECTS: i64 = 500;

/// Refuses unless the caller manages a project that may use `conn` (its home, one it is shared with, or any project
/// for a connection of the whole workspace), or, for one with no home, the workspace's connections: enough to check it
/// or list a picker's choices through it, never to change it.
async fn require_user_of(
    c: &mut PgConnection,
    access: &Access,
    org: OrgBinding,
    conn: &Connection,
) -> Result<(), ApiError> {
    if conn.project_id.is_none() && org.has(Permission::ConnectionsManage) {
        return Ok(());
    }
    let mut projects: Vec<Uuid> = conn
        .project_id
        .into_iter()
        .chain(conn.shared_with.iter().copied())
        .collect();
    if conn.all_projects {
        let rest: Vec<Uuid> = sql::query_scalar(
            "SELECT id FROM projects WHERE id <> ALL($1) ORDER BY created_at, id LIMIT $2",
        )
        .bind(&projects)
        .bind(MAX_USER_PROJECTS)
        .fetch_all(&mut *c)
        .await?;
        projects.extend(rest);
    }
    let mut last = None;
    for project in projects {
        match require_manager(c, access, project).await {
            Ok(()) => return Ok(()),
            Err(e) => last = Some(e),
        }
    }
    Err(last.unwrap_or_else(ApiError::not_found))
}

fn connection_facts(org_id: Uuid, c: &Connection) -> IntegrationFacts {
    IntegrationFacts {
        org_id,
        project_id: c.project_id,
        connection_id: c.id,
        provider: c.provider.clone(),
        sync: None,
    }
}

#[utoipa::path(
    get,
    path = "/v1/projects/{project_id}/connections",
    operation_id = "list_connections",
    tag = "integrations",
    summary = "A project's connections to other systems: its own, those for every project and those shared with it (those who manage the project)",
    params(("project_id" = Uuid, Path, description = "Project id")),
    responses(
        (status = 200, description = "By name", body = ConnectionList),
        ListErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn list_connections(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(project_id): ApiPath<Uuid>,
) -> Result<Json<ConnectionList>, ApiError> {
    let access = state.access(org);
    let (items, truncated) = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                require_manager(c, &access, project_id).await?;
                let mut rows = sql::query(AssertSqlSafe(format!(
                    "SELECT {CONNECTION_COLS} WHERE c.project_id = $1 OR c.all_projects OR EXISTS ( \
                         SELECT 1 FROM integration_connection_projects s \
                         WHERE s.org_id = c.org_id AND s.connection_id = c.id AND s.project_id = $1) \
                     ORDER BY lower(c.name), c.id LIMIT $2"
                )))
                .bind(project_id)
                .bind(MAX_LIST + 1)
                .fetch_all(&mut *c)
                .await?;
                let truncated = super::cap(&mut rows, MAX_LIST);
                let items = rows.iter().map(connection_row).collect::<sql::Result<Vec<_>>>()?;
                Ok::<_, ApiError>((items, truncated))
            })
        })
        .await?;
    Ok(Json(ConnectionList { items, truncated }))
}

#[utoipa::path(
    get,
    path = "/v1/connections",
    operation_id = "list_workspace_connections",
    tag = "integrations",
    summary = "Every connection of the workspace, with a project or without (owners and admins)",
    responses(
        (status = 200, description = "By name", body = ConnectionList),
        ListErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn list_workspace_connections(
    State(state): State<AppState>,
    org: OrgBinding,
) -> Result<Json<ConnectionList>, ApiError> {
    org.require(Permission::ConnectionsManage)?;
    let (items, truncated) = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let mut rows = sql::query(AssertSqlSafe(format!(
                    "SELECT {CONNECTION_COLS} ORDER BY lower(c.name), c.id LIMIT $1"
                )))
                .bind(MAX_LIST + 1)
                .fetch_all(&mut *c)
                .await?;
                let truncated = super::cap(&mut rows, MAX_LIST);
                let items = rows
                    .iter()
                    .map(connection_row)
                    .collect::<sql::Result<Vec<_>>>()?;
                Ok::<_, ApiError>((items, truncated))
            })
        })
        .await?;
    Ok(Json(ConnectionList { items, truncated }))
}

/// The refusal when one who is not a workspace owner or admin asks for a connection of every project.
fn workspace_admins_only() -> ApiError {
    ApiError::new(
        crate::problem::Kind::PolicyDenied,
        "Only workspace owners and admins connect every project of the workspace; leave out `all_projects` to connect this project.",
    )
}

/// Whether this caller decides where secrets go: an owner or admin of the workspace (or the dev
/// header, which stands for one).
fn decides_targets(org: OrgBinding) -> bool {
    org.has(Permission::ConnectionsManage)
}

// ---- connect means verified (CV-1) ----

/// How long the gateway may take to read a check after it was written.
const CHECK_WINDOW_SECS: f64 = 60.0;

/// The target a check signs in on, from `used`, a sync's scope: the fields the provider's check has to name
/// ([`Manifest::check_scope_fields`]). Empty for nearly every provider: the sign-in is checked alone.
fn check_target(m: &Manifest, used: &BTreeMap<String, String>) -> BTreeMap<String, String> {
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
fn can_check(m: &Manifest, target: &BTreeMap<String, String>) -> bool {
    m.check_scope_fields()
        .iter()
        .all(|f| target.contains_key(f))
}

/// The scope of the connection's oldest sync, empty when it has none: where the connection is used.
async fn first_sync_scope(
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
fn check_refused(provider: &str, reason: &str) -> String {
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
struct Draft {
    project_id: Option<Uuid>,
    connection_id: Option<Uuid>,
    provider: String,
    auth_method: String,
    config: BTreeMap<String, String>,
    credentials: BTreeMap<String, CredentialRef>,
    scope: BTreeMap<String, String>,
    /// Set for a picker's run (`ops.options`): the scope field whose choices are listed.
    options_field: Option<String>,
    /// Whether the check may reach the install's internal hosts: what the saved connection will allow, so a check
    /// never reaches further, or less far, than the syncs that follow it.
    target_by_admin: bool,
    /// The run signs in with the saved connection as it is (Check now, a picker): its outcome is the connection's
    /// health ([`HEALTH_FAILS`]).
    health: bool,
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
async fn verify(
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
    let name = check_name(&input.name)?;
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
    let sealed = super::sealed::check(super::sealed::NewSealedVersion {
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
                let active = super::sealed::active(c, org_id)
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
                    Some(n) if n.trim() != current.name => check_name(n)?,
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

fn yes() -> bool {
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

fn check_settings(m: &Manifest, o: &SyncSettings) -> Result<(), ApiError> {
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

/// Why a sync that stopped without a result did: which of the three it was doing. A removal says so, because running the
/// sync again would write its keys back.
macro_rules! stopped_as {
    ($row:literal) => {
        concat!(
            "CASE WHEN ",
            $row,
            ".importing IS NOT NULL THEN 'import_interrupted' \
                  WHEN ",
            $row,
            ".removing THEN 'removal_interrupted' ELSE 'interrupted' END"
        )
    };
}

/// A run still marked running after its window ([`RUN_WINDOW_SECS`]) stopped without a result, so it reads as failed.
const SYNC_COLS: &str = concat!(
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

async fn read_sync(c: &mut PgConnection, id: Uuid) -> Result<Sync, ApiError> {
    let row = sql::query(AssertSqlSafe(format!("SELECT {SYNC_COLS} WHERE y.id = $1")))
        .bind(id)
        .fetch_optional(&mut *c)
        .await?
        .ok_or_else(ApiError::not_found)?;
    Ok(sync_row(&row)?)
}

fn sync_facts(org_id: Uuid, s: &Sync) -> IntegrationFacts {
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
                let truncated = super::cap(&mut rows, MAX_LIST);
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
    let name = check_name(&input.name)?;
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
                    Some(n) if n.trim() != current.name => check_name(n)?,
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

/// The report kept on the sync: counts, and at most 200 names that failed with their codes.
fn stored_report(r: &RunReport) -> Value {
    serde_json::json!({
        "created": r.created,
        "updated": r.updated,
        "deleted": r.deleted,
        "unchanged": r.unchanged,
        "skipped": r.skipped,
        "failed": r.failed.iter().take(MAX_REPORT_NAMES).collect::<Vec<_>>(),
        "failed_count": r.failed.len(),
    })
}

#[utoipa::path(
    post,
    path = "/v1/syncs/{sync_id}/run",
    operation_id = "run_sync",
    tag = "integrations",
    summary = "Run a sync now: the gateway writes the environment's values to the other system (those who manage the project)",
    params(("sync_id" = Uuid, Path, description = "Sync id")),
    responses(
        (status = 200, description = "It ran; `state` and `last_report` say how it went", body = Sync),
        (status = 409, description = "It is already running"),
        (status = 503, description = "This server is not connected to a gateway"),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn run_sync(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(sync_id): ApiPath<Uuid>,
) -> Result<Json<Sync>, ApiError> {
    let Some(runner) = state.sync_runner().cloned() else {
        return Err(ApiError::new(
            Kind::Unavailable,
            "Running a sync needs the gateway, and this server is not connected to one.",
        ));
    };
    let org_id = org.org_id;
    let actor = org.actor();
    let access = state.access(org);
    // 1. Mark it running (a run that has not finished in the window may be started again).
    let facts = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let sync = read_sync(c, sync_id).await?;
                require_manager(c, &access, sync.project_id).await?;
                if !begin_run(c, sync_id).await? {
                    return Err(ApiError::conflict("this sync is already running"));
                }
                // The lease `begin_run` took: a build whose process sleeps between requests has to come back for it.
                if sync.auto_sync {
                    live::note_syncs_due(org_id);
                }
                Ok::<_, ApiError>(sync_facts(org_id, &sync))
            })
        })
        .await?;

    // 2. The gateway runs it (it reads the spec back from us), and 3. the result is recorded. Both run in their own
    // task, so a person who closes the page (or a timeout that drops this request) never leaves the sync marked
    // running with no result. The route has its own longer timeout ([`crate::app::SYNC_RUN_TIMEOUT`]).
    let db = state.db().clone();
    let sync = tokio::spawn(async move {
        let outcome = runner.run(org_id, sync_id).await;
        finish_run(&db, org_id, sync_id, actor, facts, outcome).await
    })
    .await
    .map_err(|_| ApiError::bare(Kind::Internal))??;
    Ok(Json(sync))
}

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
        super::responses::InternalWriteErrors,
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
        super::validate_name_length(&e.name)?;
        if !names.insert(e.name.clone()) || e.version == 0 {
            return Err(ApiError::validation("each name once, each version from 1"));
        }
        let ciphertext = super::version_restore::payload(&e.ciphertext)?;
        let wrapped = super::reseal::check(&super::reseal::ResealedDek {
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
                let key = super::reseal::active_xwing(c, environment_id).await?.map(|k| k.key_id);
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

/// Marks a sync running unless a run started within the window still holds it. `false` when it is held.
/// An ordinary run clears `removing`, so only the removal that set it reads an empty spec.
///
/// `retry_at` is a lease: if the run is never recorded (a crash, a deploy, a failed write), a sync that runs by itself is
/// due again once the window has passed. [`finish_run`] replaces it. A removal gets none: a retry would write the keys back.
pub(crate) async fn begin_run(c: &mut PgConnection, sync_id: Uuid) -> Result<bool, sql::Error> {
    begin(c, sync_id, false).await
}

async fn begin(c: &mut PgConnection, sync_id: Uuid, removing: bool) -> Result<bool, sql::Error> {
    let begun: Option<Uuid> = sql::query_scalar(
        "UPDATE integration_syncs SET state = 'running', stale = false, last_run_at = now(), \
             removing = $3, importing = NULL, import_by = NULL, \
             retry_at = CASE WHEN auto_sync AND NOT $3 THEN now() + make_interval(secs => $2) END \
         WHERE id = $1 AND (state <> 'running' OR last_run_at < now() - make_interval(secs => $2)) \
         RETURNING org_id",
    )
    .bind(sync_id)
    .bind(RUN_WINDOW_SECS)
    .bind(removing)
    .fetch_optional(&mut *c)
    .await?;
    if let Some(org_id) = begun {
        live::note(org_id, Topic::Syncs);
    }
    Ok(begun.is_some())
}

/// Failed runs in a row after which a sync stops trying by itself (it waits for a change or a person).
pub const MAX_AUTO_ATTEMPTS: i32 = 6;

/// Seconds before the next automatic try after `attempts` failed runs in a row: 30 s, then 1, 2, 4 and 8 minutes.
pub fn retry_after_secs(attempts: i32) -> f64 {
    30.0 * f64::from(1u32 << (attempts.clamp(1, 16) - 1))
}

/// Codes of failures that may pass by themselves, so an automatic retry may help.
fn passing(code: &str) -> bool {
    matches!(
        code,
        "transient" | "rate_limited" | "gateway_unavailable" | "gateway_malformed"
    )
}

/// Whether a run's outcome is worth trying again by itself.
fn worth_retrying(outcome: &Result<RunReport, RunError>) -> bool {
    match outcome {
        Err(e) => passing(e.reason()),
        Ok(r) => match &r.error {
            Some(code) => passing(code),
            None => r.failed.iter().any(|f| passing(&f.reason)),
        },
    }
}

/// Records how a run went: its state, error code and report on the sync, the next automatic try when the failure may
/// pass, and one ledger event. Used by a person's run and by the automatic one.
pub(crate) async fn finish_run(
    db: &Database,
    org_id: Uuid,
    sync_id: Uuid,
    actor: Actor,
    facts: IntegrationFacts,
    outcome: Result<RunReport, RunError>,
) -> Result<Sync, ApiError> {
    db.with_org(org_id, move |c| {
        Box::pin(async move {
            let (state_code, error, report, managed): (&str, Option<String>, Option<String>, Option<String>) =
                match &outcome {
                    Ok(r) => (
                        if r.error.is_some() || !r.failed.is_empty() {
                            "failed"
                        } else {
                            "ok"
                        },
                        r.error
                            .clone()
                            .or_else(|| (!r.failed.is_empty()).then(|| "some_keys_failed".to_owned())),
                        Some(stored_report(r).to_string()),
                        r.error.is_none().then(|| serde_json::json!(r.managed).to_string()),
                    ),
                    Err(e) => {
                        tracing::warn!(reason = e.reason(), sync_id = %sync_id, "sync run failed");
                        ("failed", Some(e.reason().to_owned()), None, None)
                    }
                };
            let failed = state_code == "failed";
            let retry = failed && worth_retrying(&outcome);
            // `retry_at` is always set here, so the job hears of the sync again (its trigger watches the column).
            sql::query(
                "UPDATE integration_syncs SET state = $2, last_error = $3, \
                     last_report = coalesce($4::jsonb, last_report), managed = coalesce($5::jsonb, managed), \
                     attempts = CASE WHEN $6 THEN attempts + 1 ELSE 0 END, \
                     retry_at = CASE WHEN $7 AND auto_sync AND attempts + 1 < $8 \
                                     THEN now() + make_interval(secs => $9 * power(2, least(attempts, 15))) END \
                 WHERE id = $1",
            )
            .bind(sync_id)
            .bind(state_code)
            .bind(&error)
            .bind(&report)
            .bind(&managed)
            .bind(failed)
            .bind(retry)
            .bind(MAX_AUTO_ATTEMPTS)
            .bind(retry_after_secs(1))
            .execute(&mut *c)
            .await?;
            // A person's run leaves the next try to the automatic runs. After one of those, whoever ran it already knows.
            if retry && actor != crate::sync_auto::ACTOR {
                crate::live::note_syncs_due(org_id);
            }
            // The run signed in with the connection, or found it broken: that is its health too.
            let signed_in = matches!(&outcome, Ok(r) if r.error.is_none());
            let health = if signed_in { Some("ok") } else { error.as_deref() };
            if let Some(h) = health {
                record_health(c, facts.connection_id, h).await?;
            }
            let counts = match &outcome {
                Ok(r) => RunCounts {
                    created: r.created.into(),
                    updated: r.updated.into(),
                    deleted: r.deleted.into(),
                    failed: r.failed.len().try_into().unwrap_or(i64::MAX),
                },
                Err(_) => RunCounts::default(),
            };
            let failure = error.as_deref().map(static_code);
            // Where the run wrote: the connection's provider address, its own instance URL filled in.
            let host = match read_connection(c, facts.connection_id).await {
                Ok(conn) => target_host(&conn.provider, &conn.config),
                Err(_) => None,
            };
            audit::append(
                c,
                org_id,
                &audit::integration_sync_ran(actor, &facts, counts, failure, host.as_ref()),
            )
            .await?;
            alert_on_failure(c, org_id, sync_id, actor, &facts, failure, retry).await?;
            // And each secret whose value left Locksmith, by id and version (security review 2026-12-11, M2). Only
            // secrets of the sync's environment count: the gateway's word is checked, never taken.
            if let (Ok(r), Some((environment_id, _))) = (&outcome, facts.sync) {
                for w in synced_secrets(c, environment_id, &r.written).await? {
                    let change = if w.change == "created" {
                        ls_audit::Code::new("created")
                    } else {
                        ls_audit::Code::new("updated")
                    };
                    let event = audit::secret_synced(actor, &facts, w.secret_id, w.version, change, host.as_ref());
                    audit::append(c, org_id, &event).await?;
                }
            }
            read_sync(c, sync_id).await
        })
    })
    .await
}

/// Tells the workspace's owners and admins when a sync failed for good (the ledger's `integration.sync_failing`): a
/// failure that will not pass by itself, or an automatic sync whose retries ran out. Once until a run works again:
/// retries and later failed runs stay quiet. A failure that may pass on a sync that only runs when a person asks is
/// not told, nor a failed removal: the person who ran it sees it at once. Runs after the run's own update.
/// `may_pass`: whether the failure is one a later try may get past.
async fn alert_on_failure(
    c: &mut PgConnection,
    org_id: Uuid,
    sync_id: Uuid,
    actor: Actor,
    facts: &IntegrationFacts,
    failure: Option<ls_audit::Code>,
    may_pass: bool,
) -> Result<(), ApiError> {
    let (retry_pending, auto_sync, removing, alerted): (bool, bool, bool, bool) = sql::query_as(
        "SELECT retry_at IS NOT NULL, auto_sync, removing, failure_alerted FROM integration_syncs WHERE id = $1",
    )
    .bind(sync_id)
    .fetch_one(&mut *c)
    .await?;
    let for_good = !retry_pending && (!may_pass || auto_sync);
    let tell = match failure {
        Some(reason) if for_good && !removing && !alerted => Some(reason),
        _ => None,
    };
    let now_alerted = match failure {
        None => false,
        Some(_) => alerted || tell.is_some(),
    };
    if now_alerted != alerted {
        sql::query("UPDATE integration_syncs SET failure_alerted = $2 WHERE id = $1")
            .bind(sync_id)
            .bind(now_alerted)
            .execute(&mut *c)
            .await?;
    }
    if let Some(reason) = tell {
        audit::append(
            c,
            org_id,
            &audit::integration_sync_failing(actor, facts, reason),
        )
        .await?;
    }
    Ok(())
}

/// The secrets of `written` that are the environment's own (decoys never), once each, in the gateway's order.
async fn synced_secrets(
    c: &mut PgConnection,
    environment_id: Uuid,
    written: &[crate::sync_run::WrittenSecret],
) -> Result<Vec<crate::sync_run::WrittenSecret>, ApiError> {
    if written.is_empty() {
        return Ok(Vec::new());
    }
    let ids: Vec<Uuid> = written.iter().map(|w| w.secret_id).collect();
    let ours: Vec<Uuid> = sql::query_scalar(
        "SELECT id FROM secrets WHERE environment_id = $1 AND id = ANY($2) AND kind <> 'honey'",
    )
    .bind(environment_id)
    .bind(&ids)
    .fetch_all(&mut *c)
    .await?;
    let mut seen = std::collections::BTreeSet::new();
    Ok(written
        .iter()
        .filter(|w| ours.contains(&w.secret_id) && seen.insert(w.secret_id))
        .cloned()
        .collect())
}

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
fn static_code(s: &str) -> ls_audit::Code {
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
async fn spec_credentials(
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sync_target_is_the_provider_host_with_the_instance_filled_in() {
        let host = |p: &str, cfg: &[(&str, &str)]| {
            let cfg = cfg
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect();
            target_host(p, &cfg).map(|h| h.as_str().to_owned())
        };
        assert_eq!(host("vercel", &[]).as_deref(), Some("api.vercel.com"));
        assert_eq!(host("gitlab", &[]).as_deref(), Some("gitlab.com"));
        assert_eq!(
            host("gitlab", &[("instance_url", "https://git.corp.example/")]).as_deref(),
            Some("git.corp.example")
        );
        assert_eq!(host("no-such-provider", &[]), None);
    }

    #[test]
    fn automatic_retries_wait_longer_each_time() {
        let waits: Vec<f64> = (1..MAX_AUTO_ATTEMPTS).map(retry_after_secs).collect();
        assert_eq!(waits, [30.0, 60.0, 120.0, 240.0, 480.0]);
        assert!(passing("transient") && passing("rate_limited") && passing("gateway_unavailable"));
        assert!(!passing("auth") && !passing("not_found") && !passing("invalid"));
    }

    const MANIFEST: &str = r#"
id = "demo"
name = "Demo"
category = "hosting"
egress = ["api.demo.test"]
base_url = "https://api.demo.test"

[capabilities]
sync_out = true
delete = true
write_only = true
granularity = ["per-key", "json-blob"]

[[auth]]
method = "api-key"
fields = [
  { name = "token", label = "Token", secret = true },
  { name = "team", label = "Team", required = false, pattern = "[a-z]+" },
]
headers = { Authorization = "Bearer {{auth.token}}" }

[[config]]
name = "region"
label = "Region"
enum = ["eu", "us"]
default = "eu"

[scope]
fields = [{ name = "app", label = "App" }]

[ops.put]
request = { method = "PUT", path = "/apps/{{scope.app}}/env/{{key}}", body = { value = "{{value}}" } }

[ops.check]
request = { path = "/me" }

[ops.list]
request = { path = "/apps/{{scope.app}}/env" }
items = "$.items[*]"
key = "$.name"

[ops.delete]
request = { method = "DELETE", path = "/apps/{{scope.app}}/env/{{key}}" }
"#;

    fn m() -> Manifest {
        Manifest::parse(MANIFEST).unwrap()
    }

    fn secret(id: u128) -> CredentialRef {
        CredentialRef {
            secret_id: Some(Uuid::from_u128(id)),
            credential_ref: None,
            text: None,
        }
    }

    fn typed(r: &str) -> CredentialRef {
        CredentialRef {
            secret_id: None,
            credential_ref: Some(r.to_owned()),
            text: None,
        }
    }

    #[test]
    fn a_secret_field_takes_a_token_sealed_in_the_browser() {
        let m = m();
        let r = crate::public_id::to_ref(Uuid::from_u128(7));
        let ok = BTreeMap::from([("token".to_owned(), typed(&r))]);
        let out = check_credentials(&m, "api-key", &ok).unwrap();
        assert_eq!(out["token"].credential_ref.as_deref(), Some(r.as_str()));
        // Not a 16-byte ref, the nil id, or both kinds at once.
        for bad in ["nope", &crate::public_id::to_ref(Uuid::nil())] {
            let given = BTreeMap::from([("token".to_owned(), typed(bad))]);
            assert!(check_credentials(&m, "api-key", &given).is_err(), "{bad}");
        }
        let both = BTreeMap::from([(
            "token".to_owned(),
            CredentialRef {
                secret_id: Some(Uuid::from_u128(1)),
                credential_ref: Some(r.clone()),
                text: None,
            },
        )]);
        assert!(check_credentials(&m, "api-key", &both).is_err());
        // A field that is not secret never takes one.
        let team = BTreeMap::from([
            ("token".to_owned(), secret(1)),
            ("team".to_owned(), typed(&r)),
        ]);
        assert!(check_credentials(&m, "api-key", &team).is_err());
    }

    #[test]
    fn config_gets_defaults_and_refuses_unknown_or_bad_values() {
        let m = m();
        let out = check_plain(&m.config, &BTreeMap::new(), "config").unwrap();
        assert_eq!(out["region"], "eu");
        let bad = BTreeMap::from([("region".to_owned(), "mars".to_owned())]);
        assert!(check_plain(&m.config, &bad, "config").is_err());
        let unknown = BTreeMap::from([("zone".to_owned(), "x".to_owned())]);
        assert!(check_plain(&m.config, &unknown, "config").is_err());
        assert!(check_plain(&m.scope.fields, &BTreeMap::new(), "scope").is_err());
    }

    #[test]
    fn secret_fields_take_a_secret_and_plain_fields_a_value() {
        let m = m();
        let ok = BTreeMap::from([
            ("token".to_owned(), secret(1)),
            (
                "team".to_owned(),
                CredentialRef {
                    secret_id: None,
                    credential_ref: None,
                    text: Some("acme".into()),
                },
            ),
        ]);
        assert_eq!(check_credentials(&m, "api-key", &ok).unwrap().len(), 2);
        let pasted = BTreeMap::from([(
            "token".to_owned(),
            CredentialRef {
                secret_id: None,
                credential_ref: None,
                text: Some("not-allowed".into()),
            },
        )]);
        assert!(check_credentials(&m, "api-key", &pasted).is_err());
        assert!(check_credentials(&m, "api-key", &BTreeMap::new()).is_err());
        assert!(check_credentials(&m, "basic", &ok).is_err());
        let bad_team = BTreeMap::from([
            ("token".to_owned(), secret(1)),
            (
                "team".to_owned(),
                CredentialRef {
                    secret_id: None,
                    credential_ref: None,
                    text: Some("ACME!".into()),
                },
            ),
        ]);
        assert!(check_credentials(&m, "api-key", &bad_team).is_err());
    }

    #[test]
    fn settings_follow_the_providers_capabilities() {
        let m = m();
        assert!(check_settings(&m, &SyncSettings::default()).is_ok());
        let blob = SyncSettings {
            granularity: Some(Granularity::JsonBlob),
            blob_name: Some("ENV_JSON".into()),
            ..SyncSettings::default()
        };
        assert!(check_settings(&m, &blob).is_ok());
        let no_name = SyncSettings {
            granularity: Some(Granularity::JsonBlob),
            ..SyncSettings::default()
        };
        assert!(check_settings(&m, &no_name).is_err());
        let affix = SyncSettings {
            prefix: "APP_{env}_".into(),
            ..SyncSettings::default()
        };
        assert!(check_settings(&m, &affix).is_ok());
        let bad = SyncSettings {
            prefix: "has space".into(),
            ..SyncSettings::default()
        };
        assert!(check_settings(&m, &bad).is_err());
    }

    #[test]
    fn settings_round_trip_in_the_wire_format() {
        let s: SyncSettings = serde_json::from_value(
            serde_json::json!({ "existing": "take-over", "deletion": "keep" }),
        )
        .unwrap();
        assert_eq!(
            (s.existing, s.deletion),
            (Existing::TakeOver, Deletion::Keep)
        );
        let back = serde_json::to_value(&s).unwrap();
        assert_eq!(back["existing"], "take-over");
        assert!(crate::sync_run::is_code("some_keys_failed"));
        assert_eq!(static_code("auth").as_str(), "auth");
        assert_eq!(static_code("whatever").as_str(), "error");
    }
}
