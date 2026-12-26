//! The org's gateway bindings (GW-1): which secret may go to which upstream. The shared cloud
//! gateway reads them through `GET /internal/v1/gateway/org-bindings` within 10 seconds of a
//! change.
//!
//! Writes run in the request's tenant transaction and append their ledger event before it
//! commits. Only an owner or admin may change a binding, since it decides where a secret may be
//! sent; any member may read them (no binding holds a secret value).
//!
//! `/internal/v1/gateway/org-bindings` has its own path: `PUT /internal/v1/gateway/bindings` is
//! a fixed-org gateway's inventory (`bindings.rs`).

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use ls_audit::{Code, Text, kind};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sqlx_postgres::PgConnection;
use time::OffsetDateTime;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::extract::{ApiJson, ApiPath, ApiQuery};
use super::responses::{
    CreateErrors, DeleteErrors, InternalReadErrors, InternalWriteErrors, ListErrors, WriteErrors,
};
use super::{CursorParams, utc};
use crate::app::AppState;
use crate::audit;
use crate::auth::{OrgBinding, ServiceOrgBinding};
use crate::authz::Permission;
use crate::db::sql::{self, PgRow, Row};
use crate::gateway_binding_spec::{self as spec, BindingKind, HttpSpec};
use crate::problem::{ApiError, Kind};

/// Most bindings an org may have by hand: the gateway reads them all on every refresh. The ones Locksmith makes itself
/// (a known service's secret, a first use) are never refused, so nothing that reads bindings may stop at this number.
const MAX_BINDINGS: i64 = 2000;
/// Bindings in one page of the list.
const LIST_PAGE: i64 = 1000;
/// Bindings in one page of the gateway's document.
const DOCUMENT_PAGE: i64 = 200;

#[derive(Debug, Clone, Copy, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum BindingSource {
    /// Made or edited on the Bindings page.
    Manual,
    /// A known service's secret.
    Catalog,
    /// Pinned by the gateway to the first origin an agent relayed the secret to (GW-2).
    FirstUse,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct GatewayBinding {
    pub id: Uuid,
    pub kind: BindingKind,
    pub name: String,
    /// The kind's fields. A template holds the `{secret}` placeholder, never a secret.
    #[schema(value_type = std::collections::HashMap<String, Value>)]
    pub spec: Value,
    pub source: BindingSource,
    /// The agent whose relay set a `first_use` pin.
    #[schema(required = true)]
    pub pinned_by: Option<Uuid>,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub updated_at: OffsetDateTime,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct GatewayBindingList {
    pub items: Vec<GatewayBinding>,
    /// The `cursor` of the next page; absent on the last one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewGatewayBinding {
    pub kind: BindingKind,
    /// Unique in the org; for `mcp` it is also the upstream's path segment.
    #[schema(pattern = "^[a-z0-9][a-z0-9-]{0,31}$")]
    pub name: String,
    #[schema(value_type = std::collections::HashMap<String, Value>)]
    pub spec: Map<String, Value>,
}

/// A replacement: the kind is fixed when the binding is made.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct GatewayBindingUpdate {
    #[schema(pattern = "^[a-z0-9][a-z0-9-]{0,31}$")]
    pub name: String,
    #[schema(value_type = std::collections::HashMap<String, Value>)]
    pub spec: Map<String, Value>,
}

/// The columns of a binding; `spec` as text (this crate reads `jsonb` through its text form).
macro_rules! columns {
    () => {
        "id, kind, name, spec::text AS spec, source, pinned_by, created_at, updated_at"
    };
}

/// A stored `jsonb` column read as text.
fn json_column<T: serde::de::DeserializeOwned>(r: &PgRow, column: &str) -> Result<T, ApiError> {
    let text: String = r.try_get(column)?;
    serde_json::from_str(&text).map_err(|_| ApiError::bare(Kind::Internal))
}

/// A value as the text of a `jsonb` parameter.
fn json_param<T: Serialize>(value: &T) -> Result<String, ApiError> {
    serde_json::to_string(value).map_err(|_| ApiError::bare(Kind::Internal))
}

fn stored_kind(r: &PgRow) -> Result<BindingKind, ApiError> {
    let kind: String = r.try_get("kind")?;
    BindingKind::parse(&kind).ok_or_else(|| ApiError::bare(Kind::Internal))
}

fn from_row(r: &PgRow) -> Result<GatewayBinding, ApiError> {
    let source: String = r.try_get("source")?;
    Ok(GatewayBinding {
        id: r.try_get("id")?,
        kind: stored_kind(r)?,
        name: r.try_get("name")?,
        spec: json_column(r, "spec")?,
        source: match source.as_str() {
            "catalog" => BindingSource::Catalog,
            "first_use" => BindingSource::FirstUse,
            _ => BindingSource::Manual,
        },
        pinned_by: r.try_get("pinned_by")?,
        created_at: utc(r, "created_at")?,
        updated_at: utc(r, "updated_at")?,
    })
}

/// Owner or admin, as for every write that changes who can reach what. With the dev org header
/// there is no person, and so no role to check.
fn writer(org: &OrgBinding) -> Result<(), ApiError> {
    org.require(Permission::BindingsManage)
}

/// The secret must be one of the org's (row-level security scopes the read). `field` is how the
/// request names it.
async fn require_secret(
    c: &mut PgConnection,
    secret_id: Uuid,
    field: &str,
) -> Result<(), ApiError> {
    let found: Option<i32> = sql::query_scalar("SELECT 1 FROM secrets WHERE id = $1")
        .bind(secret_id)
        .fetch_optional(c)
        .await?;
    found
        .map(|_| ())
        .ok_or_else(|| ApiError::validation(format!("`{field}` is not a secret of this org")))
}

/// An MCP server's secret is its credential and nothing else: it gets no binding.
async fn refuse_server_secrets(c: &mut PgConnection, secrets: &[Uuid]) -> Result<(), ApiError> {
    for secret_id in secrets {
        if super::mcp_servers::is_server_secret(c, *secret_id).await? {
            return Err(ApiError::conflict(
                "the secret is an MCP server's credential: it is used for nothing else",
            ));
        }
    }
    Ok(())
}

/// The binding's secrets are the org's, no MCP server's, and of the kind it signs in with. A cloud role stands for
/// access in one cloud, so which of two would be used is never a question.
async fn require_secrets(
    c: &mut PgConnection,
    kind: BindingKind,
    binding: &spec::Spec,
) -> Result<(), ApiError> {
    require_secret(c, binding.secret_id, "spec.secret_id").await?;
    for other in &binding.others {
        require_secret(c, *other, "spec").await?;
    }
    let mut secrets = binding.others.clone();
    secrets.push(binding.secret_id);
    refuse_server_secrets(c, &secrets).await?;
    let roles: Vec<Uuid> =
        sql::query_scalar("SELECT id FROM secrets WHERE id = ANY($1) AND kind = 'cloud_role'")
            .bind(&secrets)
            .fetch_all(&mut *c)
            .await?;
    if binding.cloud_role {
        let other: Option<i32> = sql::query_scalar(
            "SELECT 1 FROM gateway_binding_defs WHERE spec ->> 'secret_id' = $1 AND kind <> $2 LIMIT 1",
        )
        .bind(binding.secret_id.to_string())
        .bind(kind.as_str())
        .fetch_optional(&mut *c)
        .await?;
        if other.is_some() {
            return Err(ApiError::conflict(
                "the cloud role is bound to another cloud: make one for each",
            ));
        }
    }
    match (binding.cloud_role, roles.is_empty()) {
        (true, true) => Err(ApiError::validation(
            "`spec.secret_id` must be a cloud role to sign in with a role",
        )),
        (false, false) => Err(ApiError::validation(
            "a cloud role has no value to send: bind it to Google Cloud, or to AWS with `sign_in` set to `role`",
        )),
        _ => Ok(()),
    }
}

/// MCP servers have their own API: a binding of kind `mcp` is no longer made.
fn refuse_mcp(kind: BindingKind) -> Result<(), ApiError> {
    if kind == BindingKind::Mcp {
        return Err(ApiError::validation(
            "MCP servers are connected with `/v1/mcp-servers`",
        ));
    }
    Ok(())
}

fn kind_text(kind: BindingKind) -> Result<Text, ApiError> {
    Text::parse(kind.as_str()).map_err(|_| ApiError::bare(Kind::Internal))
}

async fn record(
    c: &mut PgConnection,
    event: Code,
    org: OrgBinding,
    binding_id: Uuid,
    kind: BindingKind,
    secret_id: Option<Uuid>,
) -> Result<(), ApiError> {
    let event = audit::binding_changed(
        event,
        org.actor(),
        org.org_id,
        binding_id,
        kind_text(kind)?,
        secret_id,
    );
    audit::append(c, org.org_id, &event).await?;
    Ok(())
}

/// Give a known service's secret that service's relay binding (GW-2), in the caller's
/// transaction. A secret with no binding gets one; a catalog binding follows the catalog; a
/// binding a person or a first use set is left alone.
pub(crate) async fn bind_catalog(
    c: &mut PgConnection,
    org: OrgBinding,
    secret_id: Uuid,
    service: &crate::service_catalog::Service,
) -> Result<(), ApiError> {
    if super::mcp_servers::is_server_secret(c, secret_id).await? {
        return Ok(());
    }
    let wanted = serde_json::to_value(service.spec(secret_id))
        .map_err(|_| ApiError::bare(Kind::Internal))?;
    let rows = sql::query(
        "SELECT id, kind, source, spec::text AS spec FROM gateway_binding_defs \
         WHERE spec ->> 'secret_id' = $1",
    )
    .bind(secret_id.to_string())
    .fetch_all(&mut *c)
    .await?;
    if rows.is_empty() {
        // The same service's secret in every environment gets its own binding: a name taken by
        // another secret moves on to the next suffix. A secret bound meanwhile wins.
        for suffix in name_suffixes(secret_id) {
            let made: Option<Uuid> = sql::query_scalar(
                "INSERT INTO gateway_binding_defs (org_id, kind, name, spec, source, created_by) \
                 VALUES ($1, 'http', $2, $3::jsonb, 'catalog', $4) \
                 ON CONFLICT DO NOTHING RETURNING id",
            )
            .bind(org.org_id)
            .bind(format!("{}-{suffix}", service.id))
            .bind(json_param(&wanted)?)
            .bind(org.user)
            .fetch_optional(&mut *c)
            .await?;
            if let Some(id) = made {
                let created = kind::BINDING_CREATED;
                return record(c, created, org, id, BindingKind::Http, Some(secret_id)).await;
            }
            if is_bound(c, secret_id).await? {
                return Ok(());
            }
        }
        return Err(ApiError::conflict(
            "no free name for this secret's binding; rename a binding of the same service",
        ));
    }
    for r in &rows {
        let source: String = r.try_get("source")?;
        if stored_kind(r)? != BindingKind::Http || source != "catalog" {
            continue;
        }
        if json_column::<Value>(r, "spec")? == wanted {
            return Ok(());
        }
        let id: Uuid = r.try_get("id")?;
        sql::query(
            "UPDATE gateway_binding_defs SET spec = $2::jsonb, updated_at = now() WHERE id = $1",
        )
        .bind(id)
        .bind(json_param(&wanted)?)
        .execute(&mut *c)
        .await?;
        let updated = kind::BINDING_UPDATED;
        return record(c, updated, org, id, BindingKind::Http, Some(secret_id)).await;
    }
    Ok(())
}

/// A connection to a self-managed instance (a GitLab on the company's own host) signs in with a secret that the
/// catalog bound to the provider's public host (`gitlab.com`) when it was saved. When an owner or admin saves such a
/// connection, the secret's catalog binding follows the instance: an agent granted the secret then reaches the
/// company's own host, not the public one. The binding becomes `manual`, so saving the value again does not move it
/// back. A binding a person or a first use set is left alone, and so is everything for anyone but an owner or admin,
/// who alone may decide where a secret goes.
pub(super) async fn follow_instance(
    c: &mut PgConnection,
    org: OrgBinding,
    secret_id: Uuid,
    instance: &str,
) -> Result<(), ApiError> {
    if !org.has(Permission::BindingsManage) {
        return Ok(());
    }
    let Ok(url) = url::Url::parse(instance) else {
        return Ok(());
    };
    if url.scheme() != "https" || url.host_str().is_none() {
        return Ok(());
    }
    let origin = url.origin().ascii_serialization();
    let rows = sql::query(
        "SELECT id, kind, source, spec::text AS spec FROM gateway_binding_defs \
         WHERE spec ->> 'secret_id' = $1",
    )
    .bind(secret_id.to_string())
    .fetch_all(&mut *c)
    .await?;
    for r in &rows {
        let source: String = r.try_get("source")?;
        if stored_kind(r)? != BindingKind::Http || source != "catalog" {
            continue;
        }
        let mut spec: Value = json_column(r, "spec")?;
        if spec.get("origin").and_then(Value::as_str) == Some(origin.as_str()) {
            return Ok(());
        }
        spec["origin"] = Value::String(origin.clone());
        let id: Uuid = r.try_get("id")?;
        sql::query(
            "UPDATE gateway_binding_defs SET spec = $2::jsonb, source = 'manual', updated_at = now() \
             WHERE id = $1",
        )
        .bind(id)
        .bind(json_param(&spec)?)
        .execute(&mut *c)
        .await?;
        let updated = kind::BINDING_UPDATED;
        return record(c, updated, org, id, BindingKind::Http, Some(secret_id)).await;
    }
    Ok(())
}

#[utoipa::path(
    get,
    path = "/v1/gateway-bindings",
    operation_id = "list_gateway_bindings",
    tag = "gateway",
    summary = "List the org's gateway bindings",
    params(CursorParams),
    responses(
        (status = 200, description = "A page of bindings", body = GatewayBindingList),
        ListErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn list(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiQuery(params): ApiQuery<CursorParams>,
) -> Result<Json<GatewayBindingList>, ApiError> {
    let after = params.after()?;
    let (items, next) = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let mut rows = sql::query(concat!(
                    "SELECT ",
                    columns!(),
                    " FROM gateway_binding_defs WHERE ($1::uuid IS NULL OR id > $1) ORDER BY id LIMIT $2"
                ))
                .bind(after)
                .bind(LIST_PAGE + 1)
                .fetch_all(c)
                .await?;
                let next = super::cut_page(&mut rows, LIST_PAGE)?;
                let items = rows
                    .iter()
                    .map(from_row)
                    .collect::<Result<Vec<_>, ApiError>>()?;
                Ok::<_, ApiError>((items, next))
            })
        })
        .await?;
    Ok(Json(GatewayBindingList { items, next }))
}

/// Every binding of the org by name, for a caller that answers with one whole list.
pub(crate) async fn list_all(
    state: &AppState,
    org: OrgBinding,
) -> Result<Vec<GatewayBinding>, ApiError> {
    state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let rows = sql::query(concat!(
                    "SELECT ",
                    columns!(),
                    " FROM gateway_binding_defs ORDER BY name"
                ))
                .fetch_all(c)
                .await?;
                rows.iter().map(from_row).collect::<Result<Vec<_>, _>>()
            })
        })
        .await
}

/// A name or a secret already bound in that kind is a `409`.
#[utoipa::path(
    post,
    path = "/v1/gateway-bindings",
    operation_id = "create_gateway_binding",
    tag = "gateway",
    summary = "Create a gateway binding",
    request_body = NewGatewayBinding,
    responses(
        (status = 201, description = "Created", body = GatewayBinding),
        CreateErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn create(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiJson(input): ApiJson<NewGatewayBinding>,
) -> Result<Response, ApiError> {
    spec::name(&input.name)?;
    refuse_mcp(input.kind)?;
    let checked = spec::parse(input.kind, input.spec)?;
    writer(&org)?;
    let binding = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                require_secrets(c, input.kind, &checked).await?;
                let count: i64 = sql::query_scalar(
                    "SELECT count(*) FROM gateway_binding_defs WHERE source = 'manual'",
                )
                .fetch_one(&mut *c)
                .await?;
                if count >= MAX_BINDINGS {
                    return Err(ApiError::conflict(format!(
                        "an org has at most {MAX_BINDINGS} bindings made by hand"
                    )));
                }
                let row = sql::query(concat!(
                    "INSERT INTO gateway_binding_defs (org_id, kind, name, spec, created_by) \
                     VALUES ($1, $2, $3, $4::jsonb, $5) RETURNING ",
                    columns!()
                ))
                .bind(org.org_id)
                .bind(input.kind.as_str())
                .bind(input.name)
                .bind(json_param(&checked.json)?)
                .bind(org.user)
                .fetch_one(&mut *c)
                .await?;
                let binding = from_row(&row)?;
                let secret = Some(checked.secret_id);
                record(
                    c,
                    kind::BINDING_CREATED,
                    org,
                    binding.id,
                    input.kind,
                    secret,
                )
                .await?;
                Ok(binding)
            })
        })
        .await?;
    Ok((StatusCode::CREATED, Json(binding)).into_response())
}

/// Replaces the name and spec; the kind stays. A person's edit makes any binding theirs, a
/// catalog or first-use one included.
#[utoipa::path(
    put,
    path = "/v1/gateway-bindings/{binding_id}",
    operation_id = "replace_gateway_binding",
    tag = "gateway",
    summary = "Replace a gateway binding",
    params(("binding_id" = Uuid, Path, description = "Binding id")),
    request_body = GatewayBindingUpdate,
    responses(
        (status = 200, description = "OK", body = GatewayBinding),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn replace(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(binding_id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<GatewayBindingUpdate>,
) -> Result<Json<GatewayBinding>, ApiError> {
    spec::name(&input.name)?;
    writer(&org)?;
    let binding = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let current =
                    sql::query("SELECT kind FROM gateway_binding_defs WHERE id = $1 FOR UPDATE")
                        .bind(binding_id)
                        .fetch_optional(&mut *c)
                        .await?
                        .ok_or_else(ApiError::not_found)?;
                let kind = stored_kind(&current)?;
                refuse_mcp(kind)?;
                let checked = spec::parse(kind, input.spec)?;
                require_secrets(c, kind, &checked).await?;
                let row = sql::query(concat!(
                    "UPDATE gateway_binding_defs SET name = $2, spec = $3::jsonb, \
                     source = 'manual', pinned_by = NULL, updated_at = now() \
                     WHERE id = $1 RETURNING ",
                    columns!()
                ))
                .bind(binding_id)
                .bind(input.name)
                .bind(json_param(&checked.json)?)
                .fetch_one(&mut *c)
                .await?;
                let secret = Some(checked.secret_id);
                record(c, kind::BINDING_UPDATED, org, binding_id, kind, secret).await?;
                from_row(&row)
            })
        })
        .await?;
    Ok(Json(binding))
}

/// The row is kept in `deleted_rows` until the purge.
#[utoipa::path(
    delete,
    path = "/v1/gateway-bindings/{binding_id}",
    operation_id = "delete_gateway_binding",
    tag = "gateway",
    summary = "Delete a gateway binding",
    params(("binding_id" = Uuid, Path, description = "Binding id")),
    responses(
        (status = 204, description = "Deleted"),
        DeleteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn delete(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(binding_id): ApiPath<Uuid>,
) -> Result<StatusCode, ApiError> {
    writer(&org)?;
    state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let row = sql::query(
                    "DELETE FROM gateway_binding_defs WHERE id = $1 \
                     RETURNING kind, spec ->> 'secret_id' AS secret_id",
                )
                .bind(binding_id)
                .fetch_optional(&mut *c)
                .await?
                .ok_or_else(ApiError::not_found)?;
                let kind = stored_kind(&row)?;
                let secret = row
                    .try_get::<Option<String>, _>("secret_id")?
                    .and_then(|s| spec::uuid_text(&s));
                record(c, kind::BINDING_DELETED, org, binding_id, kind, secret).await?;
                Ok::<_, ApiError>(StatusCode::NO_CONTENT)
            })
        })
        .await
}

/// What the shared gateway reads: its bindings document, as JSON. Each row's spec was validated
/// when written; an `mcp` row's name is the upstream's name.
#[derive(Debug, Serialize, ToSchema)]
pub struct OrgBindingsDocument {
    pub org_id: Uuid,
    #[schema(value_type = Vec<std::collections::HashMap<String, Value>>)]
    pub binding: Vec<Value>,
    #[schema(value_type = Vec<std::collections::HashMap<String, Value>>)]
    pub git_binding: Vec<Value>,
    #[schema(value_type = Vec<std::collections::HashMap<String, Value>>)]
    pub aws_binding: Vec<Value>,
    /// Absent when there is none: a gateway older than Google Cloud bindings refuses the field.
    #[schema(value_type = Vec<std::collections::HashMap<String, Value>>)]
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub gcp_binding: Vec<Value>,
    /// Absent when there is none, for the same reason.
    #[schema(value_type = Vec<std::collections::HashMap<String, Value>>)]
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ssh_binding: Vec<Value>,
    /// Absent when there is none, for the same reason.
    #[schema(value_type = Vec<std::collections::HashMap<String, Value>>)]
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub pg: Vec<Value>,
    #[schema(value_type = Vec<std::collections::HashMap<String, Value>>)]
    pub mcp_upstream: Vec<Value>,
    /// The `after` of the next page; absent on the last one, and without `paged`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next: Option<Uuid>,
}

/// How a gateway asks for the document. One older than pages asks for neither, does not know `next`, and gets the
/// first page as the whole document.
#[derive(Debug, Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct DocumentParams {
    /// Answer `next` when more bindings follow.
    #[serde(default)]
    paged: bool,
    /// The `next` of the previous page.
    after: Option<Uuid>,
}

#[utoipa::path(
    get,
    path = "/internal/v1/gateway/org-bindings",
    operation_id = "get_org_bindings_document",
    tag = "internal",
    summary = "The org's bindings as the gateway's document (gateway only)",
    params(
        DocumentParams,
        ("X-Locksmith-Org" = Uuid, Header, description = "The org whose bindings to read"),
    ),
    responses(
        (status = 200, description = "OK", body = OrgBindingsDocument),
        InternalReadErrors,
    ),
    security(("service_token" = []))
)]
pub async fn document(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
    ApiQuery(params): ApiQuery<DocumentParams>,
) -> Result<Json<OrgBindingsDocument>, ApiError> {
    let org_id = org.org_id;
    let doc = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                // On the first page only.
                let mcp_upstream = match params.after {
                    None => super::mcp_servers::upstreams(&mut *c).await?,
                    Some(_) => Vec::new(),
                };
                // A first-use pin of a production secret is never served, wherever it came from
                // (made before beta.6, or before the environment was tagged production).
                let mut rows = sql::query(
                    "SELECT b.id, b.kind, b.name, b.source, b.spec::text AS spec, \
                       (SELECT max(v.version) FROM secret_versions v WHERE v.org_id = b.org_id \
                          AND v.secret_id = (b.spec ->> 'secret_id')::uuid) AS newest, \
                       CASE WHEN b.kind = 'gcp' OR b.spec ->> 'sign_in' = 'role' THEN (SELECT s.public_id FROM secrets s \
                         WHERE s.org_id = b.org_id AND s.id = (b.spec ->> 'secret_id')::uuid) END AS role_id, \
                       (SELECT o.public_id FROM orgs o WHERE o.id = b.org_id) AS workspace \
                     FROM gateway_binding_defs b \
                     WHERE b.kind <> 'mcp' AND NOT (b.source = 'first_use' AND EXISTS ( \
                       SELECT 1 FROM secrets s \
                       JOIN environments e ON e.org_id = s.org_id AND e.id = s.environment_id \
                       WHERE s.org_id = b.org_id AND s.id::text = b.spec ->> 'secret_id' \
                         AND e.production)) \
                       AND ($1::uuid IS NULL OR b.id > $1) \
                     ORDER BY b.id LIMIT $2",
                )
                .bind(params.after)
                .bind(DOCUMENT_PAGE + 1)
                .fetch_all(&mut *c)
                .await?;
                let more = super::cap(&mut rows, DOCUMENT_PAGE);
                let next = match rows.last() {
                    Some(last) if more && params.paged => Some(last.try_get("id")?),
                    _ => None,
                };
                let mut doc = OrgBindingsDocument {
                    org_id,
                    binding: Vec::new(),
                    git_binding: Vec::new(),
                    aws_binding: Vec::new(),
                    gcp_binding: Vec::new(),
                    ssh_binding: Vec::new(),
                    pg: Vec::new(),
                    mcp_upstream,
                    next,
                };
                for r in &rows {
                    let mut spec: Value = json_column(r, "spec")?;
                    let kind = stored_kind(r)?;
                    // Git, AWS, SSH and database requests name no version, so the document does: a new value reaches agents
                    // without anyone editing the binding. A version in the spec was set on purpose and stays.
                    if let (
                        BindingKind::Git | BindingKind::Aws | BindingKind::Ssh | BindingKind::Pg,
                        Some(newest),
                        Some(fields),
                    ) = (
                        kind,
                        r.try_get::<Option<i32>, _>("newest")?,
                        spec.as_object_mut(),
                    ) {
                        fields.entry("version").or_insert(newest.into());
                    }
                    // A cloud role signs in with its own id, so knowing another role's ARN or provider is not enough to
                    // use it. The gateway refuses a document with a role that has none, so once the cloud role is
                    // deleted its binding is left out.
                    if kind == BindingKind::Gcp || spec["sign_in"] == "role" {
                        let id: Option<String> = r.try_get("role_id")?;
                        let (Some(id), Some(fields)) = (id, spec.as_object_mut()) else {
                            continue;
                        };
                        if kind == BindingKind::Gcp {
                            let workspace: String = r.try_get("workspace")?;
                            fields.insert("workspace".to_owned(), workspace.into());
                            fields.insert("subject".to_owned(), id.into());
                        } else {
                            fields.insert("external_id".to_owned(), id.into());
                        }
                    }
                    match kind {
                        BindingKind::Http => {
                            // A first-use pin is not a binding someone saved: the gateway keeps
                            // it off a self-hosted install's internal hosts.
                            let source: String = r.try_get("source")?;
                            if let (true, Some(fields)) =
                                (source == "first_use", spec.as_object_mut())
                            {
                                fields.insert("first_use".to_owned(), Value::Bool(true));
                            }
                            doc.binding.push(spec);
                        }
                        BindingKind::Git => doc.git_binding.push(spec),
                        BindingKind::Aws => doc.aws_binding.push(spec),
                        BindingKind::Gcp => doc.gcp_binding.push(spec),
                        BindingKind::Ssh => doc.ssh_binding.push(spec),
                        BindingKind::Pg => {
                            if let Some(fields) = spec.as_object_mut() {
                                fields.insert("name".to_owned(), r.try_get::<String, _>("name")?.into());
                            }
                            doc.pg.push(spec);
                        }
                        // Moved to `mcp_servers` (migration 0074); none is left.
                        BindingKind::Mcp => {}
                    }
                }
                Ok::<_, ApiError>(doc)
            })
        })
        .await?;
    Ok(Json(doc))
}

/// The shared gateway asks to pin a secret with no binding to the origin an agent relayed it to
/// (GW-2).
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PinRequest {
    pub agent_id: String,
    pub secret_id: String,
    /// `https://host[:port]`, no path.
    pub origin: String,
    pub header: String,
    /// Holds `{secret}` exactly once.
    pub template: String,
}

/// The secret's relay binding after the pin, as the gateway's document names its fields.
#[derive(Debug, Serialize, ToSchema)]
pub struct PinnedBinding {
    pub secret_id: String,
    pub origin: String,
    pub header: String,
    pub template: String,
}

/// The relay binding among a secret's bindings. A secret bound only for another kind is a `409`:
/// the gateway never adds a relay binding next to it.
async fn relay_of(
    c: &mut PgConnection,
    secret_id: Uuid,
) -> Result<Option<PinnedBinding>, ApiError> {
    let rows = sql::query(
        "SELECT kind, spec::text AS spec FROM gateway_binding_defs \
         WHERE spec ->> 'secret_id' = $1",
    )
    .bind(secret_id.to_string())
    .fetch_all(c)
    .await?;
    if rows.is_empty() {
        return Ok(None);
    }
    for r in &rows {
        if stored_kind(r)? == BindingKind::Http {
            let s: HttpSpec = json_column(r, "spec")?;
            return Ok(Some(PinnedBinding {
                secret_id: s.secret_id,
                origin: s.origin,
                header: s.header,
                template: s.template,
            }));
        }
    }
    Err(ApiError::conflict(
        "the secret is bound for another kind, or the name is taken",
    ))
}

/// A binding name from a host: its lowercase letters and digits, other runs as one hyphen, at
/// most 24 characters, then six characters of the random tail of the secret's id.
fn pin_name(host: &str, secret_id: Uuid) -> String {
    let mut slug = String::new();
    for ch in host.chars() {
        if ch.is_ascii_lowercase() || ch.is_ascii_digit() {
            slug.push(ch);
        } else if !slug.is_empty() && !slug.ends_with('-') {
            slug.push('-');
        }
    }
    let slug: String = slug.trim_end_matches('-').chars().take(24).collect();
    let slug = if slug.is_empty() { "host" } else { &slug };
    format!("{slug}-{}", name_suffixes(secret_id)[0])
}

/// Six hex characters of a secret's id to end a binding's name with, best first. A UUIDv7 starts
/// with its timestamp, so secrets saved in the same moment share their first characters: the
/// random tail comes first, then other runs of the id, so two secrets never fight for one name.
fn name_suffixes(secret_id: Uuid) -> [String; 3] {
    let hex = secret_id.simple().to_string();
    [
        hex[26..32].to_owned(),
        hex[20..26].to_owned(),
        hex[14..20].to_owned(),
    ]
}

/// Whether the secret has a binding of any kind now.
async fn is_bound(c: &mut PgConnection, secret_id: Uuid) -> Result<bool, ApiError> {
    let found: Option<i32> = sql::query_scalar(
        "SELECT 1 FROM gateway_binding_defs WHERE spec ->> 'secret_id' = $1 LIMIT 1",
    )
    .bind(secret_id.to_string())
    .fetch_optional(c)
    .await?;
    Ok(found.is_some())
}

/// Whether the secret has a relay (http) binding someone saved or the catalog made, not a
/// first-use pin: the one binding `relay_of` may hand back for a production secret.
async fn has_saved_binding(c: &mut PgConnection, secret_id: Uuid) -> Result<bool, ApiError> {
    let found: Option<i32> = sql::query_scalar(
        "SELECT 1 FROM gateway_binding_defs \
         WHERE spec ->> 'secret_id' = $1 AND kind = 'http' AND source <> 'first_use' LIMIT 1",
    )
    .bind(secret_id.to_string())
    .fetch_optional(c)
    .await?;
    Ok(found.is_some())
}

/// Remove the first-use pins of production secrets (self-host trial 5, High 2): of the newly
/// tagged `environment`, or of every production environment with `None`. Each removal is a
/// `binding.deleted` ledger event by `actor`. The secret then answers `binding_required` until an
/// owner or admin binds it. Answers how many were removed.
pub(crate) async fn drop_production_first_use_pins(
    c: &mut PgConnection,
    actor: ls_audit::Actor,
    org_id: Uuid,
    environment: Option<Uuid>,
) -> Result<usize, ApiError> {
    let rows = sql::query(
        "DELETE FROM gateway_binding_defs b USING secrets s, environments e \
         WHERE b.source = 'first_use' \
           AND s.org_id = b.org_id AND s.id::text = b.spec ->> 'secret_id' \
           AND e.org_id = s.org_id AND e.id = s.environment_id AND e.production \
           AND ($1::uuid IS NULL OR e.id = $1) \
         RETURNING b.id, b.kind, s.id AS secret_id",
    )
    .bind(environment)
    .fetch_all(&mut *c)
    .await?;
    for r in &rows {
        let binding_id: Uuid = r.try_get("id")?;
        let secret_id: Uuid = r.try_get("secret_id")?;
        let event = audit::binding_changed(
            kind::BINDING_DELETED,
            actor,
            org_id,
            binding_id,
            kind_text(stored_kind(r)?)?,
            Some(secret_id),
        );
        audit::append(c, org_id, &event).await?;
    }
    Ok(rows.len())
}

/// Whether the secret is in an environment tagged production.
async fn in_production(c: &mut PgConnection, secret_id: Uuid) -> Result<bool, ApiError> {
    let production: Option<bool> = sql::query_scalar(
        "SELECT e.production FROM secrets s \
         JOIN environments e ON e.org_id = s.org_id AND e.id = s.environment_id \
         WHERE s.id = $1",
    )
    .bind(secret_id)
    .fetch_optional(c)
    .await?;
    Ok(production.unwrap_or(false))
}

/// Pins a secret with no binding to the origin an agent relayed it to, and returns the secret's
/// relay binding either way. Create-only: a secret with any binding keeps it (a relay binding is
/// returned as it is; another kind is a `409`), so the gateway can never widen one. Concurrent
/// pins from several gateway instances end with one row: the per-kind unique index decides.
#[utoipa::path(
    post,
    path = "/internal/v1/gateway/org-bindings/pin",
    operation_id = "pin_org_binding",
    tag = "internal",
    summary = "Pin a secret to the first origin an agent relayed it to (gateway only)",
    params(
        ("X-Locksmith-Org" = Uuid, Header, description = "The agent's org (the token's `org`)"),
    ),
    request_body = PinRequest,
    responses(
        (status = 200, description = "The secret's relay binding", body = PinnedBinding),
        InternalWriteErrors,
    ),
    security(("service_token" = []))
)]
pub async fn pin(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
    ApiJson(input): ApiJson<PinRequest>,
) -> Result<Json<PinnedBinding>, ApiError> {
    let agent_id = spec::uuid_text(&input.agent_id)
        .ok_or_else(|| ApiError::validation("`agent_id` must be a UUID"))?;
    let relay = HttpSpec::header(input.secret_id, input.origin, input.header, input.template)
        .checked("")?;
    let host = spec::origin("origin", &relay.origin)?;
    let secret_id =
        spec::uuid_text(&relay.secret_id).ok_or_else(|| ApiError::bare(Kind::Internal))?;
    let org_id = org.org_id;
    // Security watch: a decoy is never bound anywhere, so a tripped decoy leaves no first-use pin
    // behind. The trip commits before the refusal.
    let decoy = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                if !crate::security::decoy::is_decoy(c, secret_id).await? {
                    return Ok::<_, sql::Error>(false);
                }
                crate::security::decoy::trip(
                    c,
                    org_id,
                    ls_audit::Actor::Agent(agent_id),
                    secret_id,
                    ls_audit::Code::new("pin"),
                    crate::security::decoy::Touch::FollowUp { same_actor: true },
                )
                .await?;
                Ok(true)
            })
        })
        .await?;
    if decoy {
        tracing::warn!(secret_id = %secret_id, "decoy pin refused");
        // `409`, which the gateway answers as a plain refusal, like any secret it cannot bind.
        return Err(ApiError::conflict("this secret cannot be bound"));
    }
    let pinned = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                require_secret(c, secret_id, "secret_id").await?;
                let agent: Option<i32> = sql::query_scalar("SELECT 1 FROM agents WHERE id = $1")
                    .bind(agent_id)
                    .fetch_optional(&mut *c)
                    .await?;
                if agent.is_none() {
                    return Err(ApiError::validation(
                        "`agent_id` is not an agent of this org",
                    ));
                }
                // A server's credential is never pinned anywhere, and a cloud role has nothing to send.
                refuse_server_secrets(c, &[secret_id]).await?;
                let cloud_role: Option<i32> = sql::query_scalar(
                    "SELECT 1 FROM secrets WHERE id = $1 AND kind = 'cloud_role'",
                )
                .bind(secret_id)
                .fetch_optional(&mut *c)
                .await?;
                if cloud_role.is_some() {
                    return Err(ApiError::conflict("this secret cannot be bound"));
                }
                // A production secret goes only where an owner or admin bound it: an agent's
                // first call never decides where a production key may be sent, and an older
                // first-use pin of it is not handed back either.
                if in_production(c, secret_id).await? && !has_saved_binding(c, secret_id).await? {
                    return Err(ApiError::new(
                        Kind::PolicyDenied,
                        "a production secret is never bound on first use; an owner or admin binds \
                         it to its service on the Bindings page",
                    ));
                }
                // A secret that has any binding keeps it.
                if let Some(existing) = relay_of(c, secret_id).await? {
                    return Ok(existing);
                }
                let mut made: Option<Uuid> = None;
                for suffix in name_suffixes(secret_id) {
                    let name = pin_name(&host, secret_id);
                    let name = format!("{}{suffix}", &name[..name.len() - suffix.len()]);
                    made = sql::query_scalar(
                        "INSERT INTO gateway_binding_defs \
                         (org_id, kind, name, spec, source, pinned_by) \
                         VALUES ($1, 'http', $2, $3::jsonb, 'first_use', $4) \
                         ON CONFLICT DO NOTHING RETURNING id",
                    )
                    .bind(org_id)
                    .bind(name)
                    .bind(json_param(&relay)?)
                    .bind(agent_id)
                    .fetch_optional(&mut *c)
                    .await?;
                    if made.is_some() || is_bound(c, secret_id).await? {
                        break;
                    }
                }
                let pinned = relay_of(c, secret_id).await?.ok_or_else(|| {
                    ApiError::conflict("the secret is bound for another kind, or the name is taken")
                })?;
                if let Some(binding_id) = made {
                    let host = Text::parse(&host).map_err(|_| ApiError::bare(Kind::Internal))?;
                    let event = audit::binding_pinned(
                        agent_id,
                        org_id,
                        binding_id,
                        kind_text(BindingKind::Http)?,
                        secret_id,
                        host,
                    );
                    audit::append(c, org_id, &event).await?;
                }
                Ok(pinned)
            })
        })
        .await?;
    Ok(Json(pinned))
}

#[cfg(test)]
mod tests {
    use super::{name_suffixes, pin_name};
    use uuid::Uuid;

    #[test]
    fn a_pin_is_named_after_its_host_and_secret() {
        let id = Uuid::parse_str("0199abcd-0000-7000-8000-00000012ab34").unwrap();
        assert_eq!(pin_name("api.example.com", id), "api-example-com-12ab34");
        assert_eq!(
            pin_name("a-very-long-subdomain.of.some.example.org", id),
            "a-very-long-subdomain-of-12ab34"
        );
        assert_eq!(pin_name("[::1]", id), "1-12ab34");
        assert_eq!(pin_name("...", id), "host-12ab34");
    }

    #[test]
    fn secrets_saved_in_the_same_moment_get_different_names() {
        // Two UUIDv7 ids of the same millisecond share their first twelve characters.
        let a = Uuid::parse_str("019b0f2a-1c3d-7aaa-8bbb-000000000001").unwrap();
        let b = Uuid::parse_str("019b0f2a-1c3d-7ccc-8ddd-000000000002").unwrap();
        assert_ne!(pin_name("api.stripe.com", a), pin_name("api.stripe.com", b));
        assert_ne!(name_suffixes(a)[0], name_suffixes(b)[0]);
        for s in name_suffixes(a) {
            assert_eq!(s.len(), 6);
        }
    }
}
