//! The systems a secret can be synced to, as the console shows them.

use super::*;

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

pub(crate) fn manifest(provider: &str) -> Result<std::sync::Arc<Manifest>, ApiError> {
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
