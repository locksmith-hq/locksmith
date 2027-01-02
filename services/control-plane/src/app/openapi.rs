//! The OpenAPI document: its metadata, its security schemes and the public ids in it.

use utoipa::openapi::security::{ApiKey, ApiKeyValue, Http, HttpAuthScheme, SecurityScheme};
use utoipa::{Modify, OpenApi};

use super::api_router;

/// Document-level OpenAPI metadata; paths and schemas are collected from the routes.
#[derive(OpenApi)]
#[openapi(
    info(
        title = "Locksmith control-plane API",
        description = "Orgs, projects, environments, secret metadata, write-only secret versions, agents and their grants. A secret value can be written to a new version; no endpoint ever returns a value. An agent's enrollment secret is returned once, when it is created or rotated.",
        license(name = "see repository"),
    ),
    // The shared error sets in `api::responses` reference `Problem` by `$ref`.
    components(schemas(crate::problem::Problem)),
    modifiers(&DevOrgSecurity),
    tags(
        (name = "health", description = "Liveness and readiness"),
        (name = "auth", description = "Sign-in and sign-out markers for the audit ledger; human bearer token only"),
        (name = "me", description = "The signed-in user's own profile: display name, picture and how they signed in; email is read-only; human bearer token only"),
        (name = "orgs"), (name = "plans", description = "What the bound workspace's plan includes. A plan never gates reading, writing, unlocking or exporting a secret"), (name = "policies", description = "Built-in policies the workspace enforces (on by default) and production access on projects"), (name = "grants", description = "Keys and environments given to people and groups, and restricted secrets (PK-1 to PK-7)"), (name = "projects"), (name = "environments"), (name = "secrets"),
        (name = "announcements", description = "Notes from whoever runs this Locksmith to its users, by plan; human bearer token only"),
        (name = "notifications", description = "The caller's inbox, and the org's notification rules and channels (owners and admins)"),
        (name = "agents", description = "Agent identities, their relay grants, agent tokens and the token-signing JWKS"),
        (name = "service-accounts", description = "Service accounts: the identities of CI jobs, servers and Terraform"),
        (name = "workload-identities", description = "Workload identity trust policies and the exchange of an external OIDC token for an agent token"),
        (name = "diagnostics", description = "The install's own recent logs, searched and exported by its owners and admins (diagnostics.export); self-hosted installs only"),
        (name = "internal", description = "Service-to-service routes for the gateway; service token only, never exposed to users or agents"),
    )
)]
pub(super) struct ApiDoc;

/// Registers the security schemes: `bearer` (a person's access token, what every client and SDK
/// sends), the dev-only org binding header, and the gateway's service token for `/internal`.
struct DevOrgSecurity;

impl Modify for DevOrgSecurity {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        let components = openapi.components.get_or_insert_with(Default::default);
        components.add_security_scheme(
            "bearer",
            SecurityScheme::Http(
                Http::builder()
                    .scheme(HttpAuthScheme::Bearer)
                    .bearer_format("JWT")
                    .description(Some(
                        "A person's access token from the install's OIDC issuer. A person acts in the org named by the optional X-Locksmith-Org header (its public id, org_...) when they are a member of it, else in the one they last opened or another they are a member of; one who is in none gets 409 no-workspace.",
                    ))
                    .build(),
            ),
        );
        components.add_security_scheme(
            "dev_org",
            SecurityScheme::ApiKey(ApiKey::Header(ApiKeyValue::with_description(
                crate::auth::DEV_ORG_HEADER,
                "Dev-only org binding, honoured only with LOCKSMITH_DEV_AUTH=1.",
            ))),
        );
        components.add_security_scheme(
            "service_account",
            SecurityScheme::Http(
                Http::builder()
                    .scheme(HttpAuthScheme::Bearer)
                    .bearer_format("JWT")
                    .description(Some(
                        "A service account token from POST /v1/service-account-tokens: a CI job or a server, for 15 minutes.",
                    ))
                    .build(),
            ),
        );
        components.add_security_scheme(
            "service_token",
            SecurityScheme::Http(
                Http::builder()
                    .scheme(HttpAuthScheme::Bearer)
                    .description(Some(
                        "Gateway service token (LOCKSMITH_GATEWAY_SERVICE_TOKEN); the org is named in the X-Locksmith-Org header.",
                    ))
                    .build(),
            ),
        );
    }
}

/// The OpenAPI 3.1 document for the whole service, built from the router definitions.
pub fn openapi() -> serde_json::Value {
    public_ids_in_spec(&api_router().split_for_parts().1)
}

/// The handlers declare uuids, but a client of a `/v1` route sends and gets public ids
/// ([`crate::public_id_layer`]): drop `format: uuid` from everything a non-internal path reaches. Schemas only
/// `/internal` routes use keep it.
pub(super) fn public_ids_in_spec(api: &utoipa::openapi::OpenApi) -> serde_json::Value {
    use serde_json::Value;
    fn refs(v: &Value, out: &mut Vec<String>) {
        match v {
            Value::Object(m) => {
                if let Some(Value::String(r)) = m.get("$ref")
                    && let Some(name) = r.strip_prefix("#/components/schemas/")
                {
                    out.push(name.to_owned());
                }
                m.values().for_each(|x| refs(x, out));
            }
            Value::Array(a) => a.iter().for_each(|x| refs(x, out)),
            _ => {}
        }
    }
    fn strip(v: &mut Value) {
        match v {
            Value::Object(m) => {
                if m.get("format").and_then(Value::as_str) == Some("uuid") {
                    m.remove("format");
                }
                m.values_mut().for_each(strip);
            }
            Value::Array(a) => a.iter_mut().for_each(strip),
            _ => {}
        }
    }
    let mut doc = serde_json::to_value(api).unwrap_or(Value::Null);
    let mut todo = Vec::new();
    if let Some(Value::Object(paths)) = doc.get_mut("paths") {
        for (path, item) in paths.iter_mut() {
            if !path.starts_with("/internal") {
                refs(item, &mut todo);
                strip(item);
            }
        }
    }
    let mut seen = std::collections::BTreeSet::new();
    while let Some(name) = todo.pop() {
        if !seen.insert(name.clone()) {
            continue;
        }
        if let Some(schema) = doc.pointer_mut(&format!("/components/schemas/{name}")) {
            refs(schema, &mut todo);
            strip(schema);
        }
    }
    doc
}
