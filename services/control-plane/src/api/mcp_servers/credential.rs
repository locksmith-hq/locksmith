//! What a server signs in with: the secret it names and who may use it.

use super::*;

/// How the gateway signs in to a server.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ServerCredential {
    pub auth: ServerAuth,
    /// Required for `oauth`: the caller's finished sign-in to this address (`POST /v1/mcp-servers/oauth-flows`). It
    /// becomes their own account there.
    #[serde(default)]
    pub flow_id: Option<Uuid>,
    /// Required for `secret_header`; a secret that no gateway binding and no other server uses.
    pub secret_id: Option<Uuid>,
    /// Leave out to always use the secret's newest version.
    pub secret_version: Option<i32>,
    /// Defaults to the catalog entry's, or `Authorization`.
    pub header: Option<String>,
    /// Defaults to the catalog entry's, or `Bearer {secret}`.
    pub template: Option<String>,
}

/// A credential, checked, with the catalog's defaults filled in.
pub(super) struct Credential {
    pub(super) auth: ServerAuth,
    pub(super) flow_id: Option<Uuid>,
    pub(super) secret_id: Option<Uuid>,
    pub(super) secret_version: Option<i32>,
    pub(super) header: Option<String>,
    pub(super) template: Option<String>,
}

pub(super) fn credential(
    input: ServerCredential,
    entry: Option<&mcp_catalog::Entry>,
) -> Result<Credential, ApiError> {
    if (input.auth == ServerAuth::Oauth) != input.flow_id.is_some() {
        return Err(ApiError::validation(
            "`credential.flow_id` is required for `auth: oauth`, and only then",
        ));
    }
    match input.auth {
        ServerAuth::None | ServerAuth::Oauth => {
            if input.secret_id.is_some()
                || input.header.is_some()
                || input.template.is_some()
                || input.secret_version.is_some()
            {
                return Err(ApiError::validation(
                    "`credential` with `auth: none` or `auth: oauth` takes no secret, header or template",
                ));
            }
            Ok(Credential {
                auth: input.auth,
                flow_id: input.flow_id,
                secret_id: None,
                secret_version: None,
                header: None,
                template: None,
            })
        }
        ServerAuth::SecretHeader => {
            let secret_id = input.secret_id.ok_or_else(|| {
                ApiError::validation("`credential.secret_id` is required for `secret_header`")
            })?;
            let header = input
                .header
                .or_else(|| entry.and_then(|e| e.header.map(str::to_owned)))
                .unwrap_or_else(|| "Authorization".to_owned());
            let template = input
                .template
                .or_else(|| entry.and_then(|e| e.template.map(str::to_owned)))
                .unwrap_or_else(|| "Bearer {secret}".to_owned());
            spec::header("credential.header", &header)?;
            spec::template("credential.template", &template)?;
            if input.secret_version.is_some_and(|v| v < 1) {
                return Err(ApiError::validation(
                    "`credential.secret_version` must be at least 1",
                ));
            }
            Ok(Credential {
                auth: ServerAuth::SecretHeader,
                flow_id: None,
                secret_id: Some(secret_id),
                secret_version: input.secret_version,
                header: Some(header),
                template: Some(template),
            })
        }
    }
}

/// One purpose per secret: a server's secret is the org's, and no gateway binding and no other server uses it.
pub(super) async fn require_free_secret(
    c: &mut PgConnection,
    secret_id: Uuid,
    server_id: Option<Uuid>,
) -> Result<(), ApiError> {
    let found: Option<i32> = sql::query_scalar("SELECT 1 FROM secrets WHERE id = $1")
        .bind(secret_id)
        .fetch_optional(&mut *c)
        .await?;
    if found.is_none() {
        return Err(ApiError::validation(
            "`credential.secret_id` is not a secret of this org",
        ));
    }
    // Any binding whose spec names the secret: its main secret, or one it combines (a username or client id kept
    // as a secret). A uuid's text is unique, and the spec keeps it in lowercase, as `Uuid` prints it.
    let bound: Option<i32> = sql::query_scalar(
        "SELECT 1 FROM gateway_binding_defs WHERE strpos(lower(spec::text), $1) > 0 LIMIT 1",
    )
    .bind(secret_id.to_string())
    .fetch_optional(&mut *c)
    .await?;
    if bound.is_some() {
        return Err(ApiError::conflict(
            "the secret has a gateway binding: a server's secret is used for nothing else",
        ));
    }
    let other: Option<i32> = sql::query_scalar(
        "SELECT 1 FROM mcp_servers WHERE secret_id = $1 AND id IS DISTINCT FROM $2",
    )
    .bind(secret_id)
    .bind(server_id)
    .fetch_optional(&mut *c)
    .await?;
    if other.is_some() {
        return Err(ApiError::conflict(
            "the secret is another server's credential",
        ));
    }
    Ok(())
}

/// Whether a secret is an MCP server's credential: such a secret gets no gateway binding (no relay, no pin).
pub(crate) async fn is_server_secret(
    c: &mut PgConnection,
    secret_id: Uuid,
) -> Result<bool, ApiError> {
    let found: Option<i32> = sql::query_scalar("SELECT 1 FROM mcp_servers WHERE secret_id = $1")
        .bind(secret_id)
        .fetch_optional(c)
        .await?;
    Ok(found.is_some())
}
