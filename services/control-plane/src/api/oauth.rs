//! The agent sign-in for MCP clients (change c1-connect-agent): an OAuth 2.1 authorization
//! server whose access token is the gateway's agent token, so any MCP client signs its agent in
//! to the gateway's `/mcp` with no setup.
//!
//! - Issuer `<console>/v1/oauth` (`LOCKSMITH_CONSOLE_URL`; unset: the routes answer `404`). Its
//!   metadata is served at every place an MCP client looks (RFC 8414 path insertion, OpenID
//!   Connect discovery inserted and appended).
//! - The authorization endpoint is the console's Connect page (`<console>/connect`): the person
//!   signs in, sees the client and approves; the page calls `POST /v1/oauth/authorize` as the
//!   person and follows its redirect.
//! - Registration (RFC 7591) is open and stores nothing: see [`crate::oauth_clients`].
//! - Tokens: authorization code with PKCE S256 and refresh, for public clients; and client
//!   credentials for an agent nobody is there to sign in (an agent framework, a job): the client
//!   id is the agent's id (`agt_...`) and the client secret its enrollment secret.
//!
//! The refresh token is the agent's enrollment secret (`lse_...`), replaced when the code is
//! exchanged, so the code's client holds the only copy. It mints 15-minute agent tokens through
//! the same check as `POST /v1/agent-tokens`; deleting the agent (or replacing its secret) ends
//! the connection. Nothing here logs or stores a code, token or secret; a code is kept only as
//! its SHA-256.

use std::collections::HashMap;

use axum::Json;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use ls_audit::Actor;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize, Serializer};
use serde_json::Value;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use url::Url;
use utoipa::ToSchema;
use uuid::Uuid;

use super::agents::{self, GrantMode, no_store};
use super::extract::ApiJson;
use super::oauth_wag;
use crate::agent_token::{JwkSet, MintedToken};
use crate::app::{AgentOAuth, AppState};
use crate::audit;
use crate::auth::OrgBinding;
use crate::caller::{self, Caller};
use crate::db::sql::{self, PgConnection, Row};
use crate::enrollment::{EnrollmentInput, EnrollmentSecret};
use crate::hub_connections;
use crate::oauth_clients::{self as clients, OAuthClient};
use crate::plans::{self, Counted};
use crate::problem::{ApiError, Kind, Problem};
use crate::public_id::Kind as PublicKind;

const MAX_STATE: usize = 1024;
const MAX_SECRET_IDS: usize = 200;
const MAX_REFRESH_TOKEN: usize = 256;

fn configured(state: &AppState) -> Result<&AgentOAuth, ApiError> {
    state.agent_oauth().ok_or_else(ApiError::not_found)
}

/// Authorization server metadata (RFC 8414), with the OpenID Connect discovery fields some
/// clients read. No ID token is ever issued.
#[derive(Debug, Serialize, ToSchema)]
pub struct OAuthMetadata {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub registration_endpoint: String,
    pub jwks_uri: String,
    pub response_types_supported: [&'static str; 1],
    pub response_modes_supported: [&'static str; 1],
    /// `authorization_code`, `refresh_token`, `client_credentials`, and the JWT bearer grant when workload
    /// authorization grants are accepted.
    pub grant_types_supported: Vec<&'static str>,
    /// `urn:ietf:params:oauth:grant-profile:wag` when workload authorization grants are accepted.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub authorization_grant_profiles_supported: Vec<&'static str>,
    pub code_challenge_methods_supported: [&'static str; 1],
    /// `none` for a client that signs a user in; the other two for `client_credentials`.
    pub token_endpoint_auth_methods_supported: [&'static str; 3],
    pub authorization_response_iss_parameter_supported: bool,
    pub subject_types_supported: [&'static str; 1],
    pub id_token_signing_alg_values_supported: [&'static str; 1],
    pub scopes_supported: [&'static str; 1],
}

fn metadata(state: &AppState) -> Result<Response, ApiError> {
    let oauth = configured(state)?;
    let iss = &oauth.issuer;
    let wag = oauth_wag::enabled(state);
    let mut grant_types_supported =
        vec!["authorization_code", "refresh_token", "client_credentials"];
    let mut authorization_grant_profiles_supported = Vec::new();
    if wag {
        grant_types_supported.push(oauth_wag::GRANT_TYPE);
        authorization_grant_profiles_supported.push(oauth_wag::PROFILE);
    }
    let mut response = Json(OAuthMetadata {
        issuer: iss.clone(),
        authorization_endpoint: format!("{}/connect", oauth.console_url),
        token_endpoint: format!("{iss}/token"),
        registration_endpoint: format!("{iss}/register"),
        jwks_uri: format!("{iss}/jwks.json"),
        response_types_supported: ["code"],
        response_modes_supported: ["query"],
        grant_types_supported,
        authorization_grant_profiles_supported,
        code_challenge_methods_supported: ["S256"],
        token_endpoint_auth_methods_supported: [
            "none",
            "client_secret_basic",
            "client_secret_post",
        ],
        authorization_response_iss_parameter_supported: true,
        subject_types_supported: ["public"],
        id_token_signing_alg_values_supported: [crate::agent_token::ALG],
        scopes_supported: ["agent"],
    })
    .into_response();
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=300"),
    );
    Ok(response)
}

/// One handler per place an MCP client looks for the metadata.
macro_rules! metadata_route {
    ($name:ident, $path:literal, $operation:literal) => {
        #[utoipa::path(
            get,
            path = $path,
            operation_id = $operation,
            tag = "oauth",
            summary = "Authorization server metadata of the agent sign-in",
            responses(
                (status = 200, description = "OK", body = OAuthMetadata,
                    headers(("Cache-Control" = String, description = "`public, max-age=300`"))),
                (status = 404, description = "The agent sign-in is not configured", body = Problem, content_type = "application/problem+json"),
            ),
        )]
        pub async fn $name(State(state): State<AppState>) -> Result<Response, ApiError> {
            metadata(&state)
        }
    };
}

metadata_route!(
    metadata_rfc8414_appended,
    "/v1/oauth/.well-known/oauth-authorization-server",
    "get_oauth_metadata"
);
metadata_route!(
    metadata_oidc_appended,
    "/v1/oauth/.well-known/openid-configuration",
    "get_oauth_openid_configuration"
);
metadata_route!(
    metadata_rfc8414_inserted,
    "/.well-known/oauth-authorization-server/v1/oauth",
    "get_oauth_metadata_inserted"
);
metadata_route!(
    metadata_oidc_inserted,
    "/.well-known/openid-configuration/v1/oauth",
    "get_oauth_openid_configuration_inserted"
);

/// An OAuth error object (RFC 6749 section 5.2, RFC 7591 section 3.2.2). Never carries request
/// data.
#[derive(Debug, Serialize, ToSchema)]
pub struct OAuthErrorBody {
    pub error: &'static str,
    pub error_description: &'static str,
}

fn oauth_error(error: &'static str, error_description: &'static str) -> Response {
    let body = OAuthErrorBody {
        error,
        error_description,
    };
    no_store((StatusCode::BAD_REQUEST, Json(body)).into_response())
}

/// `401 invalid_client` (RFC 6749 section 5.2). One answer for every refused credential.
fn invalid_client() -> Response {
    let mut response = oauth_error(
        "invalid_client",
        "the agent id and its enrollment secret are not valid",
    );
    *response.status_mut() = StatusCode::UNAUTHORIZED;
    response
        .headers_mut()
        .insert(header::WWW_AUTHENTICATE, ls_service::auth::BASIC_CHALLENGE);
    response
}

/// RFC 7591 client metadata. Unknown fields are ignored.
#[derive(Debug, Deserialize, ToSchema)]
#[allow(dead_code)] // OpenAPI description only: the handler reads the JSON itself.
pub struct ClientRegistration {
    pub redirect_uris: Vec<String>,
    pub client_name: Option<String>,
    pub client_uri: Option<String>,
    pub software_id: Option<String>,
    pub software_version: Option<String>,
    /// Only `none`: public clients.
    pub token_endpoint_auth_method: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct RegisteredClient {
    pub client_id: String,
    pub client_id_issued_at: i64,
    pub client_name: String,
    pub redirect_uris: Vec<String>,
    pub grant_types: [&'static str; 2],
    pub response_types: [&'static str; 1],
    pub token_endpoint_auth_method: &'static str,
}

/// RFC 7591 dynamic registration. Open: a client id describes the client and grants nothing.
#[utoipa::path(
    post,
    path = "/v1/oauth/register",
    operation_id = "register_oauth_client",
    tag = "oauth",
    summary = "Register an MCP client (RFC 7591); nothing is stored",
    request_body = ClientRegistration,
    responses(
        (status = 201, description = "Registered", body = RegisteredClient),
        (status = 400, description = "Refused", body = OAuthErrorBody),
        (status = 404, description = "The agent sign-in is not configured", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn register(
    State(state): State<AppState>,
    ApiJson(body): ApiJson<Value>,
) -> Result<Response, ApiError> {
    configured(&state)?;
    let (client_id, client) = match clients::register(&body) {
        Ok(made) => made,
        Err(e) => return Ok(oauth_error(e.code, e.description)),
    };
    let registered = RegisteredClient {
        client_id,
        client_id_issued_at: OffsetDateTime::now_utc().unix_timestamp(),
        client_name: client.name,
        redirect_uris: client.redirect_uris,
        grant_types: ["authorization_code", "refresh_token"],
        response_types: ["code"],
        token_endpoint_auth_method: "none",
    };
    Ok(no_store(
        (StatusCode::CREATED, Json(registered)).into_response(),
    ))
}

/// The Connect page's approval, as the signed-in person.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AuthorizeRequest {
    #[schema(max_length = 4096)]
    pub client_id: String,
    #[schema(max_length = 2048)]
    pub redirect_uri: String,
    #[schema(max_length = 128)]
    pub code_challenge: String,
    /// Only `S256`.
    #[serde(default)]
    pub code_challenge_method: Option<String>,
    #[serde(default)]
    #[schema(max_length = 1024)]
    pub state: Option<String>,
    /// Narrows the grants to these secrets (each must be one the person may use). Unset: every
    /// one they may use.
    #[serde(default)]
    pub secret_ids: Option<Vec<String>>,
    /// The person's IANA timezone, from their browser (kept on the agent's profile; an unknown
    /// one is dropped).
    #[serde(default)]
    #[schema(max_length = 64)]
    pub timezone: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ConnectedAgent {
    pub id: Uuid,
    pub name: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AuthorizeResult {
    /// Where to send the person: the client's redirect URI with the code, the state and the
    /// issuer (RFC 9207).
    pub redirect_to: String,
    pub agent: ConnectedAgent,
    /// How many secrets the agent may use.
    pub granted: usize,
}

/// A checked approval.
struct Approval {
    client: OAuthClient,
    client_id: String,
    redirect: Url,
    redirect_uri: String,
    code_challenge: String,
    state: Option<String>,
    /// As sent: public ids (`sec_...`), or uuids.
    secret_ids: Option<Vec<String>>,
    timezone: Option<String>,
}

fn approval(input: AuthorizeRequest) -> Result<Approval, ApiError> {
    let client =
        clients::decode(&input.client_id).ok_or_else(|| ApiError::validation("unknown client"))?;
    if input.redirect_uri.len() > 2048 || !clients::redirect_allowed(&client, &input.redirect_uri) {
        return Err(ApiError::validation(
            "redirect_uri is not registered for this client",
        ));
    }
    let redirect = Url::parse(&input.redirect_uri)
        .map_err(|_| ApiError::validation("redirect_uri is not registered for this client"))?;
    let method = input.code_challenge_method.as_deref().unwrap_or("S256");
    if method != "S256" || !clients::is_challenge(&input.code_challenge) {
        return Err(ApiError::validation("a S256 code_challenge is required"));
    }
    if input.state.as_ref().is_some_and(|s| s.len() > MAX_STATE) {
        return Err(ApiError::validation("state is too long"));
    }
    let secret_ids = match input.secret_ids {
        None => None,
        Some(ids) if ids.len() > MAX_SECRET_IDS => {
            return Err(ApiError::validation("too many secret_ids"));
        }
        Some(ids) => {
            if ids
                .iter()
                .any(|id| !PublicKind::Secret.is(id) && secret_uuid(id).is_none())
            {
                return Err(ApiError::validation("`secret_ids` must be secret ids"));
            }
            Some(ids)
        }
    };
    Ok(Approval {
        client,
        client_id: input.client_id,
        redirect,
        redirect_uri: input.redirect_uri,
        code_challenge: input.code_challenge,
        state: input.state,
        secret_ids,
        timezone: input.timezone.as_deref().and_then(caller::timezone),
    })
}

fn secret_uuid(id: &str) -> Option<Uuid> {
    (id.len() == 36).then(|| Uuid::try_parse(id).ok()).flatten()
}

/// The secrets an approval names, without repeats. `404` when one is not in the workspace.
async fn named_secrets(c: &mut PgConnection, ids: &[String]) -> Result<Vec<Uuid>, ApiError> {
    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        let id = match secret_uuid(id) {
            Some(id) => id,
            None => PublicKind::Secret.resolve(c, id).await?,
        };
        if !out.contains(&id) {
            out.push(id);
        }
    }
    Ok(out)
}

/// The client's name, or "<name> 2", "<name> 3"... when an agent of the workspace already has
/// it (names are unique).
pub(super) async fn free_name(c: &mut PgConnection, base: &str) -> Result<String, ApiError> {
    let mut pattern = String::with_capacity(base.len() + 1);
    for ch in base.chars() {
        if matches!(ch, '\\' | '%' | '_') {
            pattern.push('\\');
        }
        pattern.push(ch);
    }
    pattern.push('%');
    let taken: Vec<String> = sql::query_scalar("SELECT name FROM agents WHERE name LIKE $1")
        .bind(pattern)
        .fetch_all(c)
        .await?;
    if !taken.iter().any(|name| name == base) {
        return Ok(base.to_owned());
    }
    let mut n = 2usize;
    loop {
        let candidate = format!("{base} {n}");
        if !taken.contains(&candidate) {
            return Ok(candidate);
        }
        n += 1;
    }
}

/// The client's redirect URI with the code, the state and the issuer (RFC 9207).
fn redirect_back(mut back: Url, code: &SecretString, state: Option<&str>, issuer: &str) -> String {
    let kept: Vec<(String, String)> = back
        .query_pairs()
        .filter(|(name, _)| !matches!(name.as_ref(), "code" | "state" | "iss"))
        .map(|(name, value)| (name.into_owned(), value.into_owned()))
        .collect();
    {
        let mut query = back.query_pairs_mut();
        query.clear().extend_pairs(kept);
        query.append_pair("code", code.expose_secret());
        if let Some(state) = state {
            query.append_pair("state", state);
        }
        query.append_pair("iss", issuer);
    }
    back.into()
}

/// The Connect page's Allow: makes the client's agent, grants it secrets and returns where to
/// send the person.
#[utoipa::path(
    post,
    path = "/v1/oauth/authorize",
    operation_id = "authorize_oauth_client",
    tag = "oauth",
    summary = "Approve an MCP client: makes its agent and a one-time code",
    request_body = AuthorizeRequest,
    responses(
        (status = 200, description = "Approved", body = AuthorizeResult,
            headers(("Cache-Control" = String, description = "`no-store`"))),
        (status = 400, description = "Invalid request", body = Problem, content_type = "application/problem+json"),
        (status = 401, description = "Missing or invalid org binding", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "An owner or admin blocked the person's agents", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "Not configured, or a secret the person may not use", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "Service unavailable", body = Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn authorize(
    State(state): State<AppState>,
    org: OrgBinding,
    from: Caller,
    ApiJson(input): ApiJson<AuthorizeRequest>,
) -> Result<Response, ApiError> {
    let issuer = configured(&state)?.issuer.clone();
    let a = approval(input)?;
    let org_id = org.org_id;
    let agent_id = Uuid::now_v7();
    let (_, enrollment_hash) = agents::new_enrollment(org_id, agent_id).await?;
    let (code, code_hash) =
        clients::new_code(org_id).ok_or_else(|| ApiError::bare(Kind::Internal))?;
    let access = state.access(org);
    let state_param = a.state.clone();
    let redirect = a.redirect.clone();
    let (name, granted) = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                // A person whose agents are blocked gets no new agent: connecting again must not
                // get around the block.
                if let Some(me) = org.user
                    && let Some(until) = crate::agent_rights::person_agents_blocked(c, me).await?
                {
                    return Err(agents_blocked(until));
                }
                let usable = crate::policy::usable_secrets(c, &access).await?;
                let follows_person = a.secret_ids.is_none();
                let ids = match a.secret_ids {
                    None => usable,
                    Some(ids) => {
                        let ids = named_secrets(c, &ids).await?;
                        if !ids.iter().all(|id| usable.contains(id)) {
                            return Err(ApiError::not_found());
                        }
                        ids
                    }
                };
                plans::room(c, org_id, Counted::Agents).await?;
                let name = free_name(c, &a.client.name).await?;
                sql::query(
                    "INSERT INTO agents (id, org_id, name, description, kind, owner_user_id) \
                     VALUES ($1, $2, $3, $4, $5, $6)",
                )
                .bind(agent_id)
                .bind(org_id)
                .bind(&name)
                .bind(format!("Connected from {} on the console", a.client.name))
                // The person who allowed it owns it; the dev org header has no person, so its agent is an
                // agent identity.
                .bind(if org.user.is_some() { "user" } else { "agent_identity" })
                .bind(org.user)
                .execute(&mut *c)
                .await?;
                agents::new_secret(c, agent_id, &enrollment_hash, None).await?;
                audit::append(c, org_id, &audit::agent_created(org.actor(), agent_id)).await?;
                // A person's agent that follows the person gets its keys from the person's access when it uses
                // them (agent data model v2, DM-3): no copies. One narrowed to some keys, and an agent identity (no
                // person), get grants of their own.
                let own_grants = if follows_person && org.user.is_some() {
                    &[][..]
                } else {
                    &ids[..]
                };
                for secret_id in own_grants {
                    let grant_id: Uuid = sql::query_scalar(
                        "INSERT INTO agent_grants (org_id, agent_id, project_id, environment_id, secret_id, mode, \
                           created_by) \
                         SELECT $1, $2, s.project_id, s.environment_id, s.id, 'relay', $4 FROM secrets s \
                         WHERE s.id = $3 RETURNING id",
                    )
                    .bind(org_id)
                    .bind(agent_id)
                    .bind(secret_id)
                    .bind(org.user)
                    .fetch_one(&mut *c)
                    .await?;
                    let event = audit::grant_created(
                        org.actor(),
                        grant_id,
                        agent_id,
                        *secret_id,
                        GrantMode::Relay.audit_code(),
                        None,
                    );
                    audit::append(c, org_id, &event).await?;
                }
                // The agent is this person's: who connected it, from where, and the client as
                // it registered itself.
                sql::query(
                    "INSERT INTO agent_profiles \
                     (org_id, agent_id, connected_by, connected_at, connect_ip, \
                      connect_user_agent, connect_location, connect_timezone, oauth_client_name, \
                      oauth_client_uri, oauth_software_id, oauth_software_version, \
                      oauth_redirect_uri, follows_person) \
                     VALUES ($1, $2, $3, now(), $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)",
                )
                .bind(org_id)
                .bind(agent_id)
                .bind(org.user)
                .bind(from.ip)
                .bind(from.user_agent)
                .bind(from.location)
                .bind(a.timezone)
                .bind(a.client.name)
                .bind(a.client.uri)
                .bind(a.client.software_id)
                .bind(a.client.software_version)
                .bind(&a.redirect_uri)
                .bind(follows_person)
                .execute(&mut *c)
                .await?;
                sql::query(
                    "INSERT INTO agent_oauth_codes \
                     (org_id, agent_id, code_hash, client_id, redirect_uri, code_challenge, \
                      created_by, expires_at) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, now() + interval '60 seconds')",
                )
                .bind(org_id)
                .bind(agent_id)
                .bind(code_hash)
                .bind(a.client_id)
                .bind(a.redirect_uri)
                .bind(a.code_challenge)
                .bind(org.user)
                .execute(&mut *c)
                .await?;
                Ok::<_, ApiError>((name, ids.len()))
            })
        })
        .await?;
    tracing::info!(agent_id = %agent_id, granted, "MCP client approved");
    let result = AuthorizeResult {
        redirect_to: redirect_back(redirect, &code, state_param.as_deref(), &issuer),
        agent: ConnectedAgent { id: agent_id, name },
        granted,
    };
    Ok(no_store(Json(result).into_response()))
}

/// The Connect page's refusal while an owner or admin has blocked the person's agents.
pub(super) fn agents_blocked(until: Option<OffsetDateTime>) -> ApiError {
    let detail = match until.and_then(|t| t.format(&Rfc3339).ok()) {
        Some(at) => format!(
            "an owner or admin of this workspace blocked your agents until {at}; you can connect a client again after that"
        ),
        None => "an owner or admin of this workspace blocked your agents until they unblock them"
            .to_owned(),
    };
    ApiError::new(Kind::Forbidden, detail)
}

/// The token request, sent as a form (RFC 6749) or as JSON (the gateway's proxy).
#[derive(Debug, Deserialize, ToSchema)]
#[allow(dead_code)] // OpenAPI description only: the handler reads either encoding itself.
pub struct OAuthTokenRequest {
    /// `authorization_code`, `refresh_token`, `client_credentials` or `urn:ietf:params:oauth:grant-type:jwt-bearer`
    /// (a workload authorization grant).
    pub grant_type: String,
    pub code: Option<String>,
    pub code_verifier: Option<String>,
    pub redirect_uri: Option<String>,
    /// With `client_credentials`: the agent's id (`agt_...`), here or in HTTP Basic.
    pub client_id: Option<String>,
    /// With `client_credentials`: the agent's enrollment secret, here or in HTTP Basic.
    pub client_secret: Option<String>,
    pub refresh_token: Option<String>,
    /// The workload authorization grant (`typ: oauth-wag+jwt`), for the JWT bearer grant.
    pub assertion: Option<String>,
    /// RFC 8707: the gateway's MCP URL, required with the JWT bearer grant.
    pub resource: Option<String>,
    /// Optional; the one scope is `agent`.
    pub scope: Option<String>,
}

/// A presented refresh token, echoed back by the refresh grant. No `Debug` or `Clone`.
struct Presented(SecretString);

impl Serialize for Presented {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.0.expose_secret())
    }
}

/// The refresh token of a token response: a new enrollment secret, or the one presented.
#[derive(Serialize)]
#[serde(untagged)]
enum RefreshToken {
    New(EnrollmentSecret),
    Same(Presented),
}

#[derive(Serialize, ToSchema)]
pub struct OAuthToken {
    /// A 15-minute agent token (ML-DSA-44 + Ed25519 JWT, audience `gateway`).
    pub access_token: String,
    pub token_type: &'static str,
    /// Seconds until the access token expires (900).
    pub expires_in: u64,
    /// The agent's enrollment secret: mints new access tokens until the agent is deleted.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = String, required = true)]
    refresh_token: Option<RefreshToken>,
}

fn token_response(minted: MintedToken, refresh_token: Option<RefreshToken>) -> Response {
    no_store(
        Json(OAuthToken {
            access_token: minted.token,
            token_type: "Bearer",
            expires_in: minted.ttl.as_secs(),
            refresh_token,
        })
        .into_response(),
    )
}

/// Why the token endpoint refused.
enum TokenError {
    /// `invalid_grant` with its description.
    Grant(&'static str),
    /// Anything that is not the caller's fault.
    Api(ApiError),
}

impl From<sql::Error> for TokenError {
    fn from(e: sql::Error) -> Self {
        Self::Api(e.into())
    }
}

impl From<ApiError> for TokenError {
    fn from(e: ApiError) -> Self {
        Self::Api(e)
    }
}

const BAD_CODE: &str = "the code is not valid";
const BAD_REFRESH: &str = "the refresh token is not valid";
const SIGN_IN_ENDED: &str =
    "the agent's sign-in reached the workspace's sign-in length; sign the agent in again";

/// The fields of a form or JSON body. Only strings count: anything else is a missing field.
fn fields(headers: &HeaderMap, body: &Bytes) -> HashMap<String, SecretString> {
    let json = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim_start().starts_with("application/json"));
    if json {
        let parsed: HashMap<String, Value> = serde_json::from_slice(body).unwrap_or_default();
        return parsed
            .into_iter()
            .filter_map(|(name, value)| match value {
                Value::String(s) => Some((name, SecretString::from(s))),
                _ => None,
            })
            .collect();
    }
    url::form_urlencoded::parse(body)
        .map(|(name, value)| (name.into_owned(), SecretString::from(value.into_owned())))
        .collect()
}

/// `grant_type=authorization_code`. The row lock makes one exchange win. A refused exchange
/// rolls back, so the code stays good until it expires (60 s): only the holder of the PKCE
/// verifier can use it.
async fn exchange(
    state: &AppState,
    f: &HashMap<String, SecretString>,
) -> Result<Response, TokenError> {
    let field = |name: &str| f.get(name).map(ExposeSecret::expose_secret);
    let code = field("code").ok_or(TokenError::Grant(BAD_CODE))?;
    let org_id = clients::code_org(code).ok_or(TokenError::Grant(BAD_CODE))?;
    if state.agent_signer().is_none() {
        return Err(
            ApiError::new(Kind::Unavailable, "agent token signing is not configured").into(),
        );
    }
    let code_hash = clients::sha256_hex(code);
    let client_id = field("client_id").map(str::to_owned);
    let redirect_uri = field("redirect_uri").unwrap_or_default().to_owned();
    let verifier = SecretString::from(field("code_verifier").unwrap_or_default().to_owned());
    let signer_state = state.clone();
    let (minted, secret) = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                let row = sql::query(
                    "UPDATE agent_oauth_codes SET used_at = now() \
                     WHERE code_hash = $1 AND used_at IS NULL \
                     RETURNING agent_id, client_id, redirect_uri, code_challenge, \
                               expires_at < now() AS expired",
                )
                .bind(code_hash)
                .fetch_optional(&mut *c)
                .await?
                .ok_or(TokenError::Grant(BAD_CODE))?;
                if row.try_get::<bool, _>("expired")? {
                    return Err(TokenError::Grant(BAD_CODE));
                }
                let issued_to: String = row.try_get("client_id")?;
                if client_id.is_some_and(|presented| presented != issued_to) {
                    return Err(TokenError::Grant("the code was issued to another client"));
                }
                if redirect_uri != row.try_get::<String, _>("redirect_uri")? {
                    return Err(TokenError::Grant("redirect_uri does not match"));
                }
                let challenge: String = row.try_get("code_challenge")?;
                if !clients::pkce_matches(verifier.expose_secret(), &challenge) {
                    return Err(TokenError::Grant("code_verifier does not match"));
                }
                // Only once the code and its verifier are proven: no agent signs in to a
                // workspace whose holds stop agents, and the refusal rolls back, so the code
                // stays unused. A forged code learns nothing about the workspace's holds.
                if crate::holds::active(&mut *c, org_id)
                    .await?
                    .stopping(crate::holds::stop::AGENTS)
                    .is_some()
                {
                    return Err(super::agents::held_error().into());
                }
                let agent_id: Uuid = row.try_get("agent_id")?;
                // The person who approved it has left the workspace since: their agents end with
                // them. The refusal rolls back, so the code stays unused, as for a hold.
                if crate::agent_rights::person_left(&mut *c, agent_id).await? {
                    return Err(TokenError::Grant(BAD_CODE));
                }
                // Past the agent's absolute end nothing signs it in again (agent data model v2).
                let expired: bool = sql::query_scalar(
                    "SELECT coalesce(expires_at <= now(), false) FROM agents WHERE id = $1",
                )
                .bind(agent_id)
                .fetch_optional(&mut *c)
                .await?
                .unwrap_or(false);
                if expired {
                    return Err(TokenError::Grant(BAD_CODE));
                }
                let (secret, hash) = agents::new_enrollment(org_id, agent_id).await?;
                // The sign-in lasts the workspace's agent sign-in length, counted from now: a
                // leaked refresh token still ends, however often it is used.
                let days: Option<i32> = sql::query_scalar(
                    "UPDATE agents SET updated_at = now() WHERE id = $1 \
                     RETURNING (SELECT agent_sign_in_days FROM orgs WHERE id = agents.org_id)",
                )
                .bind(agent_id)
                .fetch_optional(&mut *c)
                .await?;
                let Some(days) = days else {
                    return Err(TokenError::Grant("the agent no longer exists"));
                };
                agents::new_secret(c, agent_id, &hash, Some(days)).await?;
                // Fail closed: the refresh token is handed out only once the change is on the
                // ledger.
                let event = audit::agent_rotated(Actor::Agent(agent_id), agent_id);
                audit::append(c, org_id, &event).await?;
                let minted = signer_state
                    .agent_signer()
                    .and_then(|s| s.mint(agent_id, org_id, OffsetDateTime::now_utc()).ok())
                    .ok_or_else(|| ApiError::bare(Kind::Unavailable))?;
                // A new sign-in is a new connection: its own session, on the credential the
                // sign-in just started.
                let credential: Option<Uuid> = sql::query_scalar(
                    "SELECT id FROM agent_credentials WHERE agent_id = $1 AND revoked_at IS NULL \
                       AND kind IN ('secret', 'oauth')",
                )
                .bind(agent_id)
                .fetch_optional(&mut *c)
                .await?;
                super::agent_sessions::open_for_token(
                    &mut *c,
                    org_id,
                    agent_id,
                    credential,
                    false,
                    minted.jti,
                    minted.expires_at,
                )
                .await?;
                tracing::info!(agent_id = %agent_id, "MCP client signed its agent in");
                Ok::<_, TokenError>((minted, secret))
            })
        })
        .await?;
    Ok(token_response(minted, Some(RefreshToken::New(secret))))
}

/// `grant_type=refresh_token`: the refresh token is the agent's enrollment secret; it is not
/// replaced.
async fn refresh(
    state: &AppState,
    mut f: HashMap<String, SecretString>,
    ip: Option<String>,
) -> Result<Response, TokenError> {
    let token = f
        .remove("refresh_token")
        .filter(|t| t.expose_secret().len() <= MAX_REFRESH_TOKEN)
        .ok_or(TokenError::Grant(BAD_REFRESH))?;
    let presented = EnrollmentInput::from(SecretString::from(token.expose_secret().to_owned()));
    match agents::mint_for(state, presented, None, ip).await {
        Ok(minted) => Ok(token_response(
            minted,
            Some(RefreshToken::Same(Presented(token))),
        )),
        // The secret was right, so the client may hear why: a person signs it in again.
        Err(agents::Outcome::SignInEnded) => Err(TokenError::Grant(SIGN_IN_ENDED)),
        Err(outcome) if outcome.refused() => Err(TokenError::Grant(BAD_REFRESH)),
        Err(outcome) => Err(outcome.into_error().into()),
    }
}

/// `grant_type=client_credentials`: an agent with nobody to sign it in presents its id and its enrollment secret. The
/// same check, token and session as `POST /v1/agent-tokens`; no refresh token (RFC 6749 section 4.4.3), the client
/// asks again.
async fn client_credentials(
    state: &AppState,
    headers: &HeaderMap,
    mut f: HashMap<String, SecretString>,
    ip: Option<String>,
) -> Result<Response, ApiError> {
    let in_body = f.remove("client_secret");
    // A header of another scheme is not the client's when the body has its secret: the gateway forwards a client with
    // its own service token there.
    let basic = |v: &HeaderValue| {
        v.as_bytes()
            .get(..6)
            .is_some_and(|s| s.eq_ignore_ascii_case(b"basic "))
    };
    let header = headers
        .get(header::AUTHORIZATION)
        .filter(|v| in_body.is_none() || basic(v));
    let (client_id, secret) = match header {
        Some(_) if in_body.is_some() => {
            return Ok(oauth_error(
                "invalid_request",
                "send the client secret once: in the Authorization header or in the body",
            ));
        }
        Some(value) => match ls_service::auth::basic(value.as_bytes()) {
            Some(pair) => pair,
            None => return Ok(invalid_client()),
        },
        None => match (f.remove("client_id"), in_body) {
            (Some(id), Some(secret)) => (id.expose_secret().to_owned(), secret),
            _ => return Ok(invalid_client()),
        },
    };
    if secret.expose_secret().len() > MAX_REFRESH_TOKEN {
        return Ok(invalid_client());
    }
    match agents::mint_for(state, EnrollmentInput::from(secret), Some(client_id), ip).await {
        Ok(minted) => Ok(token_response(minted, None)),
        Err(outcome) if outcome.refused() => {
            tracing::info!(outcome = outcome.as_str(), "client credentials refused");
            Ok(invalid_client())
        }
        Err(outcome) => match outcome.into_error() {
            // An unknown or deleted workspace, the same as an unknown agent.
            e if e.kind == Kind::NotFound => Ok(invalid_client()),
            e => Err(e),
        },
    }
}

/// RFC 6749 token endpoint (form or JSON body). Errors are OAuth error objects, never request
/// data.
#[utoipa::path(
    post,
    path = "/v1/oauth/token",
    operation_id = "create_oauth_token",
    tag = "oauth",
    summary = "Exchange a code, a refresh token, client credentials or a workload authorization grant for an agent token",
    description = "Client credentials (`grant_type=client_credentials`) are an agent's id and its enrollment secret, in HTTP Basic or in the body: for an agent that runs without a user, through any standard OAuth client. The answer has `access_token`, `token_type` and `expires_in`, and no refresh token: the client asks again. A workload authorization grant (`grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`, `assertion`, `resource`) is answered the same way: `access_token`, `token_type`, `expires_in` and no refresh token.",
    request_body(content = OAuthTokenRequest, content_type = "application/x-www-form-urlencoded"),
    responses(
        (status = 200, description = "Tokens", body = OAuthToken,
            headers(("Cache-Control" = String, description = "`no-store`"))),
        (status = 400, description = "Refused", body = OAuthErrorBody),
        (status = 401, description = "The client credentials are not valid (`invalid_client`)", body = OAuthErrorBody),
        (status = 404, description = "The agent sign-in is not configured", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "Service unavailable", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn token(
    State(state): State<AppState>,
    from: Caller,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let oauth = configured(&state)?.clone();
    let from = from.behind_gateway(&state, &headers);
    let f = fields(&headers, &body);
    let grant = f.get("grant_type").map(|g| g.expose_secret().to_owned());
    // Codes and refresh tokens of apps authorized on the hub MCP (`lshc_`, `lshr_`) go to the hub's grant.
    let hub = match grant.as_deref() {
        Some("authorization_code")
            if f.get("code")
                .is_some_and(|c| c.expose_secret().starts_with(hub_connections::CODE_PREFIX)) =>
        {
            Some(super::hub_oauth::exchange(&state, &f).await)
        }
        Some("refresh_token")
            if f.get("refresh_token").is_some_and(|t| {
                t.expose_secret()
                    .starts_with(hub_connections::REFRESH_PREFIX)
                    && t.expose_secret().len() <= MAX_REFRESH_TOKEN
            }) =>
        {
            let token = f
                .get("refresh_token")
                .map(|t| t.expose_secret().to_owned())
                .unwrap_or_default();
            let client = f.get("client_id").map(|c| c.expose_secret().to_owned());
            Some(super::hub_oauth::refresh(&state, &token, client).await)
        }
        _ => None,
    };
    if let Some(outcome) = hub {
        return match outcome {
            Ok(response) => Ok(response),
            Err(super::hub_oauth::Refused::Grant(d)) => Ok(oauth_error("invalid_grant", d)),
            Err(super::hub_oauth::Refused::Api(e)) if e.kind == Kind::NotFound => {
                Ok(oauth_error("invalid_grant", BAD_CODE))
            }
            Err(super::hub_oauth::Refused::Api(e)) => Err(e),
        };
    }
    let outcome = match grant.as_deref() {
        Some("authorization_code") => exchange(&state, &f).await,
        Some("refresh_token") => refresh(&state, f, from.ip).await,
        Some("client_credentials") => {
            return client_credentials(&state, &headers, f, from.ip).await;
        }
        Some(oauth_wag::GRANT_TYPE) if oauth_wag::enabled(&state) => {
            return oauth_wag::token(&state, &oauth, f).await;
        }
        _ => {
            return Ok(oauth_error(
                "unsupported_grant_type",
                "use authorization_code, refresh_token or client_credentials",
            ));
        }
    };
    match outcome {
        Ok(response) => Ok(response),
        Err(TokenError::Grant(description)) => Ok(oauth_error("invalid_grant", description)),
        // An unknown or deleted org: the code does not work.
        Err(TokenError::Api(e)) if e.kind == Kind::NotFound => {
            Ok(oauth_error("invalid_grant", BAD_CODE))
        }
        Err(TokenError::Api(e)) => Err(e),
    }
}

/// The agent-token keys under the issuer, as the metadata's `jwks_uri` names them.
#[utoipa::path(
    get,
    path = "/v1/oauth/jwks.json",
    operation_id = "get_oauth_jwks",
    tag = "oauth",
    summary = "Public keys that verify agent tokens (JWKS), under the issuer",
    responses(
        (status = 200, description = "The JWK set", body = JwkSet,
            headers(("Cache-Control" = String, description = "`public, max-age=60`"))),
    ),
)]
pub async fn jwks(State(state): State<AppState>) -> Response {
    agents::jwk_set(&state)
}
