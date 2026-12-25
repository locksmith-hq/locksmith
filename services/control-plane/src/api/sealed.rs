//! Browser-sealed secret writes (t7).
//!
//! `GET .../seal-key` gives a client the environment's seal key: the public half and the core's
//! signature over it, which the client checks against its pinned verifying key before sealing.
//! The key is an X-Wing key (ML-KEM-768 + X25519, hybrid post-quantum) signed with Ed25519 and
//! ML-DSA-65; an environment whose key predates X-Wing (X25519) gets a new key on its next read,
//! and the old one is retired (versions sealed to it still open).
//! `POST .../secrets/{secret_id}/sealed-versions` stores what the client sealed. This API never
//! holds a value, a data key or a seal private key: it stores ciphertext, and the key pair is
//! made in the core ([`crate::seal_keys`]).

use axum::Json;
use axum::extract::State;
use axum::response::{IntoResponse as _, Response};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde::{Deserialize, Serialize};
use tracing::Instrument as _;
use utoipa::ToSchema;
use uuid::Uuid;

use super::extract::{ApiJson, ApiPath};
use super::responses::{ReadErrors, VersionWriteErrors};
use super::versions::{self, SecretVersion};
use super::{created, exists_or_404, gateway_bindings};
use crate::app::AppState;
use crate::auth::OrgBinding;
use crate::authz::Permission;
use crate::db::sql::{self, PgConnection, PgRow, Row};
use crate::problem::{ApiError, Kind, Problem};
use crate::seal_keys::ProvisionedSealKey;
use crate::secret_changes::{self, Ask, Place, Written};
use crate::service_catalog;

/// A0-7 header: magic "LS" | format 1 | alg_id | key_id(16).
const HEADER_LEN: usize = 20;
/// Header, nonce and tag around an empty payload.
const MIN_PAYLOAD: usize = 48;
const ALG_AES_256_GCM: u8 = 1;
/// HPKE with X-Wing (`alg_id` 4), the only kind a client may seal to.
const ALG_HPKE_XWING: u8 = 4;
/// header(20) || enc(1120) || ct(32) || tag(16).
const HPKE_WRAP_LEN: usize = 1188;
/// Length of an X25519 seal public key: a key made before X-Wing, replaced on next read.
const X25519_PUBLIC_KEY_LEN: usize = 32;
const MAX_CIPHERTEXT_CHARS: usize = 100_000;
const MAX_WRAPPED_CHARS: usize = 1600;
const MAX_SERVICE_CHARS: usize = 32;

/// An environment's seal key: the public half and the core's hybrid signature over
/// (org, environment, key id, public key). Public data only: the wrapped private key is never
/// returned. The signature binds internal ids, which come as opaque `_ref` values (base64url of the 16 bytes).
#[derive(Debug, Serialize, ToSchema)]
pub struct SealKey {
    pub key_ref: String,
    pub org_ref: String,
    /// The environment's public id; the workspace's for its own key (`/v1/integrations/seal-key`).
    pub environment_id: Uuid,
    pub environment_ref: String,
    /// X-Wing (ML-KEM-768 + X25519) public key, 1216 bytes, base64.
    pub public_key: String,
    /// Ed25519 then ML-DSA-65 signature, 3373 bytes, base64.
    pub signature: String,
    pub signing_key_id: String,
}

/// A version sealed in the browser: the A0-7 payload under a fresh data key, and that data key
/// sealed with HPKE to the environment's seal key. The server never sees the value or the data
/// key.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewSealedVersion {
    /// Must be the next version (the secret's `version_count` + 1); the AEAD binds it, so it
    /// is fixed before sealing.
    #[schema(minimum = 1, maximum = 2147483647)]
    pub version: i32,
    /// The seal key the data key was sealed to (`SealKey.key_ref`).
    pub key_ref: String,
    /// A0-7 `secret-payload` blob, base64.
    #[schema(max_length = 100000)]
    pub ciphertext: String,
    /// A0-7 `dek-wrap` blob with alg_id 4 (HPKE with X-Wing), 1188 bytes, base64.
    #[schema(max_length = 1600)]
    pub wrapped_dek: String,
    /// A known service the client detected from the value's prefix before sealing (GW-2), by
    /// its catalog id. The secret gets that service's relay binding unless it already has one
    /// a person or a first use set. Never the value.
    #[serde(default)]
    #[schema(max_length = 32)]
    pub service: Option<String>,
    /// The client's own name for this write, such as `2026-12`: letters, digits and `._:-`. A repeat of a name that was
    /// saved, or that still waits for approval, answers that write and saves nothing. Never derive it from the value.
    #[serde(default)]
    #[schema(min_length = 1, max_length = 64, pattern = "^[A-Za-z0-9._:-]{1,64}$")]
    pub client_ref: Option<String>,
}

const MAX_CLIENT_REF: usize = 64;

/// Whether a client may name a write so: what the column's check allows.
fn is_client_ref(s: &str) -> bool {
    (1..=MAX_CLIENT_REF).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
}

/// The key id inside an A0-7 blob of algorithm `alg`.
fn header(blob: &[u8], alg: u8) -> Option<[u8; 16]> {
    if blob.len() < HEADER_LEN || blob[..4] != [0x4c, 0x53, 1, alg] {
        return None;
    }
    blob[4..HEADER_LEN].try_into().ok()
}

/// What a request body can be checked for without any key.
pub(crate) struct Checked {
    version: i32,
    pub(crate) key_id: Uuid,
    pub(crate) ciphertext: Vec<u8>,
    pub(crate) wrapped_dek: Vec<u8>,
    service: Option<&'static service_catalog::Service>,
    client_ref: Option<String>,
}

pub(crate) fn check(input: NewSealedVersion) -> Result<Checked, ApiError> {
    if input.version < 1 {
        return Err(ApiError::validation("`version` must be at least 1"));
    }
    if input.ciphertext.len() > MAX_CIPHERTEXT_CHARS {
        return Err(ApiError::validation("`ciphertext` is too long"));
    }
    if input.wrapped_dek.len() > MAX_WRAPPED_CHARS {
        return Err(ApiError::validation("`wrapped_dek` is too long"));
    }
    let ciphertext = B64
        .decode(input.ciphertext.as_bytes())
        .ok()
        .filter(|b| b.len() >= MIN_PAYLOAD && header(b, ALG_AES_256_GCM).is_some())
        .ok_or_else(|| ApiError::validation("`ciphertext` is not a sealed payload"))?;
    let wrapped_dek = B64
        .decode(input.wrapped_dek.as_bytes())
        .ok()
        .filter(|b| b.len() == HPKE_WRAP_LEN)
        .ok_or_else(|| ApiError::validation("`wrapped_dek` is not an HPKE-sealed data key"))?;
    let sealed_to = header(&wrapped_dek, ALG_HPKE_XWING)
        .ok_or_else(|| ApiError::validation("`wrapped_dek` is not an HPKE-sealed data key"))?;
    let key_id = crate::public_id::from_ref(&input.key_ref)
        .filter(|id| *id.as_bytes() == sealed_to)
        .ok_or_else(|| ApiError::validation("`wrapped_dek` was not sealed to `key_ref`"))?;
    let service = match input.service.as_deref() {
        None => None,
        Some(id) => Some(
            Some(id)
                .filter(|id| id.len() <= MAX_SERVICE_CHARS)
                .and_then(service_catalog::by_id)
                .ok_or_else(|| ApiError::validation("`service` is not a known service"))?,
        ),
    };
    if !input.client_ref.as_deref().is_none_or(is_client_ref) {
        return Err(ApiError::validation(
            "`client_ref` must be 1 to 64 letters, digits, `.`, `_`, `:` or `-`",
        ));
    }
    Ok(Checked {
        version: input.version,
        key_id,
        ciphertext,
        wrapped_dek,
        service,
        client_ref: input.client_ref,
    })
}

/// The active seal key, and whether it is an X25519 key made before X-Wing (to be replaced).
pub(crate) struct Active {
    pub(crate) key: SealKey,
    x25519: bool,
}

impl Active {
    /// The key, unless it is to be replaced: an X25519 one, or one signed by a signer no client accepts any more.
    fn current(self, trusted: Option<&[String]>) -> Option<SealKey> {
        let signed = trusted.is_none_or(|ids| ids.contains(&self.key.signing_key_id));
        (!self.x25519 && signed).then_some(self.key)
    }
}

/// The signers whose seal keys stay in use ([`crate::seal_keys::SealKeySource::trusted_signers`]).
pub(super) fn trusted_signers(state: &AppState) -> Option<Vec<String>> {
    state.seal_keys().and_then(|s| s.trusted_signers())
}

fn seal_key(r: &PgRow) -> Result<Active, ApiError> {
    let public_key: Vec<u8> = r.try_get("public_key")?;
    let signature: Vec<u8> = r.try_get("signature")?;
    let x25519 = public_key.len() == X25519_PUBLIC_KEY_LEN;
    let (key_id, org_id, environment_id): (Uuid, Uuid, Uuid) = (
        r.try_get("id")?,
        r.try_get("org_id")?,
        r.try_get("environment_id")?,
    );
    let key = SealKey {
        key_ref: crate::public_id::to_ref(key_id),
        org_ref: crate::public_id::to_ref(org_id),
        environment_id,
        environment_ref: crate::public_id::to_ref(environment_id),
        public_key: B64.encode(public_key),
        signature: B64.encode(signature),
        signing_key_id: r.try_get("signing_key_id")?,
    };
    Ok(Active { key, x25519 })
}

/// The environment's active seal key, if it has one; the workspace's own for the org's id.
pub(crate) async fn active(
    c: &mut PgConnection,
    environment_id: Uuid,
) -> Result<Option<Active>, ApiError> {
    sql::query(
        "SELECT id, org_id, COALESCE(environment_id, org_id) AS environment_id, public_key, signature, signing_key_id \
         FROM environment_seal_keys \
         WHERE (environment_id = $1 OR (environment_id IS NULL AND org_id = $1)) AND status = 'active'",
    )
    .bind(environment_id)
    .fetch_optional(c)
    .await?
    .as_ref()
    .map(seal_key)
    .transpose()
}

fn unavailable() -> ApiError {
    ApiError::new(Kind::Unavailable, "the key service is unavailable")
}

/// Has the core make a key pair bound to `environment_id` (the org's id for the workspace's own key). Call it outside
/// any transaction, so a slow key service holds no database connection. The cause is never forwarded: only its static
/// label is logged.
pub(super) async fn provision(
    state: &AppState,
    org_id: Uuid,
    environment_id: Uuid,
) -> Result<ProvisionedSealKey, ApiError> {
    let Some(source) = state.seal_keys() else {
        tracing::warn!("no seal key source is configured");
        return Err(unavailable());
    };
    source.provision(org_id, environment_id).await.map_err(|e| {
        tracing::warn!(reason = e.reason(), "seal key provisioning failed");
        unavailable()
    })
}

/// Made on first use, like an environment's. The sign-ins of connections are sealed to it: a connection is global or a
/// project's, never an environment's.
#[utoipa::path(
    get,
    path = "/v1/integrations/seal-key",
    operation_id = "get_workspace_seal_key",
    tag = "integrations",
    summary = "The workspace's seal key, for the sign-in of a connection with no project (owners and admins)",
    responses(
        (status = 200, description = "`environment_id` is the workspace's id: seal with it as the environment", body = SealKey),
        ReadErrors,
        (status = 503, description = "The key service is unavailable", body = Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn workspace_key(
    State(state): State<AppState>,
    org: OrgBinding,
) -> Result<Json<SealKey>, ApiError> {
    org.require(Permission::ConnectionsManage)?;
    Ok(Json(workspace_seal_key(&state, org.org_id).await?))
}

/// The same key, for those who may connect a system for one project but not for the workspace.
#[utoipa::path(
    get,
    path = "/v1/projects/{project_id}/integration-seal-key",
    operation_id = "get_project_integration_seal_key",
    tag = "integrations",
    summary = "The workspace's seal key, for the sign-in of a project's connection (those who manage the project)",
    params(("project_id" = Uuid, Path, description = "Project id")),
    responses(
        (status = 200, description = "`environment_id` is the workspace's id: seal with it as the environment", body = SealKey),
        ReadErrors,
        (status = 503, description = "The key service is unavailable", body = Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn project_integration_key(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(project_id): ApiPath<Uuid>,
) -> Result<Json<SealKey>, ApiError> {
    let access = state.access(org);
    state
        .db()
        .with_org(org, move |c| {
            Box::pin(
                async move { super::integrations::require_manager(c, &access, project_id).await },
            )
        })
        .await?;
    Ok(Json(workspace_seal_key(&state, org.org_id).await?))
}

pub(super) async fn workspace_seal_key(
    state: &AppState,
    org_id: Uuid,
) -> Result<SealKey, ApiError> {
    let existing = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move { active(c, org_id).await })
        })
        .await?;
    let trusted = trusted_signers(state);
    if let Some(key) = existing.and_then(|a| a.current(trusted.as_deref())) {
        return Ok(key);
    }
    let made = provision(state, org_id, org_id).await?;
    let key = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                store_provisioned(c, org_id, None, made, trusted).await?;
                active(c, org_id)
                    .await?
                    .map(|a| a.key)
                    .ok_or_else(|| ApiError::bare(Kind::Internal))
            })
        })
        .await?;
    Ok(key)
}

/// Made by the core on first use, and again when the active key is an X25519 key made before
/// X-Wing or was signed by a signer that was replaced since (that key is retired, so versions sealed to it still open). Only someone who may write a
/// value needs the key to seal one, so it takes the project role `developer`.
#[utoipa::path(
    get,
    path = "/v1/projects/{project_id}/environments/{environment_id}/seal-key",
    operation_id = "get_seal_key",
    tag = "secrets",
    summary = "The environment's seal key (public half and its signature)",
    params(("project_id" = Uuid, Path, description = "Project id"), ("environment_id" = Uuid, Path, description = "Environment id")),
    responses(
        (status = 200, description = "OK", body = SealKey),
        ReadErrors,
        (status = 503, description = "The key service is unavailable", body = Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn key(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath((project_id, environment_id)): ApiPath<(Uuid, Uuid)>,
) -> Result<Json<SealKey>, ApiError> {
    let org_id = org.org_id;
    let access = state.access(org);
    let existing = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                access
                    .require_environment_write(c, project_id, environment_id, true)
                    .await?;
                exists_or_404(
                    c,
                    sql::query_scalar(
                        "SELECT 1 FROM environments WHERE id = $1 AND project_id = $2",
                    )
                    .bind(environment_id)
                    .bind(project_id),
                )
                .await?;
                active(c, environment_id).await
            })
        })
        .await?;
    let trusted = trusted_signers(&state);
    if let Some(key) = existing.and_then(|a| a.current(trusted.as_deref())) {
        return Ok(Json(key));
    }

    let made = provision(&state, org_id, environment_id).await?;

    // Two first uses (or replacements) at once: the partial unique index keeps one active key,
    // and the loser reads the winner's. An environment deleted meanwhile fails the foreign key: a
    // 404. An X25519 key is retired in the same transaction as its replacement is stored.
    let key = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                exists_or_404(
                    c,
                    sql::query_scalar(
                        "SELECT 1 FROM environments WHERE id = $1 AND project_id = $2 FOR SHARE",
                    )
                    .bind(environment_id)
                    .bind(project_id),
                )
                .await?;
                store_provisioned(c, org_id, Some((project_id, environment_id)), made, trusted)
                    .await?;
                active(c, environment_id)
                    .await?
                    .map(|a| a.key)
                    .ok_or_else(|| ApiError::bare(Kind::Internal))
            })
        })
        .await?;
    Ok(Json(key))
}

/// Store a key the core just made as the active key of `home`, a project's environment (`None`: the
/// workspace's own key), retiring in the same transaction an X25519 one, or one that no signer in `trusted` signed (`None`: any signer will do). Two provisionings at once: the partial unique index keeps one active key, and
/// the loser's insert does nothing (read [`active`] afterwards).
pub(crate) async fn store_provisioned(
    c: &mut PgConnection,
    org_id: Uuid,
    home: Option<(Uuid, Uuid)>,
    made: ProvisionedSealKey,
    trusted: Option<Vec<String>>,
) -> Result<(), ApiError> {
    let (project_id, environment_id) = home.unzip();
    sql::query(
        "UPDATE environment_seal_keys SET status = 'retired' \
             WHERE environment_id IS NOT DISTINCT FROM $1 AND org_id = $3 AND status = 'active' \
             AND (octet_length(public_key) = $2 OR signing_key_id <> ALL ($4))",
    )
    .bind(environment_id)
    .bind(X25519_PUBLIC_KEY_LEN as i32)
    .bind(org_id)
    .bind(trusted)
    .execute(&mut *c)
    .await?;
    sql::query(
        "INSERT INTO environment_seal_keys \
             (id, org_id, project_id, environment_id, public_key, wrapped_private_key, \
              wrap_key_id, signature, signing_key_id) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) \
             ON CONFLICT DO NOTHING",
    )
    .bind(made.key_id)
    .bind(org_id)
    .bind(project_id)
    .bind(environment_id)
    .bind(made.public_key)
    .bind(made.wrapped_private_key)
    .bind(made.wrap_key_id)
    .bind(made.signature)
    .bind(made.signing_key_id)
    .execute(&mut *c)
    .await?;
    Ok(())
}

/// Checks what can be checked without a key: both A0-7 headers, that the data key was sealed
/// to this environment's active seal key, and that `version` is the next one (`409` otherwise,
/// so the client re-seals: the version is inside the AEAD binding). A blob that passes but was
/// sealed wrongly fails to open at the gateway, which then refuses the call.
#[utoipa::path(
    post,
    path = "/v1/projects/{project_id}/environments/{environment_id}/secrets/{secret_id}/sealed-versions",
    operation_id = "create_sealed_secret_version",
    tag = "secrets",
    summary = "Store a secret version sealed by the client (the server never sees the value)",
    params(("project_id" = Uuid, Path, description = "Project id"), ("environment_id" = Uuid, Path, description = "Environment id"), ("secret_id" = Uuid, Path, description = "Secret id")),
    request_body = NewSealedVersion,
    responses(
        (status = 201, description = "Created; version metadata only", body = SecretVersion, headers(("Location" = String, description = "URL of the secret's versions"))),
        (status = 200, description = "A write with this `client_ref` was already saved: that version. Nothing new was stored", body = SecretVersion),
        VersionWriteErrors,
        (status = 403, description = "Email verification required, not allowed, or `approval-required`: the environment's changes need approval, so this one was saved and waits (`change_id`)", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "The seal key changed or `version` is not the next one: re-seal; or a dynamic secret, which has no stored value", body = Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn create(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath((project_id, environment_id, secret_id)): ApiPath<(Uuid, Uuid, Uuid)>,
    ApiJson(input): ApiJson<NewSealedVersion>,
) -> Result<Response, ApiError> {
    // A service binds the secret to its host, and where a value is sent is never an API key's to decide.
    if org.held.key().is_some() && input.service.is_some() {
        return Err(ApiError::not_with_api_key());
    }
    let input = check(input)?;
    let org_id = org.org_id;
    let access = state.access(org);
    // secret.write (ls-flows): a server error is a failure, a caller error a refusal.
    let flow = ls_flows::catalog::SECRET_WRITE.start();
    let version = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                access
                    .require_secret_write(c, project_id, environment_id, secret_id)
                    .await?;
                // The lock gives concurrent writes to one secret consecutive versions.
                exists_or_404(
                    c,
                    sql::query_scalar(
                        "SELECT 1 FROM secrets WHERE id = $1 AND project_id = $2 \
                         AND environment_id = $3 FOR UPDATE",
                    )
                    .bind(secret_id)
                    .bind(project_id)
                    .bind(environment_id),
                )
                .await?;
                versions::refuse_valueless(c, secret_id).await?;
                // A repeat of a write this secret already has: its answer, whatever was sealed this time.
                if let Some(client_ref) = input.client_ref.as_deref() {
                    if let Some(saved) = versions::named(c, secret_id, client_ref).await? {
                        return Ok(Written::Done((saved, false)));
                    }
                    if let Some(id) =
                        secret_changes::waiting(c, &org, secret_id, client_ref).await?
                    {
                        return Ok(Written::Held(id));
                    }
                }
                let key = active(c, environment_id).await?;
                let active_ref = key.map(|a| a.key.key_ref);
                if active_ref.as_deref() != Some(crate::public_id::to_ref(input.key_id).as_str()) {
                    return Err(ApiError::conflict(
                        "the environment's seal key changed; fetch it again and re-seal",
                    ));
                }
                let next: i32 = sql::query_scalar(
                    "SELECT COALESCE(max(version), 0) + 1 FROM secret_versions \
                     WHERE org_id = $1 AND secret_id = $2",
                )
                .bind(org_id)
                .bind(secret_id)
                .fetch_one(&mut *c)
                .await?;
                if input.version != next {
                    return Err(ApiError::conflict(
                        "`version` is not the next version; re-seal for the next one",
                    ));
                }
                let key_id = format!("seal:{}", input.key_id);
                if secret_changes::required(c, environment_id).await? {
                    let at = Place {
                        project_id,
                        environment_id,
                        secret_id,
                    };
                    let ask = Ask::Value {
                        version: input.version,
                        ciphertext: input.ciphertext,
                        wrapped_dek: input.wrapped_dek,
                        key_id,
                        service: input.service.as_ref().map(|s| s.id.as_str()),
                        client_ref: input.client_ref,
                    };
                    return Ok(Written::Held(secret_changes::hold(c, org, at, ask).await?));
                }
                let sealed = versions::Sealed {
                    version: input.version,
                    ciphertext: input.ciphertext,
                    wrapped_dek: input.wrapped_dek,
                    key_id,
                    client_ref: input.client_ref,
                };
                let version = versions::store(c, org_id, org.actor(), secret_id, sealed).await?;
                // A known service's relay binding, in the same transaction as the version.
                if let Some(service) = input.service {
                    gateway_bindings::bind_catalog(c, org, secret_id, service).await?;
                }
                Ok::<_, ApiError>(Written::Done((version, true)))
            })
        })
        .instrument(flow.span().clone())
        .await
        .and_then(Written::or_refuse);
    crate::flows::end_api(flow, &version);
    let (version, stored) = version?;
    if !stored {
        return Ok(Json(version).into_response());
    }
    tracing::info!(
        secret_id = %secret_id,
        version = version.version,
        "sealed secret version stored"
    );
    Ok(created(
        format!(
            "/v1/projects/{project_id}/environments/{environment_id}/secrets/{secret_id}/versions"
        ),
        version,
    ))
}

/// What became of a write a client named.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SecretWriteState {
    /// It is a version of the secret, the newest or an older one.
    Saved,
    /// It waits for another user's approval.
    WaitingForApproval,
    /// It was held for approval and never applied: denied, withdrawn, expired, overtaken by another change, or the
    /// environment no longer asks for approval. Send it again.
    NotApplied,
}

/// A write of a secret's value, by the name the client gave it. Never the value.
#[derive(Debug, Serialize, ToSchema)]
pub struct SecretWrite {
    pub client_ref: String,
    pub state: SecretWriteState,
    /// The version it became. Only when `saved`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<u32>,
    /// The change that holds or held it. Only when not `saved`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub change_id: Option<String>,
}

/// For a client that names its writes (`client_ref`) and has to know whether one of them is saved, still waits for
/// approval, or has to be made again.
#[utoipa::path(
    get,
    path = "/v1/projects/{project_id}/environments/{environment_id}/secrets/{secret_id}/writes/{client_ref}",
    operation_id = "get_secret_write",
    tag = "secrets",
    summary = "What became of a write the client named (never the value)",
    params(("project_id" = Uuid, Path, description = "Project id"), ("environment_id" = Uuid, Path, description = "Environment id"), ("secret_id" = Uuid, Path, description = "Secret id"), ("client_ref" = String, Path, description = "The `client_ref` the write was sent with")),
    responses(
        (status = 200, description = "OK", body = SecretWrite),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn written(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath((project_id, environment_id, secret_id, client_ref)): ApiPath<(
        Uuid,
        Uuid,
        Uuid,
        String,
    )>,
) -> Result<Json<SecretWrite>, ApiError> {
    if !is_client_ref(&client_ref) {
        return Err(ApiError::not_found());
    }
    let access = state.access(org);
    let write = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                versions::require_readable(c, &access, project_id, environment_id, secret_id)
                    .await?;
                // The change before the version: an approval saves both at once, so one that lands between the two
                // reads is found by the second.
                let change = secret_changes::last_named(c, secret_id, &client_ref).await?;
                if let Some(v) = versions::named(c, secret_id, &client_ref).await? {
                    return Ok(SecretWrite {
                        client_ref,
                        state: SecretWriteState::Saved,
                        version: Some(v.version),
                        change_id: None,
                    });
                }
                let (change_id, waits) = change.ok_or_else(ApiError::not_found)?;
                Ok::<_, ApiError>(SecretWrite {
                    client_ref,
                    state: if waits {
                        SecretWriteState::WaitingForApproval
                    } else {
                        SecretWriteState::NotApplied
                    },
                    version: None,
                    change_id: Some(change_id),
                })
            })
        })
        .await?;
    Ok(Json(write))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn blob(alg: u8, key: Uuid, len: usize) -> String {
        let mut b = vec![0x4c, 0x53, 1, alg];
        b.extend_from_slice(key.as_bytes());
        b.resize(len, 9);
        B64.encode(b)
    }

    fn body(key: Uuid) -> NewSealedVersion {
        NewSealedVersion {
            version: 1,
            key_ref: crate::public_id::to_ref(key),
            ciphertext: blob(ALG_AES_256_GCM, Uuid::from_u128(5), 64),
            wrapped_dek: blob(ALG_HPKE_XWING, key, HPKE_WRAP_LEN),
            service: None,
            client_ref: None,
        }
    }

    fn refused(input: NewSealedVersion) -> String {
        check(input)
            .err()
            .map(|e| format!("{e:?}"))
            .unwrap_or_default()
    }

    #[test]
    fn accepts_a_sealed_body() {
        let key = Uuid::from_u128(0x0198_c0de_0000_7000_8000_0000_0000_0001);
        let ok = check(NewSealedVersion {
            service: Some("github".to_owned()),
            ..body(key)
        })
        .ok()
        .unwrap();
        assert_eq!(ok.key_id, key);
        assert_eq!(ok.version, 1);
        assert_eq!(ok.wrapped_dek.len(), HPKE_WRAP_LEN);
        assert_eq!(ok.service.unwrap().id, "github");
    }

    #[test]
    fn refuses_what_is_not_sealed() {
        let key = Uuid::from_u128(77);
        let cases = [
            (
                NewSealedVersion {
                    version: 0,
                    ..body(key)
                },
                "version",
            ),
            (
                NewSealedVersion {
                    ciphertext: "aHVudGVyMg==".to_owned(),
                    ..body(key)
                },
                "ciphertext",
            ),
            (
                NewSealedVersion {
                    ciphertext: "not base64!".to_owned(),
                    ..body(key)
                },
                "ciphertext",
            ),
            (
                NewSealedVersion {
                    ciphertext: blob(ALG_HPKE_XWING, key, 64),
                    ..body(key)
                },
                "ciphertext",
            ),
            (
                NewSealedVersion {
                    ciphertext: blob(ALG_AES_256_GCM, key, 47),
                    ..body(key)
                },
                "ciphertext",
            ),
            (
                NewSealedVersion {
                    wrapped_dek: blob(ALG_HPKE_XWING, key, HPKE_WRAP_LEN - 1),
                    ..body(key)
                },
                "wrapped_dek",
            ),
            (
                NewSealedVersion {
                    wrapped_dek: blob(ALG_AES_256_GCM, key, HPKE_WRAP_LEN),
                    ..body(key)
                },
                "wrapped_dek",
            ),
            // Sealed to an X25519 key (alg_id 3, 100 bytes): no client may write one any more.
            (
                NewSealedVersion {
                    wrapped_dek: blob(3, key, 100),
                    ..body(key)
                },
                "wrapped_dek",
            ),
            (
                NewSealedVersion {
                    key_ref: crate::public_id::to_ref(Uuid::from_u128(78)),
                    ..body(key)
                },
                "key_ref",
            ),
            (
                NewSealedVersion {
                    key_ref: "nope".to_owned(),
                    ..body(key)
                },
                "key_ref",
            ),
            (
                NewSealedVersion {
                    service: Some("unknown".to_owned()),
                    ..body(key)
                },
                "service",
            ),
        ];
        for (input, field) in cases {
            let problem = refused(input);
            assert!(problem.contains(field), "{field}: {problem}");
        }
    }
}
