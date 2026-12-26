//! Kubernetes clusters that pull an environment's secrets (plan easier-integrations.md, slice S8).
//!
//! The cluster is never opened to Locksmith: an operator in it asks for the secrets of the one environment it was
//! added for. Its token is a 32-byte **cluster key** the browser made and showed once. This API keeps only a hash of
//! the lookup derived from it and its X-Wing public half, as for a share link ([`super::shares`]), so it can hand out
//! what the operator needs but cannot open it, and neither can anyone who reads the database.
//!
//! - Those who manage the project add, see and remove its clusters, as with its syncs.
//! - `POST /v1/kubernetes-clusters/pull` is the operator's call: no sign-in, the lookup only. It answers with every
//!   secret of the environment that has a value (never a decoy), each as its stored ciphertext and its data key sealed
//!   to the cluster key. The operator opens them in the cluster. `204` when nothing changed since the `state` it sends,
//!   `404` for a cluster that is unknown or removed.
//! - The gateway seals the data keys ([`crate::cluster_rewrap`]), once per version. It reads which ones, and the
//!   public key, back from this API, so a caller with the service token cannot choose the key.
//! - A pull is reading, so no workspace hold stops it.
//!
//! Nothing here logs or records the lookup, a secret's name or a value. The ledger gets `kubernetes.cluster_added`,
//! `kubernetes.cluster_removed` and, for each secret version a cluster gets for the first time, `kubernetes.delivered`.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::extract::{ApiJson, ApiPath, ApiQuery};
use super::integrations::require_manager;
use super::responses::{CreateErrors, DeleteErrors, ListErrors};
use super::{created, utc, utc_opt};
use crate::app::AppState;
use crate::audit::{self, ClusterFacts};
use crate::auth::{OrgBinding, ServiceOrgBinding};
use crate::cluster_rewrap::{MAX_KEYS, SealedKey};
use crate::db::sql::{self, PgConnection, PgRow, Row};
use crate::problem::{ApiError, Kind};
use crate::share_rewrap::LINK_PUBLIC_KEY_LEN;

const MAX_NAME_CHARS: usize = 100;
/// Rewraps one pull waits for. Each keeps what it did, so a first pull of a larger environment ends in the next one.
const MAX_ROUNDS: usize = 20;

/// A cluster that pulls an environment's secrets. Never its token or anything derived from it.
#[derive(Debug, Serialize, ToSchema)]
pub struct KubernetesCluster {
    #[schema(value_type = String, example = "kcl_4Hq2Lm8Xw1Zt9B")]
    pub id: Uuid,
    pub name: String,
    pub project_id: Uuid,
    pub environment_id: Uuid,
    pub created_by: Option<Uuid>,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub created_at: OffsetDateTime,
    /// When its operator last asked for the secrets, to the minute; null until it first does.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime, required = true)]
    pub last_pulled_at: Option<OffsetDateTime>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct KubernetesClusterList {
    pub items: Vec<KubernetesCluster>,
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ClusterFilter {
    pub project_id: Uuid,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewKubernetesCluster {
    pub project_id: Uuid,
    pub environment_id: Uuid,
    /// At most 100 characters.
    pub name: String,
    /// The lookup the operator will send: base64url (no padding) of 32 bytes, a hash of the cluster key.
    pub lookup: String,
    /// The cluster key's X-Wing public half, base64 (1216 bytes).
    pub public_key: String,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PullSecrets {
    /// The lookup the operator derived from the cluster key: base64url (no padding) of 32 bytes.
    pub lookup: String,
    /// The `state` of the last answer the operator wrote, to be told only when something changed.
    #[serde(default)]
    pub state: Option<String>,
}

/// One secret, for the operator to open with the cluster key.
#[derive(Debug, Serialize, ToSchema)]
pub struct PulledSecret {
    pub name: String,
    /// What the envelope is bound to (opaque sealing data: base64url of 16 bytes), and its version.
    pub bind_ref: String,
    pub version: i32,
    #[schema(content_encoding = "base64")]
    pub ciphertext: String,
    #[schema(content_encoding = "base64")]
    pub wrapped_dek: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PulledSecrets {
    /// Names what this answer holds; it changes with any secret's name or version.
    pub state: String,
    /// The other half of what the envelopes are bound to (opaque sealing data).
    pub org_ref: String,
    /// Every secret of the environment that has a value, by name.
    pub items: Vec<PulledSecret>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ClusterRewrapSecret {
    pub secret_id: Uuid,
    pub version: u32,
}

/// The data keys a cluster still needs, for the gateway. Ids and a public key only.
#[derive(Debug, Serialize, ToSchema)]
pub struct ClusterRewrapTarget {
    pub cluster_id: Uuid,
    /// The cluster key's X-Wing public half, base64.
    pub public_key: String,
    pub items: Vec<ClusterRewrapSecret>,
}

fn lookup_hash(lookup: &str) -> Option<[u8; 32]> {
    let raw = URL_SAFE_NO_PAD.decode(lookup.as_bytes()).ok()?;
    (raw.len() == 32).then(|| Sha256::digest(&raw).into())
}

fn from_row(r: &PgRow) -> sql::Result<KubernetesCluster> {
    Ok(KubernetesCluster {
        id: r.try_get("id")?,
        name: r.try_get("name")?,
        project_id: r.try_get("project_id")?,
        environment_id: r.try_get("environment_id")?,
        created_by: r.try_get("created_by")?,
        created_at: utc(r, "created_at")?,
        last_pulled_at: utc_opt(r, "last_pulled_at")?,
    })
}

#[utoipa::path(
    get,
    path = "/v1/kubernetes-clusters",
    operation_id = "list_kubernetes_clusters",
    tag = "integrations",
    summary = "The Kubernetes clusters that pull a project's secrets (those who manage the project)",
    params(ClusterFilter),
    responses(
        (status = 200, description = "By name", body = KubernetesClusterList),
        ListErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn list(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiQuery(filter): ApiQuery<ClusterFilter>,
) -> Result<Json<KubernetesClusterList>, ApiError> {
    let access = state.access(org);
    let items = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                require_manager(c, &access, filter.project_id).await?;
                sql::query(
                    "SELECT id, name, project_id, environment_id, created_by, created_at, last_pulled_at \
                     FROM kubernetes_clusters WHERE project_id = $1 AND removed_at IS NULL ORDER BY name, id",
                )
                .bind(filter.project_id)
                .fetch_all(&mut *c)
                .await?
                .iter()
                .map(from_row)
                .collect::<sql::Result<Vec<_>>>()
                .map_err(ApiError::from)
            })
        })
        .await?;
    Ok(Json(KubernetesClusterList { items }))
}

#[utoipa::path(
    post,
    path = "/v1/kubernetes-clusters",
    operation_id = "create_kubernetes_cluster",
    tag = "integrations",
    summary = "Add a Kubernetes cluster that pulls an environment's secrets (those who manage the project)",
    request_body = NewKubernetesCluster,
    responses(
        (status = 201, description = "Added. The token is the caller's: it is never returned.", body = KubernetesCluster),
        CreateErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn create(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiJson(input): ApiJson<NewKubernetesCluster>,
) -> Result<Response, ApiError> {
    let name = input.name.trim().to_owned();
    if name.is_empty() || name.chars().count() > MAX_NAME_CHARS {
        return Err(ApiError::validation("`name` must be 1 to 100 characters"));
    }
    super::validate_visible("name", &name)?;
    let hash = lookup_hash(&input.lookup)
        .ok_or_else(|| ApiError::validation("`lookup` must be 32 bytes in base64url"))?;
    let public = B64
        .decode(input.public_key.as_bytes())
        .ok()
        .filter(|b| b.len() == LINK_PUBLIC_KEY_LEN)
        .ok_or_else(|| ApiError::validation("`public_key` is not an X-Wing public key"))?;
    if state.cluster_rewrap().is_none() {
        return Err(ApiError::new(
            Kind::Unavailable,
            "A cluster needs the gateway, and this server is not connected to one.",
        ));
    }
    let org_id = org.org_id;
    let actor = org.actor();
    let me = org.user;
    let access = state.access(org);
    let cluster = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                require_manager(c, &access, input.project_id).await?;
                let env: Option<Uuid> =
                    sql::query_scalar("SELECT id FROM environments WHERE project_id = $1 AND id = $2")
                        .bind(input.project_id)
                        .bind(input.environment_id)
                        .fetch_optional(&mut *c)
                        .await?;
                if env.is_none() {
                    return Err(ApiError::validation("`environment_id` is not an environment of this project"));
                }
                let row = sql::query(
                    "INSERT INTO kubernetes_clusters \
                         (org_id, project_id, environment_id, name, lookup_hash, public_key, created_by) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT (lookup_hash) DO NOTHING \
                     RETURNING id, name, project_id, environment_id, created_by, created_at, last_pulled_at",
                )
                .bind(org_id)
                .bind(input.project_id)
                .bind(input.environment_id)
                .bind(&name)
                .bind(hash.as_slice())
                .bind(&public)
                .bind(me)
                .fetch_optional(&mut *c)
                .await?
                .ok_or_else(|| ApiError::conflict("that token is already in use; make a new one"))?;
                let cluster = from_row(&row)?;
                audit::append(
                    c,
                    org_id,
                    &audit::cluster_event(
                        ls_audit::kind::KUBERNETES_CLUSTER_ADDED,
                        actor,
                        &facts(org_id, &cluster),
                    ),
                )
                .await?;
                Ok::<_, ApiError>(cluster)
            })
        })
        .await?;
    Ok(created(
        format!("/v1/kubernetes-clusters/{}", cluster.id),
        cluster,
    ))
}

fn facts(org_id: Uuid, k: &KubernetesCluster) -> ClusterFacts {
    ClusterFacts {
        org_id,
        project_id: k.project_id,
        environment_id: k.environment_id,
        cluster_id: k.id,
    }
}

#[utoipa::path(
    delete,
    path = "/v1/kubernetes-clusters/{cluster_id}",
    operation_id = "remove_kubernetes_cluster",
    tag = "integrations",
    summary = "Remove a Kubernetes cluster: its token stops working at once. What it already wrote stays in the cluster.",
    params(("cluster_id" = Uuid, Path, description = "Cluster id")),
    responses((status = 204, description = "Removed"), DeleteErrors),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn remove(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(cluster_id): ApiPath<Uuid>,
) -> Result<StatusCode, ApiError> {
    let org_id = org.org_id;
    let actor = org.actor();
    let access = state.access(org);
    state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let row = sql::query(
                    "SELECT id, name, project_id, environment_id, created_by, created_at, last_pulled_at \
                     FROM kubernetes_clusters WHERE id = $1 AND removed_at IS NULL FOR UPDATE",
                )
                .bind(cluster_id)
                .fetch_optional(&mut *c)
                .await?
                .ok_or_else(ApiError::not_found)?;
                let cluster = from_row(&row)?;
                require_manager(c, &access, cluster.project_id).await?;
                sql::query("UPDATE kubernetes_clusters SET removed_at = now() WHERE id = $1")
                    .bind(cluster_id)
                    .execute(&mut *c)
                    .await?;
                // The data keys sealed to the cluster go with it: its token opens nothing kept here.
                sql::query("UPDATE kubernetes_cluster_keys SET wrapped_dek = NULL WHERE cluster_id = $1")
                    .bind(cluster_id)
                    .execute(&mut *c)
                    .await?;
                audit::append(
                    c,
                    org_id,
                    &audit::cluster_event(
                        ls_audit::kind::KUBERNETES_CLUSTER_REMOVED,
                        actor,
                        &facts(org_id, &cluster),
                    ),
                )
                .await?;
                Ok::<_, ApiError>(())
            })
        })
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Every secret of a cluster's environment that has a value, at its newest version, and whether its data key is sealed to
/// the cluster yet. No ciphertext: most pulls find nothing new. Decoys are left out: a decoy never leaves Locksmith by a
/// sync.
const CURRENT: &str = "\
    SELECT s.name, s.id AS secret_id, v.version, w.wrapped_dek IS NOT NULL AS sealed \
    FROM kubernetes_clusters k \
    JOIN secrets s ON s.org_id = k.org_id AND s.environment_id = k.environment_id AND s.kind <> 'honey' \
    JOIN LATERAL (SELECT version FROM secret_versions \
                  WHERE org_id = s.org_id AND secret_id = s.id ORDER BY version DESC LIMIT 1) v ON true \
    LEFT JOIN kubernetes_cluster_keys w ON w.cluster_id = k.id AND w.secret_id = s.id AND w.version = v.version \
    WHERE k.id = $1 AND k.org_id = $2 AND k.removed_at IS NULL ORDER BY s.name";

/// The sealed values of exactly the versions [`CURRENT`] gave, in its order.
const SEALED: &str = "\
    SELECT v.ciphertext, w.wrapped_dek \
    FROM unnest($3::uuid[], $4::int[]) WITH ORDINALITY x (secret_id, version, n) \
    JOIN secret_versions v ON v.org_id = $2 AND v.secret_id = x.secret_id AND v.version = x.version \
    JOIN kubernetes_cluster_keys w ON w.org_id = $2 AND w.cluster_id = $1 AND w.secret_id = x.secret_id \
         AND w.version = x.version AND w.wrapped_dek IS NOT NULL \
    ORDER BY x.n";

/// The live cluster a lookup names, with its org bound for the rest of the transaction.
async fn find(c: &mut PgConnection, hash: [u8; 32]) -> Result<(Uuid, Uuid), ApiError> {
    sql::query("SELECT set_config('app.cluster_lookup', $1, true)")
        .bind(hex::encode(hash))
        .execute(&mut *c)
        .await?;
    let (org_id, id): (Uuid, Uuid) = sql::query_as(
        "SELECT org_id, id FROM kubernetes_clusters WHERE lookup_hash = $1 AND removed_at IS NULL",
    )
    .bind(hash.as_slice())
    .fetch_optional(&mut *c)
    .await?
    .ok_or_else(ApiError::not_found)?;
    super::bind_open_org(c, org_id).await?;
    Ok((org_id, id))
}

/// What one look at the database gives: the full answer, or the cluster whose data keys are missing.
enum Look {
    Unchanged,
    /// A secret or the cluster was removed while its values were read.
    Moved,
    Ready(PulledSecrets),
    Missing {
        org_id: Uuid,
        cluster_id: Uuid,
    },
}

async fn look(c: &mut PgConnection, hash: [u8; 32], known: Option<&str>) -> Result<Look, ApiError> {
    let (org_id, cluster_id) = find(c, hash).await?;
    sql::query(
        "UPDATE kubernetes_clusters SET last_pulled_at = now() \
         WHERE id = $1 AND (last_pulled_at IS NULL OR last_pulled_at < now() - interval '1 minute')",
    )
    .bind(cluster_id)
    .execute(&mut *c)
    .await?;
    let rows = sql::query(CURRENT)
        .bind(cluster_id)
        .bind(org_id)
        .fetch_all(&mut *c)
        .await?;
    let mut state = Sha256::new();
    let mut names: Vec<String> = Vec::with_capacity(rows.len());
    let mut ids: Vec<Uuid> = Vec::with_capacity(rows.len());
    let mut versions: Vec<i32> = Vec::with_capacity(rows.len());
    for r in &rows {
        if !r.try_get::<bool, _>("sealed")? {
            return Ok(Look::Missing { org_id, cluster_id });
        }
        let name: String = r.try_get("name")?;
        let secret_id: Uuid = r.try_get("secret_id")?;
        let version: i32 = r.try_get("version")?;
        state.update(secret_id.as_bytes());
        state.update(version.to_be_bytes());
        state.update((name.len() as u64).to_be_bytes());
        state.update(name.as_bytes());
        names.push(name);
        ids.push(secret_id);
        versions.push(version);
    }
    let state = URL_SAFE_NO_PAD.encode(state.finalize());
    if known == Some(state.as_str()) {
        return Ok(Look::Unchanged);
    }
    let sealed: Vec<(Vec<u8>, Vec<u8>)> = sql::query_as(SEALED)
        .bind(cluster_id)
        .bind(org_id)
        .bind(&ids)
        .bind(&versions)
        .fetch_all(&mut *c)
        .await?;
    // `state` names every one of them, so a part of them is no answer: look again.
    if sealed.len() != ids.len() {
        return Ok(Look::Moved);
    }
    let secrets = names
        .into_iter()
        .zip(ids)
        .zip(versions)
        .zip(sealed)
        .map(
            |(((name, secret_id), version), (ciphertext, wrapped))| PulledSecret {
                name,
                bind_ref: crate::public_id::to_ref(secret_id),
                version,
                ciphertext: B64.encode(ciphertext),
                wrapped_dek: B64.encode(wrapped),
            },
        )
        .collect();
    Ok(Look::Ready(PulledSecrets {
        state,
        org_ref: crate::public_id::to_ref(org_id),
        items: secrets,
    }))
}

#[utoipa::path(
    post,
    path = "/v1/kubernetes-clusters/pull",
    operation_id = "pull_kubernetes_secrets",
    tag = "integrations",
    summary = "The secrets of a cluster's environment, sealed to its token (no sign-in; for the operator in the cluster)",
    request_body = PullSecrets,
    responses(
        (status = 200, description = "Every secret of the environment, sealed", body = PulledSecrets),
        (status = 204, description = "Nothing changed since `state`"),
        (status = 404, description = "An unknown or removed cluster: always the same answer"),
        (status = 503, description = "The gateway could not prepare the secrets; try again"),
    ),
)]
pub async fn pull(
    State(state): State<AppState>,
    ApiJson(input): ApiJson<PullSecrets>,
) -> Result<Response, ApiError> {
    let hash = lookup_hash(&input.lookup).ok_or_else(ApiError::not_found)?;
    for _ in 0..MAX_ROUNDS {
        let known = input.state.clone();
        let seen = state
            .db()
            .without_org(move |c| Box::pin(async move { look(c, hash, known.as_deref()).await }))
            .await?;
        let (org_id, cluster_id) = match seen {
            Look::Unchanged => return Ok(StatusCode::NO_CONTENT.into_response()),
            Look::Moved => continue,
            Look::Ready(answer) => return Ok(Json(answer).into_response()),
            Look::Missing { org_id, cluster_id } => (org_id, cluster_id),
        };
        let Some(rewrap) = state.cluster_rewrap().cloned() else {
            break;
        };
        let keys = match rewrap.rewrap(org_id, cluster_id).await {
            Ok(keys) if !keys.is_empty() => keys,
            Ok(_) => break,
            Err(e) => {
                tracing::warn!(reason = e.reason(), cluster_id = %cluster_id, "cluster rewrap failed");
                break;
            }
        };
        state
            .db()
            .with_org(org_id, move |c| {
                Box::pin(async move { keep_keys(c, org_id, cluster_id, keys).await })
            })
            .await?;
    }
    Err(ApiError::new(
        Kind::Unavailable,
        "Locksmith could not prepare this cluster's secrets. Try again.",
    ))
}

/// Keeps the data keys the gateway sealed, and records each secret version the cluster gets for the first time.
async fn keep_keys(
    c: &mut PgConnection,
    org_id: Uuid,
    cluster_id: Uuid,
    keys: Vec<SealedKey>,
) -> Result<(), ApiError> {
    let row = sql::query(
        "SELECT id, name, project_id, environment_id, created_by, created_at, last_pulled_at \
         FROM kubernetes_clusters WHERE id = $1 AND removed_at IS NULL FOR SHARE",
    )
    .bind(cluster_id)
    .fetch_optional(&mut *c)
    .await?
    .ok_or_else(ApiError::not_found)?;
    let facts = facts(org_id, &from_row(&row)?);
    for k in keys {
        let version = i32::try_from(k.version).map_err(|_| ApiError::not_found())?;
        // Only a secret that is still in the cluster's environment; two pulls at once keep the first key.
        let n = sql::query(
            "INSERT INTO kubernetes_cluster_keys (org_id, cluster_id, secret_id, version, wrapped_dek) \
             SELECT $1, $2, s.id, $4, $5 FROM secrets s \
             WHERE s.org_id = $1 AND s.id = $3 AND s.environment_id = $6 AND s.kind <> 'honey' \
             ON CONFLICT DO NOTHING",
        )
        .bind(org_id)
        .bind(cluster_id)
        .bind(k.secret_id)
        .bind(version)
        .bind(&k.wrapped_dek)
        .bind(facts.environment_id)
        .execute(&mut *c)
        .await?
        .rows_affected();
        if n == 1 {
            audit::append(
                c,
                org_id,
                &audit::cluster_delivered(&facts, k.secret_id, version),
            )
            .await?;
        }
    }
    Ok(())
}

#[utoipa::path(
    get,
    path = "/internal/v1/kubernetes-clusters/{cluster_id}",
    operation_id = "get_kubernetes_cluster_rewrap_target",
    tag = "internal",
    summary = "The data keys a cluster still needs, for the gateway to seal to it (gateway only)",
    params(
        ("cluster_id" = Uuid, Path, description = "Cluster id"),
        ("X-Locksmith-Org" = Uuid, Header, description = "The org the gateway acts for"),
    ),
    responses(
        (status = 200, description = "The cluster's public key and at most 50 secret versions", body = ClusterRewrapTarget),
        (status = 404, description = "No such cluster in this org"),
    ),
    security(("service_token" = []))
)]
pub async fn rewrap_target(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
    ApiPath(cluster_id): ApiPath<Uuid>,
) -> Result<Json<ClusterRewrapTarget>, ApiError> {
    let org_id = org.org_id;
    let target = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                let public: Vec<u8> = sql::query_scalar(
                    "SELECT public_key FROM kubernetes_clusters \
                     WHERE id = $1 AND org_id = $2 AND removed_at IS NULL",
                )
                .bind(cluster_id)
                .bind(org_id)
                .fetch_optional(&mut *c)
                .await?
                .ok_or_else(ApiError::not_found)?;
                let mut secrets = Vec::new();
                for r in sql::query(CURRENT)
                    .bind(cluster_id)
                    .bind(org_id)
                    .fetch_all(&mut *c)
                    .await?
                {
                    if secrets.len() == MAX_KEYS {
                        break;
                    }
                    if !r.try_get::<bool, _>("sealed")? {
                        let version: i32 = r.try_get("version")?;
                        secrets.push(ClusterRewrapSecret {
                            secret_id: r.try_get("secret_id")?,
                            version: u32::try_from(version).map_err(|_| ApiError::not_found())?,
                        });
                    }
                }
                Ok::<_, ApiError>(ClusterRewrapTarget {
                    cluster_id,
                    public_key: B64.encode(public),
                    items: secrets,
                })
            })
        })
        .await?;
    Ok(Json(target))
}
