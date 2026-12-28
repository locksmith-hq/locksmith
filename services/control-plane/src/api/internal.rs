//! Service-to-service routes under `/internal/v1` (S3 design decision 2; S4 decision 4).
//!
//! The gateway fetches the stored envelope of one secret version here: the A0-7 ciphertext, the
//! KMS-wrapped DEK and the key id. None of it is plaintext, and the control plane cannot unwrap
//! the DEK (its KMS token may only encrypt, S2 decision 4), so this route returns no secret
//! value. It is reachable only with the gateway service token ([`ServiceOrgBinding`]), and the
//! read runs in a tenant transaction for the org the gateway names, so another org's secret is a
//! `404`, the same as one that does not exist.
//!
//! `GET /internal/v1/agents/{agent_id}/grants` gives the gateway an agent's unexpired grants
//! (ids, secret names and modes; never a value), so it can enforce them before any unwrap. The
//! same service token and org scoping apply. The gateway names the secrets a call uses (`secrets`), so an answer stays
//! small however many the agent may use; to show an agent its keys it reads pages (`limit`).
//!
//! `POST /internal/v1/audit/events` appends a relay event (`relay.attempt`, `relay.outcome`,
//! `relay.denied`, for Git `git.fetch`, `git.push`, `git.denied`, `credential.issued` for a
//! short-lived credential the agent MCP issued, and for AWS credential vending
//! `aws.credentials.issued`, `aws.credentials.denied`) to the org's audit ledger (S5 design decision 5). The body is typed end to
//! end: kinds, outcomes and methods are closed enums mapped to static codes, ids are UUIDs, the
//! host is validated as a bare host name or IP, and unknown fields are refused. There is no field
//! for a URL, path, query, header or body, so none of them can reach the ledger.

use std::collections::BTreeMap;

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use ls_audit::{Actor, Attrs, Code, Event, Host, Target, Text, attr, kind, outcome};
use serde::{Deserialize, Serialize};
use sqlx_core::sql_str::AssertSqlSafe;
use time::OffsetDateTime;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::agent_reach::{Reached, reached, reached_among};
use super::agent_sessions::{Said, SessionUse, tag_event};
use super::agents::{GrantMode, GrantScope};
use super::extract::{ApiJson, ApiPath, ApiQuery};
use super::responses::{InternalReadErrors, InternalWriteErrors};
use super::{exists_or_404, one};
use crate::agent_profile;
use crate::app::AppState;
use crate::auth::ServiceOrgBinding;
use crate::db::sql::{self, Row};
use crate::mcp_store;
use crate::problem::{ApiError, Kind, Problem};
use crate::public_id;

/// The stored envelope of one secret version. Ciphertext and a wrapped data key only: never the
/// value, and never an unwrapped key.
#[derive(Debug, Serialize, ToSchema)]
pub struct SecretVersionMaterial {
    pub secret_id: Uuid,
    pub version: u32,
    /// The KMS key the data key is wrapped under, e.g. `gateway:v1`.
    pub key_id: String,
    /// A0-7 ciphertext blob (header, nonce, ciphertext, tag), standard base64 with padding.
    #[schema(content_encoding = "base64")]
    pub ciphertext: String,
    /// A0-7 `dek-wrap` blob (the KMS-wrapped data key), standard base64 with padding.
    #[schema(content_encoding = "base64")]
    pub wrapped_dek: String,
    /// Only for a version sealed in the browser (t7, `wrapped_dek` alg_id 3): the environment seal key the data key
    /// was sealed to, with its private half still KMS-wrapped. The gateway unwraps that, then opens the data key.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seal_key: Option<SealKeyMaterial>,
}

/// The KMS-wrapped private half of an environment seal key (t7). Never the key itself.
#[derive(Debug, Serialize, ToSchema)]
pub struct SealKeyMaterial {
    /// The environment the key belongs to (the KMS binding's `secret_id`, at version 0).
    pub environment_id: Uuid,
    /// The KMS key the private half is wrapped under, e.g. `gateway:v1`.
    pub wrap_key_id: String,
    /// A0-7 `dek-wrap` blob of the private half (KMS-wrapped), standard base64 with padding.
    #[schema(content_encoding = "base64")]
    pub wrapped_key: String,
}

#[utoipa::path(
    get,
    path = "/internal/v1/secrets/{secret_id}/versions/{version}/material",
    operation_id = "get_secret_version_material",
    tag = "internal",
    summary = "Fetch the encrypted material of a secret version (gateway only; no plaintext)",
    params(
        ("secret_id" = Uuid, Path, description = "Secret id"),
        ("version" = u32, Path, description = "Version number, starting at 1", minimum = 1),
        ("X-Locksmith-Org" = Uuid, Header, description = "The org the gateway acts for"),
    ),
    responses(
        (status = 200, description = "Ciphertext, wrapped data key and key id", body = SecretVersionMaterial),
        InternalReadErrors,
    ),
    security(("service_token" = []))
)]
pub async fn material(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
    ApiPath((secret_id, version)): ApiPath<(Uuid, u32)>,
) -> Result<Json<SecretVersionMaterial>, ApiError> {
    // Stored versions are 1..=i32::MAX; anything else cannot exist.
    let stored = i32::try_from(version)
        .ok()
        .filter(|v| *v >= 1)
        .ok_or_else(ApiError::not_found)?;
    let org_id = org.org_id;
    // Security watch: a decoy's material is never served. The trip commits before the refusal.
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
                    ls_audit::Actor::Service(ls_audit::service::GATEWAY),
                    secret_id,
                    ls_audit::Code::new("material"),
                    crate::security::decoy::Touch::FollowUp { same_actor: false },
                )
                .await?;
                Ok(true)
            })
        })
        .await?;
    if decoy {
        tracing::warn!(secret_id = %secret_id, "decoy material refused");
        return Err(ApiError::forbidden());
    }
    let material = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                // RLS limits the read to the bound org; the explicit org_id is belt and braces.
                // A sealed version's key_id is `seal:<seal key id>`; its seal key must be the secret's environment's.
                // A connection's typed-in token (`integration_credentials`) is read the same way, as version 1 of its
                // id, with the seal key it names: the workspace's (bound to the org's id). An id is a secret's or a token's, never both (the token's
                // store refuses a secret's id), and a secret comes first. A token is served only to a connection
                // that names it, or to the check that runs just before one is saved: an unused one is never opened.
                // An MCP server's sign-in (provider `mcp`) is served the same way: to an account, a client or a check.
                let row = sql::query(AssertSqlSafe(format!(
                    "SELECT * FROM ( \
                       SELECT 0 AS pick, v.ciphertext, v.wrapped_dek, v.key_id, \
                            k.environment_id AS seal_environment_id, k.wrap_key_id AS seal_wrap_key_id, \
                            k.wrapped_private_key AS seal_wrapped_private_key \
                       FROM secret_versions v \
                       JOIN secrets s ON s.org_id = v.org_id AND s.id = v.secret_id \
                       LEFT JOIN environment_seal_keys k ON k.org_id = v.org_id \
                            AND k.environment_id = s.environment_id AND 'seal:' || k.id::text = v.key_id \
                       WHERE v.org_id = $1 AND v.secret_id = $2 AND v.version = $3 \
                       UNION ALL \
                       SELECT 1, t.ciphertext, t.wrapped_dek, t.key_id, \
                            COALESCE(k.environment_id, k.org_id), k.wrap_key_id, k.wrapped_private_key \
                       FROM integration_credentials t \
                       LEFT JOIN environment_seal_keys k ON k.org_id = t.org_id \
                            AND 'seal:' || k.id::text = t.key_id \
                       WHERE t.org_id = $1 AND t.id = $2 AND $3 = 1 \
                         AND (EXISTS (SELECT 1 FROM integration_connections n \
                                      WHERE n.org_id = t.org_id AND {conn_names}) \
                              OR EXISTS (SELECT 1 FROM integration_checks k \
                                      WHERE k.org_id = t.org_id AND k.created_at > now() - interval '2 minutes' \
                                        AND {check_names}) \
                              OR (t.provider = 'mcp' AND ( \
                                  EXISTS (SELECT 1 FROM mcp_server_accounts a \
                                          WHERE a.org_id = t.org_id AND a.credential_id = t.id) \
                                  OR EXISTS (SELECT 1 FROM mcp_oauth_clients o \
                                          WHERE o.org_id = t.org_id AND o.secret_credential_id = t.id) \
                                  OR EXISTS (SELECT 1 FROM mcp_server_checks h \
                                          WHERE h.org_id = t.org_id AND h.oauth_credential_id = t.id \
                                            AND h.created_at > now() - interval '2 minutes')))) \
                     ) m ORDER BY pick LIMIT 1",
                    conn_names = super::integrations::names_token("n.credentials"),
                    check_names = super::integrations::names_token("k.credentials"),
                )))
                .bind(org_id)
                .bind(secret_id)
                .bind(stored)
                .fetch_optional(c)
                .await?;
                one(row, |r| {
                    let ciphertext: Vec<u8> = r.try_get("ciphertext")?;
                    let wrapped_dek: Vec<u8> = r.try_get("wrapped_dek")?;
                    Ok(SecretVersionMaterial {
                        secret_id,
                        version,
                        key_id: r.try_get("key_id")?,
                        ciphertext: STANDARD.encode(ciphertext),
                        wrapped_dek: STANDARD.encode(wrapped_dek),
                        seal_key: match r.try_get::<Option<Uuid>, _>("seal_environment_id")? {
                            Some(environment_id) => Some(SealKeyMaterial {
                                environment_id,
                                wrap_key_id: r.try_get("seal_wrap_key_id")?,
                                wrapped_key: STANDARD
                                    .encode(r.try_get::<Vec<u8>, _>("seal_wrapped_private_key")?),
                            }),
                            None => None,
                        },
                    })
                })
            })
        })
        .await?;
    // Ids only: never the material.
    tracing::info!(
        secret_id = %secret_id,
        version = version,
        "secret version material served"
    );
    Ok(Json(material))
}

/// One unexpired grant, as the gateway needs it. Ids, a name and a mode: never a value.
#[derive(Debug, Serialize, ToSchema)]
pub struct ActiveGrant {
    pub grant_id: Uuid,
    pub secret_id: Uuid,
    /// The secret's public id (`sec_...`): what an agent and its user see and type.
    pub secret_public_id: String,
    pub secret_name: String,
    /// The secret's project and environment, by name, so two keys with one name can be told apart.
    pub project_name: String,
    pub environment_name: String,
    pub mode: GrantMode,
    /// The allow-list of a `delegate` grant; `null` for `relay`.
    pub scope: Option<GrantScope>,
    /// `null` when the grant does not expire. The gateway must still refuse it at or after this
    /// time, even while cached.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub expires_at: Option<OffsetDateTime>,
    /// The secret's newest version, so an agent can relay without naming one; `null` when the
    /// secret has no version yet.
    pub current_version: Option<i32>,
    /// Limits every call through this grant must pass (agent data model v2, V5): the agent's own, then the
    /// grant's, each present only when set. The gateway checks each and the strictest decides.
    #[schema(value_type = Vec<ls_agent_token::limits::Limits>)]
    pub limits: Vec<ls_agent_token::limits::Limits>,
    /// How many of `limits`, from the front, are the agent's own (0 or 1). The gateway counts their rates by
    /// agent, whichever key the agent reaches, and the grant's by grant.
    pub agent_docs: usize,
    /// The grant each of the other `limits` is on, in the same order. An owner's or admin's limits on a whole
    /// environment or project also hold for a key in it that the agent has a grant of its own on.
    /// Limits of the key's environment have the environment's id here.
    pub limit_grants: Vec<Uuid>,
}

/// An agent's unexpired grants at the time of the request.
#[derive(Debug, Serialize, ToSchema)]
pub struct AgentGrantSet {
    pub agent_id: Uuid,
    pub items: Vec<ActiveGrant>,
}

/// One key an agent may use, to show it. It leaves out the grant's scope and limits, so it cannot stand in for an
/// [`ActiveGrant`] when a call is checked.
#[derive(Debug, Serialize, ToSchema)]
pub struct ListedGrant {
    pub grant_id: Uuid,
    pub secret_id: Uuid,
    /// The secret's public id (`sec_...`).
    pub secret_public_id: String,
    pub secret_name: String,
    pub project_name: String,
    pub environment_name: String,
    pub mode: GrantMode,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub expires_at: Option<OffsetDateTime>,
    pub current_version: Option<i32>,
}

/// One page of the keys an agent may use now, by secret.
#[derive(Debug, Serialize, ToSchema)]
pub struct AgentGrantPage {
    pub agent_id: Uuid,
    pub items: Vec<ListedGrant>,
    /// The `after` of the next page; absent on the last one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
}

/// The answer to each way of asking: whole grants, or a page to show.
#[derive(Debug, Serialize, ToSchema)]
#[serde(untagged)]
pub enum AgentGrantAnswer {
    Set(AgentGrantSet),
    Page(AgentGrantPage),
}

/// The most secrets one read of `secrets` names.
const MAX_ASKED_SECRETS: usize = 100;
/// The most grants in one page.
const MAX_GRANT_PAGE: usize = 1000;

/// What to read. With none of them (a gateway older than these) the answer is every grant, whole.
#[derive(Debug, Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct AgentGrantParams {
    /// Only the grants on these secrets: ids or public ids (`sec_...`), separated by commas, at most 100. One the
    /// agent may not use, or that does not exist, is left out. Not together with `limit`.
    secrets: Option<String>,
    /// A page of at most this many grants (1 to 1000), without their scope and limits.
    limit: Option<usize>,
    /// The `next` of the previous page.
    after: Option<String>,
}

/// Where a page ended: base64url of the secret and whether its `delegate` grant was the last one sent.
type PageEnd = (Uuid, bool);

fn page_key(g: &Reached) -> PageEnd {
    (g.secret_id, g.mode == GrantMode::Delegate)
}

fn page_cursor((secret, delegate): PageEnd) -> String {
    let mut bytes = secret.as_bytes().to_vec();
    bytes.push(u8::from(delegate));
    URL_SAFE_NO_PAD.encode(bytes)
}

fn read_page_cursor(cursor: &str) -> Option<PageEnd> {
    let bytes: [u8; 17] = URL_SAFE_NO_PAD.decode(cursor).ok()?.try_into().ok()?;
    let (secret, mode) = bytes.split_at(16);
    Some((Uuid::from_slice(secret).ok()?, mode == [1]))
}

/// What [`AgentGrantParams`] asks for.
enum Asked {
    All,
    Secrets {
        ids: Vec<Uuid>,
        public: Vec<String>,
    },
    Page {
        limit: usize,
        after: Option<PageEnd>,
    },
}

impl AgentGrantParams {
    fn read(self) -> Result<Asked, ApiError> {
        match (self.secrets, self.limit, self.after) {
            (None, None, None) => Ok(Asked::All),
            (Some(names), None, None) => {
                let (mut ids, mut public) = (Vec::new(), Vec::new());
                for name in names.split(',') {
                    if let Ok(id) = Uuid::parse_str(name) {
                        ids.push(id);
                    } else if public_id::Kind::Secret.is(name) {
                        public.push(name.to_owned());
                    } else {
                        return Err(ApiError::validation("`secrets` holds ids of secrets"));
                    }
                }
                if ids.len() + public.len() > MAX_ASKED_SECRETS {
                    return Err(ApiError::validation(format!(
                        "`secrets` names at most {MAX_ASKED_SECRETS} secrets"
                    )));
                }
                Ok(Asked::Secrets { ids, public })
            }
            (None, Some(limit), after) if (1..=MAX_GRANT_PAGE).contains(&limit) => {
                let after = after
                    .map(|a| read_page_cursor(&a))
                    .map(|end| end.ok_or_else(|| ApiError::validation("invalid `after`")))
                    .transpose()?;
                Ok(Asked::Page { limit, after })
            }
            (None, Some(_), _) => Err(ApiError::validation(format!(
                "`limit` must be between 1 and {MAX_GRANT_PAGE}"
            ))),
            _ => Err(ApiError::validation(
                "`secrets` goes alone, and `after` with `limit`",
            )),
        }
    }
}

/// A secret as the grant reads name it.
struct SecretFacts {
    public_id: String,
    name: String,
    project_name: String,
    environment_name: String,
    current_version: Option<i32>,
}

async fn facts_of(
    c: &mut sql::PgConnection,
    secrets: &[Uuid],
) -> Result<BTreeMap<Uuid, SecretFacts>, ApiError> {
    let rows = sql::query(
        "SELECT s.id, s.public_id, s.name, pr.name AS project_name, en.name AS environment_name, \
           (SELECT max(v.version) FROM secret_versions v WHERE v.secret_id = s.id) AS current_version \
         FROM secrets s \
         JOIN projects pr ON pr.org_id = s.org_id AND pr.id = s.project_id \
         JOIN environments en ON en.org_id = s.org_id AND en.id = s.environment_id \
         WHERE s.id = ANY($1)",
    )
    .bind(secrets)
    .fetch_all(c)
    .await?;
    rows.iter()
        .map(|r| {
            Ok((
                r.try_get("id")?,
                SecretFacts {
                    public_id: r.try_get("public_id")?,
                    name: r.try_get("name")?,
                    project_name: r.try_get("project_name")?,
                    environment_name: r.try_get("environment_name")?,
                    current_version: r.try_get("current_version")?,
                },
            ))
        })
        .collect()
}

#[utoipa::path(
    get,
    path = "/internal/v1/agents/{agent_id}/grants",
    operation_id = "get_internal_agent_grants",
    tag = "internal",
    summary = "List an agent's unexpired grants (gateway only)",
    description = "The gateway calls this with the agent id and org id from a verified agent token. An agent that does not exist in the org (deleted, or another org's) is a `404`. To check a call it names the secrets the call uses (`secrets`); to show an agent its keys it reads pages (`limit`, `after`).",
    params(
        AgentGrantParams,
        ("agent_id" = Uuid, Path, description = "Agent id (the token's `sub`)"),
        ("X-Locksmith-Org" = Uuid, Header, description = "The agent's org (the token's `org`)"),
    ),
    responses(
        (status = 200, description = "Unexpired grants", body = AgentGrantAnswer),
        InternalReadErrors,
    ),
    security(("service_token" = []))
)]
pub async fn agent_grants(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
    ApiPath(agent_id): ApiPath<Uuid>,
    ApiQuery(params): ApiQuery<AgentGrantParams>,
) -> Result<Json<AgentGrantAnswer>, ApiError> {
    let asked = params.read()?;
    let source = state.project_access();
    let org_id = org.org_id;
    let answer = state
        .db()
        .with_org(org.org_id, move |c| {
            Box::pin(async move {
                exists_or_404(
                    &mut *c,
                    sql::query_scalar("SELECT 1 FROM agents WHERE id = $1").bind(agent_id),
                )
                .await?;
                // A person's agent gets what its person may use now (GP-2, DM-3): role changes, new secrets and
                // policy changes reach the gateway within its grant cache.
                let among = match asked {
                    Asked::All => None,
                    Asked::Secrets { mut ids, public } => {
                        if !public.is_empty() {
                            let named: Vec<Uuid> = sql::query_scalar(
                                "SELECT id FROM secrets WHERE public_id = ANY($1)",
                            )
                            .bind(&public)
                            .fetch_all(&mut *c)
                            .await?;
                            ids.extend(named);
                        }
                        Some(ids)
                    }
                    Asked::Page { limit, after } => {
                        let reached = reached(c, source, org_id, agent_id).await?;
                        return grant_page(c, agent_id, reached, limit, after)
                            .await
                            .map(AgentGrantAnswer::Page);
                    }
                };
                let reached = reached_among(c, source, org_id, agent_id, among.as_deref()).await?;
                grant_set(c, agent_id, reached)
                    .await
                    .map(AgentGrantAnswer::Set)
            })
        })
        .await?;
    let grants = match &answer {
        AgentGrantAnswer::Set(s) => s.items.len(),
        AgentGrantAnswer::Page(p) => p.items.len(),
    };
    tracing::info!(agent_id = %agent_id, grants, "agent grants served");
    Ok(Json(answer))
}

/// The grants whole, as a call is checked against them.
async fn grant_set(
    c: &mut sql::PgConnection,
    agent_id: Uuid,
    reached: Vec<Reached>,
) -> Result<AgentGrantSet, ApiError> {
    let agent_limits: Option<String> =
        sql::query_scalar("SELECT limits::text FROM agents WHERE id = $1")
            .bind(agent_id)
            .fetch_one(&mut *c)
            .await?;
    let agent_limits: Option<ls_agent_token::limits::Limits> = agent_limits
        .map(|t| serde_json::from_str(&t))
        .transpose()
        .map_err(|_| ApiError::bare(Kind::Internal))?;
    let secrets: Vec<Uuid> = reached.iter().map(|g| g.secret_id).collect();
    let facts = facts_of(c, &secrets).await?;
    let items = reached
        .into_iter()
        .filter_map(|g| {
            let f = facts.get(&g.secret_id)?;
            let (limit_grants, limits): (Vec<Uuid>, Vec<_>) = g.limits.into_iter().unzip();
            Some(ActiveGrant {
                grant_id: g.grant_id,
                secret_id: g.secret_id,
                secret_public_id: f.public_id.clone(),
                secret_name: f.name.clone(),
                project_name: f.project_name.clone(),
                environment_name: f.environment_name.clone(),
                mode: g.mode,
                scope: g.scope,
                expires_at: g.expires_at,
                current_version: f.current_version,
                limits: agent_limits.iter().cloned().chain(limits).collect(),
                agent_docs: usize::from(agent_limits.is_some()),
                limit_grants,
            })
        })
        .collect();
    Ok(AgentGrantSet { agent_id, items })
}

/// The `limit` grants after `after`, by secret.
async fn grant_page(
    c: &mut sql::PgConnection,
    agent_id: Uuid,
    mut reached: Vec<Reached>,
    limit: usize,
    after: Option<PageEnd>,
) -> Result<AgentGrantPage, ApiError> {
    reached.retain(|g| after.is_none_or(|end| page_key(g) > end));
    reached.sort_by_key(page_key);
    let more = reached.len() > limit;
    reached.truncate(limit);
    let next = reached
        .last()
        .filter(|_| more)
        .map(|g| page_cursor(page_key(g)));
    let secrets: Vec<Uuid> = reached.iter().map(|g| g.secret_id).collect();
    let facts = facts_of(c, &secrets).await?;
    let items = reached
        .into_iter()
        .filter_map(|g| {
            let f = facts.get(&g.secret_id)?;
            Some(ListedGrant {
                grant_id: g.grant_id,
                secret_id: g.secret_id,
                secret_public_id: f.public_id.clone(),
                secret_name: f.name.clone(),
                project_name: f.project_name.clone(),
                environment_name: f.environment_name.clone(),
                mode: g.mode,
                expires_at: g.expires_at,
                current_version: f.current_version,
            })
        })
        .collect();
    Ok(AgentGrantPage {
        agent_id,
        items,
        next,
    })
}

/// The kind of a relay event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, ToSchema)]
pub enum RelayEventKind {
    /// Written before the key unwrap; outcome `pending`.
    #[serde(rename = "relay.attempt")]
    Attempt,
    /// Written after the upstream call; any outcome but `pending`.
    #[serde(rename = "relay.outcome")]
    Outcome,
    /// A refused call; outcome `denied`, `no_grant`, `grants_unavailable` or `denied_address`.
    #[serde(rename = "relay.denied")]
    Denied,
    /// A completed Git clone or fetch through `/git/...` (D1); any outcome but `pending` and the
    /// denials. One event per call, no attempt.
    #[serde(rename = "git.fetch")]
    GitFetch,
    /// A completed Git push through `/git/...` (D1); same outcomes as `git.fetch`.
    #[serde(rename = "git.push")]
    GitPush,
    /// A refused Git call; outcome `denied`, `grants_unavailable`, `no_grant` or `denied_address`.
    #[serde(rename = "git.denied")]
    GitDenied,
    /// Short-lived AWS credentials issued (D2); outcome `ok`, with `region` and `duration_secs`.
    #[serde(rename = "aws.credentials.issued")]
    AwsIssued,
    /// A refused or failed AWS credential request (D2); any outcome but `pending` and `ok`, with
    /// `region`.
    #[serde(rename = "aws.credentials.denied")]
    AwsDenied,
    /// A Google Cloud access token handed to an agent; outcome `ok`, with `duration_secs`.
    #[serde(rename = "gcp.credentials.issued")]
    GcpIssued,
    /// A refused or failed request for one; any outcome but `pending` and `ok`.
    #[serde(rename = "gcp.credentials.denied")]
    GcpDenied,
    /// The gateway signed an agent's login to an SSH server; outcome `ok`, with `host` and `port`. Written before the
    /// signature is answered. The commands run in it are not seen.
    #[serde(rename = "ssh.login.signed")]
    SshSigned,
    /// A login that was not signed; any outcome but `pending` and `ok`.
    #[serde(rename = "ssh.login.denied")]
    SshDenied,
    /// A refused Postgres session on the gateway's pg listener (D3); a denial outcome, or
    /// `upstream_unreachable`, `material_error` or `decrypt_failed` (refused before any upstream
    /// connect).
    #[serde(rename = "db.session.denied")]
    DbSessionDenied,
    /// A relayed Postgres session was established (D3); outcome `ok`.
    #[serde(rename = "db.session.opened")]
    DbSessionOpened,
    /// A relayed Postgres session ended (D3); outcome `ok`, with `reason`, `duration_ms`,
    /// `bytes_in` and `bytes_out` (and `attempt_id`: the `db.session.opened` event's id).
    #[serde(rename = "db.session.closed")]
    DbSessionClosed,
    /// The gateway issued a short-lived credential scoped to the secret (m1-remote-mcp task 3.3,
    /// decision H1-2); outcome `ok`, with `credential_id` and `expires_at`. Written before the
    /// credential is usable, so a failed append means nothing was issued.
    #[serde(rename = "credential.issued")]
    CredentialIssued,
}

impl RelayEventKind {
    fn code(self) -> Code {
        match self {
            Self::Attempt => kind::RELAY_ATTEMPT,
            Self::Outcome => kind::RELAY_OUTCOME,
            Self::Denied => kind::RELAY_DENIED,
            Self::GitFetch => kind::GIT_FETCH,
            Self::GitPush => kind::GIT_PUSH,
            Self::GitDenied => kind::GIT_DENIED,
            Self::AwsIssued => kind::AWS_CREDENTIALS_ISSUED,
            Self::AwsDenied => kind::AWS_CREDENTIALS_DENIED,
            Self::GcpIssued => kind::GCP_CREDENTIALS_ISSUED,
            Self::GcpDenied => kind::GCP_CREDENTIALS_DENIED,
            Self::SshSigned => kind::SSH_LOGIN_SIGNED,
            Self::SshDenied => kind::SSH_LOGIN_DENIED,
            Self::DbSessionDenied => kind::DB_SESSION_DENIED,
            Self::DbSessionOpened => kind::DB_SESSION_OPENED,
            Self::DbSessionClosed => kind::DB_SESSION_CLOSED,
            Self::CredentialIssued => kind::CREDENTIAL_ISSUED,
        }
    }

    fn is_aws(self) -> bool {
        matches!(self, Self::AwsIssued | Self::AwsDenied)
    }

    /// Credentials of a cloud, handed to the agent or refused.
    fn is_cloud(self) -> bool {
        self.is_aws() || matches!(self, Self::GcpIssued | Self::GcpDenied)
    }
}

/// The outcome of a relay event (the gateway's outcome codes, plus `pending` for an attempt).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RelayOutcome {
    Pending,
    Ok,
    NoGrant,
    GrantsUnavailable,
    Denied,
    DeniedAddress,
    MaterialError,
    DecryptFailed,
    CredentialUnavailable,
    InjectFailed,
    UpstreamUnreachable,
    UpstreamTimeout,
    UpstreamError,
    RedactionFailed,
}

impl RelayOutcome {
    fn code(self) -> Code {
        match self {
            Self::Pending => outcome::PENDING,
            Self::Ok => outcome::OK,
            Self::NoGrant => Code::new("no_grant"),
            Self::GrantsUnavailable => Code::new("grants_unavailable"),
            Self::Denied => outcome::DENIED,
            Self::DeniedAddress => Code::new("denied_address"),
            Self::MaterialError => Code::new("material_error"),
            Self::DecryptFailed => Code::new("decrypt_failed"),
            Self::CredentialUnavailable => Code::new("credential_unavailable"),
            Self::InjectFailed => Code::new("inject_failed"),
            Self::UpstreamUnreachable => Code::new("upstream_unreachable"),
            Self::UpstreamTimeout => Code::new("upstream_timeout"),
            Self::UpstreamError => Code::new("upstream_error"),
            Self::RedactionFailed => Code::new("redaction_failed"),
        }
    }

    fn is_denial(self) -> bool {
        matches!(
            self,
            Self::Denied | Self::NoGrant | Self::GrantsUnavailable | Self::DeniedAddress
        )
    }
}

/// Why a relayed Postgres session ended (`db.session.closed`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SessionCloseReason {
    /// The client disconnected.
    ClientClosed,
    /// The upstream database closed the connection.
    UpstreamClosed,
    /// The grant behind the session was revoked or expired.
    Revoked,
    /// The agent token expired.
    Expired,
    /// The relay failed before or during the session.
    Error,
}

impl SessionCloseReason {
    fn code(self) -> Code {
        match self {
            Self::ClientClosed => Code::new("client_closed"),
            Self::UpstreamClosed => Code::new("upstream_closed"),
            Self::Revoked => Code::new("revoked"),
            Self::Expired => Code::new("expired"),
            Self::Error => Code::new("error"),
        }
    }
}

/// The upstream request method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(rename_all = "UPPERCASE")]
pub enum RelayMethod {
    Get,
    Head,
    Post,
    Put,
    Patch,
    Delete,
    Options,
}

impl RelayMethod {
    fn code(self) -> Code {
        match self {
            Self::Get => Code::new("get"),
            Self::Head => Code::new("head"),
            Self::Post => Code::new("post"),
            Self::Put => Code::new("put"),
            Self::Patch => Code::new("patch"),
            Self::Delete => Code::new("delete"),
            Self::Options => Code::new("options"),
        }
    }
}

/// Which network a relayed call went to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RelayNetwork {
    /// One of the self-hosted install's internal hosts (`LOCKSMITH_GATEWAY_INTERNAL_HOSTS`).
    Internal,
}

impl RelayNetwork {
    fn code(self) -> Code {
        match self {
            Self::Internal => Code::new("internal"),
        }
    }
}

/// What refused a relayed call, when `denied` alone does not say it: the error slug the agent got.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RelayRefusal {
    /// A limit of the grant or the agent does not allow the call.
    LimitDenied,
    /// The limit's rate is used up.
    RateLimited,
    /// The call waits for a person's approval.
    ApprovalRequired,
    /// A person denied the call.
    ApprovalDenied,
    /// Too many approvals are open.
    ApprovalsBusy,
    /// A production secret with no binding yet.
    BindingRequired,
    /// The first-use binding could not be written.
    BindingUnavailable,
    /// The agent reached an SSH server with another key than the saved one, or one that did not prove it has it.
    HostKeyMismatch,
    /// The agent logs in as another user than the saved one.
    UserNotAllowed,
    /// What the agent asked to have signed is not a login on its own connection.
    NotALogin,
}

impl RelayRefusal {
    fn code(self) -> Code {
        match self {
            Self::LimitDenied => Code::new("limit_denied"),
            Self::RateLimited => Code::new("rate_limited"),
            Self::ApprovalRequired => Code::new("approval_required"),
            Self::ApprovalDenied => Code::new("approval_denied"),
            Self::ApprovalsBusy => Code::new("approvals_busy"),
            Self::BindingRequired => Code::new("binding_required"),
            Self::BindingUnavailable => Code::new("binding_unavailable"),
            Self::HostKeyMismatch => Code::new("host_key_mismatch"),
            Self::UserNotAllowed => Code::new("user_not_allowed"),
            Self::NotALogin => Code::new("not_a_login"),
        }
    }
}

/// One relay event from the gateway. Ids, codes, a host and numbers only: there is no field
/// for a URL, path, query string, header, body or value.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewRelayEvent {
    pub kind: RelayEventKind,
    pub outcome: RelayOutcome,
    /// The agent whose verified token made the call (the event's actor).
    pub agent_id: Uuid,
    /// The secret the call used (the event's target).
    pub secret_id: Uuid,
    #[schema(minimum = 1)]
    pub version: Option<u32>,
    pub method: Option<RelayMethod>,
    /// Upstream host name or IP literal only (an IPv6 address in brackets); no port, path or
    /// query.
    pub host: Option<String>,
    /// Upstream port, when the URL names one explicitly.
    pub port: Option<u16>,
    /// Upstream HTTP status, when a response was received.
    #[schema(minimum = 100, maximum = 599)]
    pub status: Option<u16>,
    /// Links the `relay.outcome` event to its `relay.attempt` event (the `id` the attempt's
    /// append returned). Required for `relay.outcome`, and its idempotency key: an outcome
    /// resent for the same attempt returns the stored event instead of appending another.
    pub attempt_id: Option<Uuid>,
    /// Why the session ended; required for `db.session.closed`, refused elsewhere.
    pub reason: Option<SessionCloseReason>,
    /// Session length in milliseconds (`db.session.closed` only).
    pub duration_ms: Option<u64>,
    /// Bytes relayed client to upstream (`db.session.closed` only).
    pub bytes_in: Option<u64>,
    /// Bytes relayed upstream to client (`db.session.closed` only).
    pub bytes_out: Option<u64>,
    /// The id of the short-lived credential (`credential.issued` only; never the credential).
    pub credential_id: Option<Uuid>,
    /// When the short-lived credential expires, Unix seconds (`credential.issued` only).
    pub expires_at: Option<i64>,
    /// AWS region of the binding (`aws.credentials.*` only, required there), e.g. `us-east-1`.
    pub region: Option<String>,
    /// Lifetime of the credentials (`aws.credentials.*` and `gcp.credentials.*` only; required for `issued`).
    #[schema(minimum = 900, maximum = 3600)]
    pub duration_secs: Option<u32>,
    /// The verified agent token's `jti`. This and the two below say which session the event is
    /// tagged with (`session_id`). The ledger gets the session's id only.
    pub token_jti: Option<Uuid>,
    /// The agent's own id of the conversation, when the call said it.
    #[schema(max_length = 200)]
    pub conversation: Option<String>,
    /// The agent's id of the call, when the call said that alone.
    #[schema(max_length = 200)]
    pub call_id: Option<String>,
    /// `internal` when the upstream is one of a self-hosted install's internal hosts. Only with
    /// `host`.
    pub network: Option<RelayNetwork>,
    /// What refused the call (`relay.denied`, `git.denied` and `ssh.login.denied` with outcome `denied` only). Without it the URL's host is not the
    /// secret's.
    pub refused_by: Option<RelayRefusal>,
    /// The approval that let it through (`apv_...`; for `relay.attempt`, `relay.outcome`, `git.push`,
    /// `db.session.opened`, `aws.credentials.issued`, `gcp.credentials.issued` and `ssh.login.signed`): the event then
    /// names it (`request_id`) and who gave it (`approved_by`).
    pub approval_id: Option<String>,
}

impl RelayEventKind {
    /// The session kind the gateway notes this kind of use under.
    fn session_kind(self) -> &'static str {
        match self {
            Self::Attempt | Self::Outcome | Self::Denied => "http",
            Self::GitFetch | Self::GitPush | Self::GitDenied => "git",
            Self::AwsIssued | Self::AwsDenied => "aws",
            Self::GcpIssued | Self::GcpDenied => "gcp",
            Self::SshSigned | Self::SshDenied => "ssh",
            Self::DbSessionDenied | Self::DbSessionOpened | Self::DbSessionClosed => "pg",
            Self::CredentialIssued => "mcp",
        }
    }
}

impl RelayEventKind {
    /// An agent used the secret: the gateway is about to send it, or sent it, upstream. Denials and outcomes are not
    /// a new use.
    fn uses_secret(self) -> bool {
        matches!(
            self,
            Self::Attempt
                | Self::GitFetch
                | Self::GitPush
                | Self::AwsIssued
                | Self::GcpIssued
                | Self::SshSigned
                | Self::DbSessionOpened
        )
    }
}

/// Set the secret's `last_used_at` (migration 0062), at most once a minute so a busy secret costs one write a minute.
/// A row another write holds is skipped rather than waited for.
async fn mark_used(c: &mut sql::PgConnection, secret_id: Uuid) -> sql::Result<()> {
    sql::query(
        "UPDATE secrets SET last_used_at = now() WHERE id = (\
           SELECT id FROM secrets WHERE id = $1 \
           AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute') \
           FOR UPDATE SKIP LOCKED)",
    )
    .bind(secret_id)
    .execute(c)
    .await?;
    Ok(())
}

/// Set the MCP server's `last_used_at` (migration 0165), at most once a minute and never waiting, as [`mark_used`].
async fn mark_mcp_server_used(
    c: &mut sql::PgConnection,
    org_id: Uuid,
    slug: &str,
) -> sql::Result<()> {
    sql::query(
        "UPDATE mcp_servers SET last_used_at = now() WHERE id = (\
           SELECT id FROM mcp_servers WHERE org_id = $1 AND slug = $2 \
           AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute') \
           FOR UPDATE SKIP LOCKED)",
    )
    .bind(org_id)
    .bind(slug)
    .execute(c)
    .await?;
    Ok(())
}

impl NewRelayEvent {
    /// The session the event belongs to: the secret's, or the agent MCP endpoint's for a
    /// credential issued by an MCP tool.
    fn session_use(&self) -> SessionUse {
        match self.kind {
            RelayEventKind::CredentialIssued => SessionUse::mcp(),
            k => SessionUse::secret(k.session_kind(), self.secret_id),
        }
    }
}

/// Name the approval that let the call through, and who gave it. Only an approval of this agent that somebody gave is
/// named; the call has been let through by then, so anything else is logged and the event recorded without it.
async fn name_approval(
    c: &mut sql::PgConnection,
    agent_id: Uuid,
    approval: &str,
    event: &mut Event,
) -> sql::Result<()> {
    let given: Option<(Uuid, Option<Uuid>)> = sql::query_as(
        "SELECT id, decided_by FROM agent_approvals \
         WHERE public_id = $1 AND agent_id = $2 AND state = 'approved'",
    )
    .bind(approval)
    .bind(agent_id)
    .fetch_optional(c)
    .await?;
    let Some((id, by)) = given else {
        tracing::warn!("a relayed call names an approval nobody gave");
        return Ok(());
    };
    let mut attrs = std::mem::take(&mut event.attrs).id(attr::REQUEST_ID, id);
    if let Some(by) = by {
        attrs = attrs.id(attr::APPROVED_BY, by);
    }
    event.attrs = attrs;
    Ok(())
}

/// An AWS region code: lowercase letters, digits and inner hyphens.
fn valid_region(r: &str) -> bool {
    !r.is_empty()
        && r.len() <= 32
        && !r.starts_with('-')
        && !r.ends_with('-')
        && r.contains('-')
        && r.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

impl NewRelayEvent {
    /// The ledger event, or a `400` naming the field that is not allowed.
    fn into_event(self) -> Result<Event, ApiError> {
        let ok = match self.kind {
            RelayEventKind::Attempt => self.outcome == RelayOutcome::Pending,
            RelayEventKind::Outcome => self.outcome != RelayOutcome::Pending,
            RelayEventKind::GitFetch | RelayEventKind::GitPush => {
                self.outcome != RelayOutcome::Pending && !self.outcome.is_denial()
            }
            RelayEventKind::Denied | RelayEventKind::GitDenied => self.outcome.is_denial(),
            RelayEventKind::AwsIssued | RelayEventKind::GcpIssued | RelayEventKind::SshSigned => {
                self.outcome == RelayOutcome::Ok
            }
            RelayEventKind::AwsDenied | RelayEventKind::GcpDenied | RelayEventKind::SshDenied => {
                !matches!(self.outcome, RelayOutcome::Ok | RelayOutcome::Pending)
            }
            RelayEventKind::DbSessionDenied => {
                self.outcome.is_denial()
                    || matches!(
                        self.outcome,
                        RelayOutcome::UpstreamUnreachable
                            | RelayOutcome::MaterialError
                            | RelayOutcome::DecryptFailed
                    )
            }
            RelayEventKind::DbSessionOpened | RelayEventKind::DbSessionClosed => {
                self.outcome == RelayOutcome::Ok
            }
            RelayEventKind::CredentialIssued => self.outcome == RelayOutcome::Ok,
        };
        if !ok {
            return Err(ApiError::validation("`outcome` does not fit `kind`"));
        }
        let closed = self.kind == RelayEventKind::DbSessionClosed;
        if closed != self.reason.is_some() {
            return Err(ApiError::validation(
                "`reason` is required for `db.session.closed` and refused otherwise",
            ));
        }
        if !closed
            && (self.duration_ms.is_some() || self.bytes_in.is_some() || self.bytes_out.is_some())
        {
            return Err(ApiError::validation(
                "`duration_ms`, `bytes_in` and `bytes_out` are for `db.session.closed` only",
            ));
        }
        if self.refused_by.is_some()
            && (!matches!(
                self.kind,
                RelayEventKind::Denied | RelayEventKind::GitDenied | RelayEventKind::SshDenied
            ) || self.outcome != RelayOutcome::Denied)
        {
            return Err(ApiError::validation(
                "`refused_by` is for `relay.denied`, `git.denied` and `ssh.login.denied` with outcome `denied` only",
            ));
        }
        if self.approval_id.is_some()
            && !matches!(
                self.kind,
                RelayEventKind::Attempt
                    | RelayEventKind::Outcome
                    | RelayEventKind::GitPush
                    | RelayEventKind::DbSessionOpened
                    | RelayEventKind::AwsIssued
                    | RelayEventKind::GcpIssued
                    | RelayEventKind::SshSigned
            )
        {
            return Err(ApiError::validation(
                "`approval_id` is for a use of a secret, not for this kind",
            ));
        }
        // An issue names the credential and its expiry and nothing about an upstream call; no
        // other kind carries either field.
        if self.kind == RelayEventKind::CredentialIssued {
            if self.credential_id.is_none() || self.expires_at.is_none() {
                return Err(ApiError::validation(
                    "`credential.issued` needs `credential_id` and `expires_at`",
                ));
            }
            if self.method.is_some()
                || self.host.is_some()
                || self.port.is_some()
                || self.status.is_some()
                || self.attempt_id.is_some()
            {
                return Err(ApiError::validation(
                    "`credential.issued` takes no upstream fields",
                ));
            }
        } else if self.credential_id.is_some() || self.expires_at.is_some() {
            return Err(ApiError::validation(
                "`credential_id` and `expires_at` are for `credential.issued` only",
            ));
        }
        let mut attrs = Attrs::new();
        if self.kind.is_cloud() {
            // Binding, region (AWS), duration and outcome only.
            if self.version.is_some()
                || self.method.is_some()
                || self.network.is_some()
                || self.host.is_some()
                || self.port.is_some()
                || self.status.is_some()
                || self.attempt_id.is_some()
            {
                return Err(ApiError::validation(
                    "`aws.credentials.*` and `gcp.credentials.*` take only `region` and `duration_secs`",
                ));
            }
            if self.kind.is_aws() {
                let region = self
                    .region
                    .as_deref()
                    .filter(|r| valid_region(r))
                    .and_then(|r| Host::parse(r).ok())
                    .ok_or_else(|| ApiError::validation("`region` must be an AWS region code"))?;
                attrs = attrs.host(attr::REGION, region);
            } else if self.region.is_some() {
                return Err(ApiError::validation(
                    "`region` is for `aws.credentials.*` only",
                ));
            }
            // AWS has a shortest session. A Google token lasts as little as its grant says.
            let shortest = if self.kind.is_aws() { 900 } else { 1 };
            match self.duration_secs {
                Some(d) if (shortest..=3600).contains(&d) => {
                    attrs = attrs.int(attr::DURATION_SECS, i64::from(d));
                }
                Some(_) => {
                    return Err(ApiError::validation(
                        "`duration_secs` must be 900 to 3600, or 1 to 3600 for Google Cloud",
                    ));
                }
                None if matches!(
                    self.kind,
                    RelayEventKind::AwsIssued | RelayEventKind::GcpIssued
                ) =>
                {
                    return Err(ApiError::validation(
                        "credentials that were issued need `duration_secs`",
                    ));
                }
                None => {}
            }
            return Ok(Event {
                kind: self.kind.code(),
                actor: Actor::Agent(self.agent_id),
                target: Some(Target::Secret(self.secret_id)),
                outcome: self.outcome.code(),
                attrs,
            });
        }
        if self.region.is_some() || self.duration_secs.is_some() {
            return Err(ApiError::validation(
                "`region` and `duration_secs` are for `aws.credentials.*` and `gcp.credentials.*` only",
            ));
        }
        if matches!(
            self.kind,
            RelayEventKind::SshSigned | RelayEventKind::SshDenied
        ) && (self.host.is_none()
            || self.method.is_some()
            || self.status.is_some()
            || self.attempt_id.is_some())
        {
            return Err(ApiError::validation(
                "`ssh.login.*` needs `host` and takes no `method`, `status` or `attempt_id`",
            ));
        }
        // The outcome is idempotent on its attempt (design decision 5), so it must name one.
        if self.kind == RelayEventKind::Outcome && self.attempt_id.is_none() {
            return Err(ApiError::validation("`relay.outcome` needs `attempt_id`"));
        }
        if let Some(v) = self.version {
            if v == 0 {
                return Err(ApiError::validation("`version` must be at least 1"));
            }
            attrs = attrs.int(attr::VERSION, i64::from(v));
        }
        if let Some(m) = self.method {
            attrs = attrs.code(attr::METHOD, m.code());
        }
        if self.network.is_some() && self.host.is_none() {
            return Err(ApiError::validation("`network` needs `host`"));
        }
        if let Some(n) = self.network {
            attrs = attrs.code(attr::NETWORK, n.code());
        }
        if let Some(h) = self.host {
            // The error never echoes the value.
            let host = Host::parse(&h)
                .map_err(|_| ApiError::validation("`host` must be a bare host name or IP"))?;
            attrs = attrs.host(attr::HOST, host);
        }
        if let Some(p) = self.port {
            attrs = attrs.int(attr::PORT, i64::from(p));
        }
        if let Some(s) = self.status {
            if !(100..=599).contains(&s) {
                return Err(ApiError::validation("`status` must be 100 to 599"));
            }
            attrs = attrs.int(attr::STATUS, i64::from(s));
        }
        if let Some(a) = self.attempt_id {
            attrs = attrs.id(attr::ATTEMPT_ID, a);
        }
        if let Some(r) = self.reason {
            attrs = attrs.code(attr::REASON, r.code());
        }
        if let Some(r) = self.refused_by {
            attrs = attrs.code(attr::REASON, r.code());
        }
        for (key, v) in [
            (attr::DURATION_MS, self.duration_ms),
            (attr::BYTES_IN, self.bytes_in),
            (attr::BYTES_OUT, self.bytes_out),
        ] {
            if let Some(v) = v {
                // Saturate rather than wrap: the ledger integer is signed.
                attrs = attrs.int(key, i64::try_from(v).unwrap_or(i64::MAX));
            }
        }
        if let Some(c) = self.credential_id {
            attrs = attrs.id(attr::CREDENTIAL_ID, c);
        }
        if let Some(t) = self.expires_at {
            attrs = attrs.int(attr::EXPIRES_AT, t);
        }
        Ok(Event {
            kind: self.kind.code(),
            actor: Actor::Agent(self.agent_id),
            target: Some(Target::Secret(self.secret_id)),
            outcome: self.outcome.code(),
            attrs,
        })
    }
}

/// Where an event landed in the org's chain.
#[derive(Debug, Serialize, ToSchema)]
pub struct AppendedEvent {
    pub id: Uuid,
    /// The event's sequence number in the org's chain, starting at 1.
    pub seq: u64,
}

#[utoipa::path(
    post,
    path = "/internal/v1/audit/events",
    operation_id = "append_audit_event",
    tag = "internal",
    summary = "Append a relay event to the org's audit ledger (gateway only)",
    description = "The gateway appends `relay.attempt` before any key unwrap and refuses the call when this fails, `relay.outcome` after the upstream call, `relay.denied` for a refused call, and `credential.issued` (with `credential_id` and `expires_at`, no upstream fields) before a short-lived credential becomes usable. Unknown fields, kinds, outcomes and methods are a `400`; so is a host with a port, path or query. `relay.outcome` needs `attempt_id` and is idempotent on it: resending the same outcome returns the stored event with `200`, and a different outcome for the same attempt is a `409`.",
    params(
        ("X-Locksmith-Org" = Uuid, Header, description = "The org the event belongs to (the agent token's `org`)"),
    ),
    request_body = NewRelayEvent,
    responses(
        (status = 201, description = "Appended", body = AppendedEvent),
        (status = 200, description = "`relay.outcome` already recorded for this `attempt_id` with the same fields; nothing appended", body = AppendedEvent),
        (status = 409, description = "`relay.outcome` already recorded for this `attempt_id` with different fields", body = Problem, content_type = "application/problem+json"),
        InternalWriteErrors,
    ),
    security(("service_token" = []))
)]
pub async fn append_event(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
    ApiJson(input): ApiJson<NewRelayEvent>,
) -> Result<(StatusCode, Json<AppendedEvent>), ApiError> {
    let attempt_id = match input.kind {
        RelayEventKind::Outcome => input.attempt_id,
        _ => None,
    };
    let (agent_id, said, used) = (
        input.agent_id,
        Said::of(input.token_jti, &input.conversation, &input.call_id),
        input.session_use(),
    );
    let used_secret = input.kind.uses_secret().then_some(input.secret_id);
    let approval = input.approval_id.clone();
    let mut event = input.into_event()?;
    let org_id = org.org_id;
    let appended = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                tag_event(c, org_id, agent_id, said, Some(used), &mut event).await?;
                if let Some(approval) = approval {
                    name_approval(c, agent_id, &approval, &mut event).await?;
                }
                let appended = match attempt_id {
                    Some(a) => crate::audit::append_outcome_once(c, org_id, a, &event).await,
                    None => crate::audit::append(c, org_id, &event)
                        .await
                        .map(crate::audit::Once::Appended),
                }?;
                // Security watch: an agent reached for a decoy. The gateway's material fetch is
                // refused next; this names the agent, in the same transaction as its event.
                if let Some(secret) = used_secret
                    && crate::security::decoy::is_decoy(c, secret).await?
                {
                    crate::security::decoy::trip(
                        c,
                        org_id,
                        event.actor,
                        secret,
                        event.kind,
                        crate::security::decoy::Touch::Direct,
                    )
                    .await?;
                }
                Ok::<_, sql::Error>(appended)
            })
        })
        .await
        .map_err(ApiError::from)?;
    let (status, a) = match appended {
        crate::audit::Once::Appended(a) => (StatusCode::CREATED, a),
        crate::audit::Once::Existing(a) => (StatusCode::OK, a),
        crate::audit::Once::Conflict => {
            return Err(ApiError::new(
                Kind::Conflict,
                "a different outcome is already recorded for this attempt",
            ));
        }
    };
    if let Some(secret) = used_secret {
        // Best effort, after the event is in the ledger: a failure here never refuses or slows a relay.
        let marked = state
            .db()
            .with_org::<(), sql::Error, _>(org_id, move |c| Box::pin(mark_used(c, secret)))
            .await;
        if let Err(e) = marked {
            tracing::debug!(error = %e, "could not record when the secret was last used");
        }
    }
    Ok((
        status,
        Json(AppendedEvent {
            id: a.id,
            seq: a.seq,
        }),
    ))
}

/// Why the gateway refused an agent's request after its token verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AgentRefusalReason {
    /// The org's agents are paused (T8).
    AgentsPaused,
}

impl AgentRefusalReason {
    fn code(self) -> Code {
        match self {
            Self::AgentsPaused => Code::new("agents_paused"),
        }
    }
}

/// One refused agent request. The agent and a reason code only: nothing of the request (no
/// token, secret, host or path) can reach the ledger.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewAgentRefusal {
    /// The agent whose verified token made the request (the event's actor and target).
    pub agent_id: Uuid,
    pub reason: AgentRefusalReason,
    /// The verified agent token's `jti`, so the event is tagged with the revoked session it is refused for
    /// (`session_id`). Never stored: the ledger gets the session's id only.
    pub token_jti: Option<Uuid>,
}

impl NewAgentRefusal {
    fn into_event(self) -> Event {
        Event {
            kind: kind::AGENT_REFUSED,
            actor: Actor::Agent(self.agent_id),
            target: Some(Target::Agent(self.agent_id)),
            outcome: outcome::DENIED,
            attrs: Attrs::new().code(attr::REASON, self.reason.code()),
        }
    }
}

#[utoipa::path(
    post,
    path = "/internal/v1/audit/agent-refusals",
    operation_id = "append_agent_refusal",
    tag = "internal",
    summary = "Record a request the gateway refused because the org's agents are paused (gateway only)",
    description = "Appends `agent.refused` (outcome `denied`, `reason` `agents_paused`) with the agent as actor and target. The gateway sends it for each request it refuses while the org is paused, off the request path: the request is refused whether or not this succeeds. Unknown fields and reasons are a `400`.",
    params(
        ("X-Locksmith-Org" = Uuid, Header, description = "The org the agent belongs to (the agent token's `org`)"),
    ),
    request_body = NewAgentRefusal,
    responses(
        (status = 201, description = "Appended", body = AppendedEvent),
        InternalWriteErrors,
    ),
    security(("service_token" = []))
)]
pub async fn append_agent_refusal(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
    ApiJson(input): ApiJson<NewAgentRefusal>,
) -> Result<(StatusCode, Json<AppendedEvent>), ApiError> {
    let org_id = org.org_id;
    let agent_id = input.agent_id;
    let said = Said {
        token_jti: input.token_jti,
        ..Said::default()
    };
    let mut event = input.into_event();
    let a = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                // A refusal is not a use: it names the revoked session it is for, if it is for one.
                tag_event(c, org_id, agent_id, said, None, &mut event).await?;
                crate::audit::append(c, org_id, &event).await
            })
        })
        .await
        .map_err(ApiError::from)?;
    Ok((
        StatusCode::CREATED,
        Json(AppendedEvent {
            id: a.id,
            seq: a.seq,
        }),
    ))
}

/// One per-org override of an agent-layer MCP tool's default (an `mcp_tool_settings` row).
#[derive(Debug, Serialize, ToSchema)]
pub struct AgentToolSetting {
    /// A registry tool name.
    pub tool: String,
    pub enabled: bool,
}

/// The org's agent-layer tool overrides. A tool with no row is at its registry default.
#[derive(Debug, Serialize, ToSchema)]
pub struct AgentToolSettingSet {
    pub items: Vec<AgentToolSetting>,
}

#[utoipa::path(
    get,
    path = "/internal/v1/mcp/agent-tool-settings",
    operation_id = "get_internal_agent_tool_settings",
    tag = "internal",
    summary = "List the org's agent-layer MCP tool overrides (gateway only)",
    description = "The gateway reads this (cached for seconds) to decide which agent tools it lists and runs. Only overrides are returned; the defaults live in the tool registry. Tool names and booleans only.",
    params(
        ("X-Locksmith-Org" = Uuid, Header, description = "The org the gateway acts for"),
    ),
    responses(
        (status = 200, description = "The org's overrides", body = AgentToolSettingSet),
        InternalReadErrors,
    ),
    security(("service_token" = []))
)]
pub async fn agent_tool_settings(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
) -> Result<Json<AgentToolSettingSet>, ApiError> {
    let org_id = org.org_id;
    let items = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                let rows = mcp_store::layer_settings(c, org_id, "agent").await?;
                Ok::<_, ApiError>(
                    rows.into_iter()
                        .map(|(tool, enabled)| AgentToolSetting { tool, enabled })
                        .collect::<Vec<_>>(),
                )
            })
        })
        .await?;
    Ok(Json(AgentToolSettingSet { items }))
}

/// The outcome of an agent MCP call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum McpCallOutcome {
    /// The tool ran and returned a result.
    Ok,
    /// The tool was off, unknown, or answered a refusal (`401`/`403`).
    Denied,
    /// Bad arguments or any other failure.
    Error,
}

/// One agent MCP call, as the gateway records it: who, which tool, and how it ended. There is no
/// field for arguments or a result.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewMcpAgentCall {
    /// The agent whose verified token made the call (the event's actor).
    pub agent_id: Uuid,
    /// The tool name as the client sent it; recorded only when it is a registry tool, else
    /// `unknown`.
    #[schema(max_length = 200)]
    pub tool: String,
    pub outcome: McpCallOutcome,
    /// Why a call was `denied` or `error`: a closed set of static codes.
    pub reason: Option<McpCallReason>,
    /// The verified agent token's `jti`. This and the two below say which session the event is
    /// tagged with (`session_id`). The ledger gets the session's id only.
    pub token_jti: Option<Uuid>,
    /// The agent's own id of the conversation, when the call said it.
    #[schema(max_length = 200)]
    pub conversation: Option<String>,
    /// The agent's id of the call, when the call said that alone.
    #[schema(max_length = 200)]
    pub call_id: Option<String>,
}

/// Static reason codes for a refused or failed agent MCP call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum McpCallReason {
    ToolOff,
    InvalidArguments,
    ToolError,
    SettingsUnavailable,
}

impl McpCallReason {
    fn code(self) -> Code {
        match self {
            Self::ToolOff => Code::new("tool_off"),
            Self::InvalidArguments => Code::new("invalid_arguments"),
            Self::ToolError => Code::new("tool_error"),
            Self::SettingsUnavailable => Code::new("settings_unavailable"),
        }
    }
}

#[utoipa::path(
    post,
    path = "/internal/v1/mcp/agent-calls",
    operation_id = "append_agent_mcp_call",
    tag = "internal",
    summary = "Append an `mcp.call` event for an agent MCP call (gateway only)",
    description = "The gateway records every `/mcp` tool call: the agent, the tool (a registry name, else `unknown`), the outcome and a static reason; never arguments or results. Unknown fields are a `400`.",
    params(
        ("X-Locksmith-Org" = Uuid, Header, description = "The org the event belongs to (the agent token's `org`)"),
    ),
    request_body = NewMcpAgentCall,
    responses(
        (status = 201, description = "Appended", body = AppendedEvent),
        InternalWriteErrors,
    ),
    security(("service_token" = []))
)]
pub async fn append_agent_mcp_call(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
    ApiJson(input): ApiJson<NewMcpAgentCall>,
) -> Result<(StatusCode, Json<AppendedEvent>), ApiError> {
    use ls_mcp_server::{Layer, Registry, agent_tools};
    let registry = Registry::new(Layer::Agent, agent_tools())
        .map_err(|_| ApiError::new(Kind::Internal, "tool registry invalid"))?;
    // Only a registry name is recorded, never client-supplied text.
    let tool = registry
        .tool_name(&input.tool)
        .and_then(|n| Code::try_new(n).ok())
        .unwrap_or(Code::new("unknown"));
    let ok = match input.outcome {
        McpCallOutcome::Ok => input.reason.is_none(),
        McpCallOutcome::Denied | McpCallOutcome::Error => input.reason.is_some(),
    };
    if !ok {
        return Err(ApiError::validation("`reason` does not fit `outcome`"));
    }
    let mut attrs = Attrs::new()
        .code(attr::LAYER, Code::new("agent"))
        .code(attr::TOOL, tool);
    if let Some(r) = input.reason {
        attrs = attrs.code(attr::REASON, r.code());
    }
    let org_id = org.org_id;
    let (agent_id, said) = (
        input.agent_id,
        Said::of(input.token_jti, &input.conversation, &input.call_id),
    );
    let mut event = Event {
        kind: kind::MCP_CALL,
        actor: Actor::Agent(input.agent_id),
        target: Some(Target::Org(org_id)),
        outcome: match input.outcome {
            McpCallOutcome::Ok => outcome::OK,
            McpCallOutcome::Denied => outcome::DENIED,
            McpCallOutcome::Error => outcome::ERROR,
        },
        attrs,
    };
    let a = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                tag_event(
                    c,
                    org_id,
                    agent_id,
                    said,
                    Some(SessionUse::mcp()),
                    &mut event,
                )
                .await?;
                crate::audit::append(c, org_id, &event).await
            })
        })
        .await
        .map_err(ApiError::from)?;
    Ok((
        StatusCode::CREATED,
        Json(AppendedEvent {
            id: a.id,
            seq: a.seq,
        }),
    ))
}

/// Which of the two upstream-call ledger events a request appends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum McpUpstreamPhase {
    /// `mcp.upstream_call`: before forwarding (`pending`), or alone when refused (`denied`).
    Call,
    /// `mcp.upstream_outcome`: how a forwarded call ended (`ok` or `error`); needs `attempt_id`.
    Outcome,
    /// `mcp.input_required`: the upstream asked the agent's user a question, relayed (`ok`) or refused (`denied`
    /// with an `input_*` reason); needs `input`.
    InputRequired,
    /// `mcp.input_answered`: the agent's client came back with answers, taken (`ok`, with `input.action`) or
    /// refused (`denied` with an `input_*` reason); needs `input`.
    InputAnswered,
    /// `mcp.skill_load`: an agent loaded a skill (`tool` is `skill.<name>`): `ok`, or `denied` (hide, deny,
    /// unknown_tool).
    SkillLoad,
    /// `mcp.skill_file_read`: an agent read a skill's file: `ok`, `denied` (a refusal or a `skill_*` reason), or
    /// `error` with a failure reason.
    SkillFileRead,
}

/// The decision the gateway's tool policy took for an upstream call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum McpUpstreamDecision {
    Allow,
    Hide,
    Deny,
    Hold,
}

/// How an upstream call stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum McpUpstreamOutcome {
    Pending,
    Ok,
    Denied,
    Error,
}

/// Why an upstream call was refused or failed: a closed set of static codes. The first group is
/// a refusal (phase `call`, outcome `denied`); the rest is a failure after the call was forwarded
/// (phase `outcome`, outcome `error`; the gateway's hop error slugs).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum McpUpstreamReason {
    /// The policy decided `hide` for the tool.
    Hide,
    /// The policy decided `deny` for the tool.
    Deny,
    /// The policy decided `hold` for the tool (no approver yet).
    Hold,
    /// The tool is not in the upstream's catalogue (the agent sees the same error as `hide`).
    UnknownTool,
    /// The tool policy could not decide (fail closed).
    PolicyUnavailable,
    /// The upstream's catalogue could not be fetched.
    CatalogueUnavailable,
    Denied,
    DeniedAddress,
    UpstreamUnreachable,
    SecretUnavailable,
    SecretUnusable,
    /// The credential's value is too short for the gateway to find in an answer.
    SecretTooShort,
    UpstreamError,
    UpstreamUnsupported,
    /// The upstream refused the credential (HTTP 401 or 403).
    UpstreamUnauthorized,
    /// The upstream wants an OAuth sign-in, which the gateway does not drive.
    UpstreamOauthRequired,
    UpstreamTimeout,
    /// The upstream, or the proxy in front of it, answered HTTP 499 or above.
    UpstreamUnavailable,
    RedactionFailed,
    Internal,
    /// A question the gateway does not relay (not an elicitation, or malformed).
    InputRequestUnsupported,
    /// A question in a mode the client did not declare, or links the server's settings do not allow.
    InputModeNotAllowed,
    /// A form that asks for a credential or card data.
    InputAsksForSecret,
    /// A link that is not https, holds credentials, or leads to a host the settings do not allow.
    InputLinkRefused,
    /// Over the limits on questions, rounds, fields or size.
    InputTooLarge,
    /// The sealed state the client sent back is missing, expired, forged or for another call.
    InputStateInvalid,
    /// Answers that do not fit the questions asked.
    InputAnswerInvalid,
    /// An answer that holds the server's stored credential.
    InputAnswerHoldsSecret,
    /// A skill file no allowed skill names.
    SkillUnknown,
    /// A skill file that is not the size or digest its skill's list says.
    SkillChanged,
    /// A skill or file over the limits.
    SkillTooLarge,
    /// A skill file that holds the server's stored credential: withheld whole.
    SkillContainsSecret,
}

impl McpUpstreamReason {
    fn code(self) -> Code {
        match self {
            Self::Hide => Code::new("hide"),
            Self::Deny => Code::new("deny"),
            Self::Hold => Code::new("hold"),
            Self::UnknownTool => Code::new("unknown_tool"),
            Self::PolicyUnavailable => Code::new("policy_unavailable"),
            Self::CatalogueUnavailable => Code::new("catalogue_unavailable"),
            Self::Denied => Code::new("denied"),
            Self::DeniedAddress => Code::new("denied_address"),
            Self::UpstreamUnreachable => Code::new("upstream_unreachable"),
            Self::SecretUnavailable => Code::new("secret_unavailable"),
            Self::SecretUnusable => Code::new("secret_unusable"),
            Self::SecretTooShort => Code::new("secret_too_short"),
            Self::UpstreamError => Code::new("upstream_error"),
            Self::UpstreamUnsupported => Code::new("upstream_unsupported"),
            Self::UpstreamUnauthorized => Code::new("upstream_unauthorized"),
            Self::UpstreamOauthRequired => Code::new("upstream_oauth_required"),
            Self::UpstreamTimeout => Code::new("upstream_timeout"),
            Self::UpstreamUnavailable => Code::new("upstream_unavailable"),
            Self::RedactionFailed => Code::new("redaction_failed"),
            Self::Internal => Code::new("internal"),
            Self::InputRequestUnsupported => Code::new("input_request_unsupported"),
            Self::InputModeNotAllowed => Code::new("input_mode_not_allowed"),
            Self::InputAsksForSecret => Code::new("input_asks_for_secret"),
            Self::InputLinkRefused => Code::new("input_link_refused"),
            Self::InputTooLarge => Code::new("input_too_large"),
            Self::InputStateInvalid => Code::new("input_state_invalid"),
            Self::InputAnswerInvalid => Code::new("input_answer_invalid"),
            Self::InputAnswerHoldsSecret => Code::new("input_answer_holds_secret"),
            Self::SkillUnknown => Code::new("skill_unknown"),
            Self::SkillChanged => Code::new("skill_changed"),
            Self::SkillTooLarge => Code::new("skill_too_large"),
            Self::SkillContainsSecret => Code::new("skill_contains_secret"),
        }
    }

    /// A reason for refusing a skill or one of its files.
    fn is_skill(self) -> bool {
        matches!(
            self,
            Self::SkillUnknown
                | Self::SkillChanged
                | Self::SkillTooLarge
                | Self::SkillContainsSecret
        )
    }

    /// A reason for refusing a relayed question or its answers. `input_answer_holds_secret` is also a failure
    /// after forwarding: the gateway's hop refuses such answers before the upstream sees them.
    fn is_input(self) -> bool {
        matches!(
            self,
            Self::InputRequestUnsupported
                | Self::InputModeNotAllowed
                | Self::InputAsksForSecret
                | Self::InputLinkRefused
                | Self::InputTooLarge
                | Self::InputStateInvalid
                | Self::InputAnswerInvalid
                | Self::InputAnswerHoldsSecret
        )
    }

    /// A reason for a refusal (`denied`), as against a failure after forwarding (`error`).
    fn is_refusal(self) -> bool {
        matches!(
            self,
            Self::Hide
                | Self::Deny
                | Self::Hold
                | Self::UnknownTool
                | Self::PolicyUnavailable
                | Self::CatalogueUnavailable
        )
    }

    /// The decision a `hide`, `deny` or `hold` reason names, if it is one of the three.
    fn decision(self) -> Option<McpUpstreamDecision> {
        match self {
            Self::Hide => Some(McpUpstreamDecision::Hide),
            Self::Deny => Some(McpUpstreamDecision::Deny),
            Self::Hold => Some(McpUpstreamDecision::Hold),
            _ => None,
        }
    }
}

impl McpUpstreamDecision {
    fn code(self) -> Code {
        match self {
            Self::Allow => Code::new("allow"),
            Self::Hide => Code::new("hide"),
            Self::Deny => Code::new("deny"),
            Self::Hold => Code::new("hold"),
        }
    }
}

/// One MCP upstream proxy call, as the gateway records it. There is no field for arguments, a
/// result or the upstream credential.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewMcpUpstreamCall {
    pub phase: McpUpstreamPhase,
    /// The agent whose verified token made the call (the event's actor).
    pub agent_id: Uuid,
    /// The upstream's configured name.
    #[schema(min_length = 1, max_length = 32, pattern = "^[a-z0-9-]+$")]
    pub upstream: String,
    /// The tool name from the upstream catalogue; recorded only when it passes the MCP tool-name
    /// rule (`[A-Za-z0-9_.-]{1,128}`), else `unknown`. The gateway sends `unknown` for a name
    /// outside the catalogue.
    #[schema(max_length = 200)]
    pub tool: String,
    pub decision: McpUpstreamDecision,
    pub outcome: McpUpstreamOutcome,
    /// Why a call was `denied` or `error`.
    pub reason: Option<McpUpstreamReason>,
    /// Links an `outcome` event to its `call` event; required with phase `outcome`, refused with
    /// phase `call`.
    pub attempt_id: Option<Uuid>,
    /// The verified agent token's `jti`. This and the two below say which session the event is
    /// tagged with (`session_id`). The ledger gets the session's id only.
    pub token_jti: Option<Uuid>,
    /// The agent's own id of the conversation, when the call said it.
    #[schema(max_length = 200)]
    pub conversation: Option<String>,
    /// The agent's id of the call, when the call said that alone.
    #[schema(max_length = 200)]
    pub call_id: Option<String>,
    /// The MCP access rule that decided the call, when an org server's rules did.
    #[serde(default)]
    pub rule_id: Option<Uuid>,
    /// What a relayed question held, or what the user did with it: counts and a host only, never the words or
    /// the answers. Required with the two input phases, refused with the others.
    #[serde(default)]
    pub input: Option<McpInputDetail>,
}

/// Counts of a relayed MCP question, as the gateway records them.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct McpInputDetail {
    /// The round of the call, from 1.
    #[schema(minimum = 1, maximum = 64)]
    pub round: u32,
    #[schema(maximum = 64)]
    pub forms: u32,
    #[schema(maximum = 64)]
    pub links: u32,
    #[schema(maximum = 1024)]
    pub fields: u32,
    /// The host of the first link (a DNS name or address).
    #[serde(default)]
    #[schema(max_length = 253)]
    pub link_host: Option<String>,
    /// On `input_answered` only: what the user did.
    #[serde(default)]
    pub action: Option<McpInputAction>,
}

/// What the user did with a relayed question.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum McpInputAction {
    Accept,
    Decline,
    Cancel,
}

impl McpInputAction {
    fn code(self) -> Code {
        match self {
            Self::Accept => Code::new("accept"),
            Self::Decline => Code::new("decline"),
            Self::Cancel => Code::new("cancel"),
        }
    }
}

/// Whether `host` is a plain host name or address as a URL parser gives it: lowercase letters, digits, `.`, `-`,
/// and `:`/`[`/`]` for IPv6, at most 253 bytes.
fn valid_host(host: &str) -> bool {
    (1..=253).contains(&host.len())
        && host.bytes().all(|b| {
            b.is_ascii_lowercase()
                || b.is_ascii_digit()
                || matches!(b, b'.' | b'-' | b':' | b'[' | b']')
        })
}

/// Whether `name` is a configured upstream name: `[a-z0-9-]{1,32}`.
fn valid_upstream_name(name: &str) -> bool {
    (1..=32).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

impl NewMcpUpstreamCall {
    /// An agent used the server: a call is about to be sent, or a skill was served. Refusals and outcomes are not a
    /// new use.
    fn uses_server(&self) -> bool {
        matches!(
            (self.phase, self.outcome),
            (McpUpstreamPhase::Call, McpUpstreamOutcome::Pending)
                | (
                    McpUpstreamPhase::SkillLoad | McpUpstreamPhase::SkillFileRead,
                    McpUpstreamOutcome::Ok
                )
        )
    }

    /// The ledger event and, for an outcome, the attempt it is idempotent on; or a `400` when the
    /// fields do not fit together. The only caller text that reaches the event is `upstream`
    /// (pattern-checked) and `tool` (tool-name rule).
    fn into_event(self, org_id: Uuid) -> Result<(Event, Option<Uuid>), ApiError> {
        if !valid_upstream_name(&self.upstream) {
            return Err(ApiError::validation(
                "`upstream` must match `[a-z0-9-]{1,32}`",
            ));
        }
        let fits = match (self.phase, self.outcome) {
            // Before forwarding: an allowed call, no reason, no attempt.
            (McpUpstreamPhase::Call, McpUpstreamOutcome::Pending) => {
                self.decision == McpUpstreamDecision::Allow
                    && self.reason.is_none()
                    && self.attempt_id.is_none()
            }
            // Refused: never `allow`; the reason is a refusal and names the decision when it is
            // one of hide, deny or hold.
            (McpUpstreamPhase::Call, McpUpstreamOutcome::Denied) => {
                self.decision != McpUpstreamDecision::Allow
                    && self.attempt_id.is_none()
                    && self.reason.is_some_and(|r| {
                        r.is_refusal() && r.decision().is_none_or(|d| d == self.decision)
                    })
            }
            (McpUpstreamPhase::Outcome, McpUpstreamOutcome::Ok) => {
                self.decision == McpUpstreamDecision::Allow
                    && self.reason.is_none()
                    && self.attempt_id.is_some()
            }
            (McpUpstreamPhase::Outcome, McpUpstreamOutcome::Error) => {
                self.decision == McpUpstreamDecision::Allow
                    && self.reason.is_some_and(|r| !r.is_refusal())
                    && self.attempt_id.is_some()
            }
            // A relayed question or its answers: taken, or refused for an `input_*` reason.
            (
                McpUpstreamPhase::InputRequired | McpUpstreamPhase::InputAnswered,
                McpUpstreamOutcome::Ok | McpUpstreamOutcome::Denied,
            ) => {
                self.decision == McpUpstreamDecision::Allow
                    && self.attempt_id.is_none()
                    && match self.outcome {
                        McpUpstreamOutcome::Ok => self.reason.is_none(),
                        _ => self.reason.is_some_and(McpUpstreamReason::is_input),
                    }
            }
            // A skill load or file read: taken, refused by the rules or the skill checks, or failed.
            (McpUpstreamPhase::SkillLoad | McpUpstreamPhase::SkillFileRead, outcome) => {
                self.attempt_id.is_none()
                    && match outcome {
                        McpUpstreamOutcome::Ok => {
                            self.decision == McpUpstreamDecision::Allow && self.reason.is_none()
                        }
                        McpUpstreamOutcome::Denied => self.reason.is_some_and(|r| {
                            (r.is_refusal() && r.decision().is_none_or(|d| d == self.decision))
                                || r.is_skill()
                        }),
                        McpUpstreamOutcome::Error => {
                            self.decision == McpUpstreamDecision::Allow
                                && self.reason.is_some_and(|r| {
                                    !r.is_refusal() && !r.is_input() && !r.is_skill()
                                })
                        }
                        McpUpstreamOutcome::Pending => false,
                    }
            }
            _ => false,
        };
        let input_phase = matches!(
            self.phase,
            McpUpstreamPhase::InputRequired | McpUpstreamPhase::InputAnswered
        );
        let input_fits = match &self.input {
            None => !input_phase,
            Some(i) => {
                input_phase
                    && (1..=64).contains(&i.round)
                    && i.forms <= 64
                    && i.links <= 64
                    && i.fields <= 1024
                    && i.link_host.as_deref().is_none_or(valid_host)
                    && (i.action.is_none() || self.phase == McpUpstreamPhase::InputAnswered)
            }
        };
        let fits = fits && input_fits;
        if !fits {
            return Err(ApiError::validation(
                "`phase`, `outcome`, `decision`, `reason` and `attempt_id` do not fit together",
            ));
        }
        // Client text is recorded only as a tool name that passes the MCP rule.
        let tool = if ls_mcp_server::upstream::valid_tool_name(&self.tool) {
            Text::parse(&self.tool).map_err(|_| ApiError::validation("`tool` is not recordable"))?
        } else {
            Text::parse("unknown").map_err(|_| ApiError::new(Kind::Internal, "static text"))?
        };
        let upstream = Text::parse(&self.upstream)
            .map_err(|_| ApiError::validation("`upstream` is not recordable"))?;
        let mut attrs = Attrs::new()
            .text(attr::UPSTREAM, upstream)
            .text(attr::TOOL, tool)
            .code(attr::DECISION, self.decision.code());
        if let Some(r) = self.reason {
            attrs = attrs.code(attr::REASON, r.code());
        }
        if let Some(a) = self.attempt_id {
            attrs = attrs.id(attr::ATTEMPT_ID, a);
        }
        if let Some(r) = self.rule_id {
            attrs = attrs.id(attr::RULE_ID, r);
        }
        if let Some(i) = &self.input {
            attrs = attrs
                .int(attr::ROUND, i64::from(i.round))
                .int(attr::FORMS, i64::from(i.forms))
                .int(attr::LINKS, i64::from(i.links))
                .int(attr::FIELDS, i64::from(i.fields));
            if let Some(h) = &i.link_host {
                let host = Text::parse(h)
                    .map_err(|_| ApiError::validation("`link_host` is not recordable"))?;
                attrs = attrs.text(attr::HOST, host);
            }
            if let Some(a) = i.action {
                attrs = attrs.code(attr::ACTION, a.code());
            }
        }
        let event = Event {
            kind: match self.phase {
                McpUpstreamPhase::Call => kind::MCP_UPSTREAM_CALL,
                McpUpstreamPhase::Outcome => kind::MCP_UPSTREAM_OUTCOME,
                McpUpstreamPhase::InputRequired => kind::MCP_INPUT_REQUIRED,
                McpUpstreamPhase::InputAnswered => kind::MCP_INPUT_ANSWERED,
                McpUpstreamPhase::SkillLoad => kind::MCP_SKILL_LOAD,
                McpUpstreamPhase::SkillFileRead => kind::MCP_SKILL_FILE_READ,
            },
            actor: Actor::Agent(self.agent_id),
            target: Some(Target::Org(org_id)),
            outcome: match self.outcome {
                McpUpstreamOutcome::Pending => outcome::PENDING,
                McpUpstreamOutcome::Ok => outcome::OK,
                McpUpstreamOutcome::Denied => outcome::DENIED,
                McpUpstreamOutcome::Error => outcome::ERROR,
            },
            attrs,
        };
        let once = match self.phase {
            McpUpstreamPhase::Outcome => self.attempt_id,
            _ => None,
        };
        Ok((event, once))
    }
}

#[utoipa::path(
    post,
    path = "/internal/v1/mcp/upstream-calls",
    operation_id = "append_mcp_upstream_call",
    tag = "internal",
    summary = "Append an `mcp.upstream_call` or `mcp.upstream_outcome` event (gateway only)",
    description = "The gateway records every call through its MCP upstream proxy: the agent, the upstream's configured name, the tool (a valid MCP tool name, else `unknown`), the decision and the outcome with a static reason; never arguments, results or the upstream credential. Phase `call` appends `mcp.upstream_call` with outcome `pending` (decision `allow`, before forwarding) or `denied` (a refusal, with a refusal reason). Phase `outcome` appends `mcp.upstream_outcome` with outcome `ok`, or `error` and a failure reason, and needs `attempt_id` (the id of the `pending` event); it is idempotent on it: resending the same outcome returns the stored event with `200`, and a different outcome for the same attempt is a `409`. Unknown fields, and fields that do not fit together, are a `400`.",
    params(
        ("X-Locksmith-Org" = Uuid, Header, description = "The org the event belongs to (the agent token's `org`)"),
    ),
    request_body = NewMcpUpstreamCall,
    responses(
        (status = 200, description = "`mcp.upstream_outcome` already recorded for this `attempt_id` with the same fields; nothing appended", body = AppendedEvent),
        (status = 201, description = "Appended", body = AppendedEvent),
        (status = 409, description = "`mcp.upstream_outcome` already recorded for this `attempt_id` with different fields", body = Problem, content_type = "application/problem+json"),
        InternalWriteErrors,
    ),
    security(("service_token" = []))
)]
pub async fn append_mcp_upstream_call(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
    ApiJson(input): ApiJson<NewMcpUpstreamCall>,
) -> Result<(StatusCode, Json<AppendedEvent>), ApiError> {
    let org_id = org.org_id;
    let (agent_id, said) = (
        input.agent_id,
        Said::of(input.token_jti, &input.conversation, &input.call_id),
    );
    // A skill file withheld because it held the server's credential: its owners and admins are told.
    let withheld = (input.phase == McpUpstreamPhase::SkillFileRead
        && input.reason == Some(McpUpstreamReason::SkillContainsSecret))
    .then(|| input.upstream.clone());
    let used = input.uses_server().then(|| input.upstream.clone());
    let (mut event, attempt_id) = input.into_event(org_id)?;
    let appended = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                tag_event(
                    c,
                    org_id,
                    agent_id,
                    said,
                    Some(SessionUse::mcp()),
                    &mut event,
                )
                .await?;
                // Before the first append: the server's row is always locked before the org's audit head.
                if let Some(slug) = used {
                    mark_mcp_server_used(c, org_id, &slug).await?;
                }
                let alert = match withheld {
                    Some(slug) => crate::audit::claim_skill_alert(c, org_id, &slug).await?,
                    None => None,
                };
                let appended = match attempt_id {
                    Some(a) => crate::audit::append_outcome_once(c, org_id, a, &event).await?,
                    None => {
                        crate::audit::Once::Appended(crate::audit::append(c, org_id, &event).await?)
                    }
                };
                if let Some(server_id) = alert {
                    let told = crate::audit::mcp_server_needs_attention(
                        Actor::Agent(agent_id),
                        org_id,
                        server_id,
                        "skill_withheld",
                    );
                    crate::audit::append(c, org_id, &told).await?;
                }
                Ok::<_, sql::Error>(appended)
            })
        })
        .await
        .map_err(ApiError::from)?;
    let (status, a) = match appended {
        crate::audit::Once::Appended(a) => (StatusCode::CREATED, a),
        crate::audit::Once::Existing(a) => (StatusCode::OK, a),
        crate::audit::Once::Conflict => {
            return Err(ApiError::new(
                Kind::Conflict,
                "a different outcome is already recorded for this attempt",
            ));
        }
    };
    Ok((
        status,
        Json(AppendedEvent {
            id: a.id,
            seq: a.seq,
        }),
    ))
}

/// Body of `POST /internal/v1/mcp/agent-clients`: the agent that just initialized an MCP session.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewAgentMcpClient {
    /// The agent whose verified token opened the session; also the row's `client_id` and
    /// `principal` (an agent token has no OAuth client id).
    pub agent_id: Uuid,
    /// The client's display name from `initialize`; stored capped at 200 characters.
    #[schema(max_length = 200)]
    pub client_name: String,
    /// `clientInfo.title`, when the client sent one.
    #[serde(default)]
    #[schema(max_length = 200)]
    pub client_title: Option<String>,
    /// `clientInfo.version`.
    #[serde(default)]
    #[schema(max_length = 64)]
    pub client_version: Option<String>,
    /// `clientInfo.websiteUrl`; kept only when it is an https URL.
    #[serde(default)]
    #[schema(max_length = 512)]
    pub client_website: Option<String>,
    /// The protocol version the client asked for.
    #[serde(default)]
    #[schema(max_length = 32)]
    pub protocol_version: Option<String>,
    /// The names of the capabilities the client declared (`roots`, `sampling`, `elicitation`...).
    #[serde(default)]
    #[schema(max_items = 16)]
    pub capabilities: Vec<String>,
    /// The `User-Agent` of the `initialize` request.
    #[serde(default)]
    #[schema(max_length = 512)]
    pub user_agent: Option<String>,
    /// The caller's address as the gateway saw it; dropped unless it is an IP address.
    #[serde(default)]
    #[schema(max_length = 64)]
    pub ip: Option<String>,
}

impl NewAgentMcpClient {
    /// What goes to `agent_profiles`, cleaned (control characters stripped, capped).
    fn seen(&self) -> agent_profile::McpClientSeen {
        use agent_profile::clean;
        let mut capabilities: Vec<String> = self
            .capabilities
            .iter()
            .filter_map(|c| clean(c, 64))
            .take(agent_profile::MAX_CAPABILITIES)
            .collect();
        capabilities.sort();
        capabilities.dedup();
        agent_profile::McpClientSeen {
            name: clean(&self.client_name, 200),
            title: self.client_title.as_deref().and_then(|t| clean(t, 200)),
            version: self.client_version.as_deref().and_then(|v| clean(v, 64)),
            website: self
                .client_website
                .as_deref()
                .and_then(|w| clean(w, 512))
                .filter(|w| w.starts_with("https://") && !w.contains(' ')),
            protocol_version: self.protocol_version.as_deref().and_then(|v| clean(v, 32)),
            capabilities,
            user_agent: self
                .user_agent
                .as_deref()
                .and_then(|u| clean(u, agent_profile::USER_AGENT_MAX)),
            ip: self.ip.as_deref().and_then(agent_profile::ip),
        }
    }
}

/// The agent-layer `mcp_clients` row after the upsert.
#[derive(Debug, Serialize, ToSchema)]
pub struct AgentMcpClientState {
    /// Whether an admin has revoked this agent's MCP access.
    pub revoked: bool,
}

#[utoipa::path(
    post,
    path = "/internal/v1/mcp/agent-clients",
    operation_id = "upsert_agent_mcp_client",
    tag = "internal",
    summary = "Record an agent MCP client on initialize (gateway only)",
    description = "Upserts the agent-layer `mcp_clients` row for the agent (`client_id` and `principal` are the agent id): inserted on first sight, name and last-seen time refreshed afterwards. A revoked row stays revoked. The answer says whether it is revoked. The client's `clientInfo`, protocol version, capability names, `User-Agent` and address go to the agent's profile (the Agents page; address and User-Agent shown to admins only). An agent that does not exist in the org is a `404`. Never a token.",
    params(
        ("X-Locksmith-Org" = Uuid, Header, description = "The agent's org (the token's `org`)"),
    ),
    request_body = NewAgentMcpClient,
    responses(
        (status = 200, description = "Recorded", body = AgentMcpClientState),
        (status = 404, description = "The agent does not exist in the org", body = Problem, content_type = "application/problem+json"),
        InternalWriteErrors,
    ),
    security(("service_token" = []))
)]
pub async fn upsert_agent_mcp_client(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
    ApiJson(input): ApiJson<NewAgentMcpClient>,
) -> Result<Json<AgentMcpClientState>, ApiError> {
    let org_id = org.org_id;
    let agent_id = input.agent_id;
    let seen = input.seen();
    let name = input.client_name;
    let revoked = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                exists_or_404(
                    &mut *c,
                    sql::query_scalar("SELECT 1 FROM agents WHERE id = $1").bind(agent_id),
                )
                .await?;
                let id = agent_id.to_string();
                let at =
                    mcp_store::upsert_client(&mut *c, org_id, "agent", &id, &id, &name).await?;
                agent_profile::record_mcp_client(c, org_id, agent_id, &seen).await?;
                Ok::<_, ApiError>(at.is_some())
            })
        })
        .await?;
    Ok(Json(AgentMcpClientState { revoked }))
}

/// One agent whose MCP access was revoked.
#[derive(Debug, Serialize, ToSchema)]
pub struct RevokedAgentClient {
    pub agent_id: Uuid,
}

/// The org's agents with revoked MCP access.
#[derive(Debug, Serialize, ToSchema)]
pub struct RevokedAgentClientSet {
    pub items: Vec<RevokedAgentClient>,
}

#[utoipa::path(
    get,
    path = "/internal/v1/mcp/revoked-agent-clients",
    operation_id = "get_internal_revoked_agent_clients",
    tag = "internal",
    summary = "List the agents whose MCP access is revoked (gateway only)",
    description = "The gateway reads this (cached for seconds, failing closed when unreadable) and refuses `/mcp` to every agent listed, on calls and on a fresh `initialize`. Agent ids only.",
    params(
        ("X-Locksmith-Org" = Uuid, Header, description = "The org the gateway acts for"),
    ),
    responses(
        (status = 200, description = "Agents with a revoked agent-layer client row", body = RevokedAgentClientSet),
        InternalReadErrors,
    ),
    security(("service_token" = []))
)]
pub async fn revoked_agent_clients(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
) -> Result<Json<RevokedAgentClientSet>, ApiError> {
    let org_id = org.org_id;
    let items = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                let rows = sql::query(
                    "SELECT client_id FROM mcp_clients \
                     WHERE org_id = $1 AND layer = 'agent' AND revoked_at IS NOT NULL \
                     ORDER BY id",
                )
                .bind(org_id)
                .fetch_all(c)
                .await?;
                // A row whose client id is not an agent id cannot name an agent; it is skipped.
                Ok::<_, ApiError>(
                    rows.iter()
                        .filter_map(|r| r.try_get::<String, _>("client_id").ok())
                        .filter_map(|id| id.parse::<Uuid>().ok())
                        .map(|agent_id| RevokedAgentClient { agent_id })
                        .collect::<Vec<_>>(),
                )
            })
        })
        .await?;
    Ok(Json(RevokedAgentClientSet { items }))
}

#[cfg(test)]
mod mcp_upstream_call_tests {
    use super::*;

    fn call(rule_id: Option<Uuid>) -> NewMcpUpstreamCall {
        let mut body = serde_json::json!({
            "phase": "call",
            "agent_id": Uuid::from_u128(1),
            "upstream": "docs",
            "tool": "read",
            "decision": "allow",
            "outcome": "pending",
        });
        if let Some(r) = rule_id {
            body["rule_id"] = r.to_string().into();
        }
        serde_json::from_value(body).unwrap()
    }

    #[test]
    fn the_deciding_rule_is_recorded_when_sent() {
        let rule = Uuid::from_u128(7);
        let (event, _) = call(Some(rule)).into_event(Uuid::from_u128(2)).unwrap();
        let attrs = event.attrs.stored().to_json();
        assert_eq!(attrs["rule_id"]["id"], rule.to_string(), "{attrs}");
        let (event, _) = call(None).into_event(Uuid::from_u128(2)).unwrap();
        assert!(event.attrs.stored().to_json().get("rule_id").is_none());
    }

    fn input(
        phase: &str,
        outcome: &str,
        reason: Option<&str>,
        detail: serde_json::Value,
    ) -> NewMcpUpstreamCall {
        let mut body = serde_json::json!({
            "phase": phase,
            "agent_id": Uuid::from_u128(1),
            "upstream": "docs",
            "tool": "read",
            "decision": "allow",
            "outcome": outcome,
            "input": detail,
        });
        if let Some(r) = reason {
            body["reason"] = r.into();
        }
        serde_json::from_value(body).unwrap()
    }

    #[test]
    fn a_relayed_question_records_counts_and_the_link_host_only() {
        let detail = serde_json::json!({"round": 2, "forms": 1, "links": 1, "fields": 3, "link_host": "auth.vendor.io"});
        let (event, once) = input("input_required", "ok", None, detail)
            .into_event(Uuid::from_u128(2))
            .unwrap();
        assert_eq!(event.kind, kind::MCP_INPUT_REQUIRED);
        assert!(once.is_none());
        let attrs = event.attrs.stored().to_json().to_string();
        for want in ["round", "forms", "links", "fields", "auth.vendor.io"] {
            assert!(attrs.contains(want), "{want}: {attrs}");
        }
        let answered = serde_json::json!({"round": 1, "forms": 1, "links": 0, "fields": 1, "action": "decline"});
        let (event, _) = input("input_answered", "ok", None, answered)
            .into_event(Uuid::from_u128(2))
            .unwrap();
        assert_eq!(event.kind, kind::MCP_INPUT_ANSWERED);
        assert!(
            event
                .attrs
                .stored()
                .to_json()
                .to_string()
                .contains("decline")
        );
    }

    #[test]
    fn skill_events_take_rule_and_skill_refusals() {
        let org = Uuid::from_u128(2);
        let skill = |phase: &str, decision: &str, outcome: &str, reason: Option<&str>| {
            let mut body = serde_json::json!({
                "phase": phase, "agent_id": Uuid::from_u128(1), "upstream": "docs",
                "tool": "skill.deploy", "decision": decision, "outcome": outcome,
            });
            if let Some(r) = reason {
                body["reason"] = r.into();
            }
            serde_json::from_value::<NewMcpUpstreamCall>(body)
                .unwrap()
                .into_event(org)
        };
        let (event, _) = skill("skill_load", "allow", "ok", None).unwrap();
        assert_eq!(event.kind, kind::MCP_SKILL_LOAD);
        assert!(
            event
                .attrs
                .stored()
                .to_json()
                .to_string()
                .contains("skill.deploy")
        );
        let (event, _) = skill(
            "skill_file_read",
            "allow",
            "denied",
            Some("skill_contains_secret"),
        )
        .unwrap();
        assert_eq!(event.kind, kind::MCP_SKILL_FILE_READ);
        assert!(skill("skill_load", "hide", "denied", Some("hide")).is_ok());
        assert!(
            skill(
                "skill_file_read",
                "allow",
                "error",
                Some("upstream_timeout")
            )
            .is_ok()
        );
        assert!(skill("skill_load", "allow", "denied", Some("input_too_large")).is_err());
        assert!(skill("skill_load", "allow", "ok", Some("skill_changed")).is_err());
        assert!(skill("skill_file_read", "allow", "error", Some("skill_changed")).is_err());
    }

    #[test]
    fn input_events_that_do_not_fit_are_refused() {
        let ok = serde_json::json!({"round": 1, "forms": 1, "links": 0, "fields": 1});
        let org = Uuid::from_u128(2);
        // A refusal needs an input reason, and an input reason fits only an input phase.
        assert!(
            input("input_required", "denied", Some("deny"), ok.clone())
                .into_event(org)
                .is_err()
        );
        assert!(
            input(
                "input_required",
                "denied",
                Some("input_asks_for_secret"),
                ok.clone()
            )
            .into_event(org)
            .is_ok()
        );
        assert!(
            input("input_required", "ok", Some("input_too_large"), ok.clone())
                .into_event(org)
                .is_err()
        );
        assert!(
            input(
                "input_answered",
                "error",
                Some("input_answer_invalid"),
                ok.clone()
            )
            .into_event(org)
            .is_err()
        );
        // An action only on answers; round from 1; a host that is a host.
        let acted = serde_json::json!({"round": 1, "forms": 1, "links": 0, "fields": 1, "action": "accept"});
        assert!(
            input("input_required", "ok", None, acted)
                .into_event(org)
                .is_err()
        );
        let zero = serde_json::json!({"round": 0, "forms": 1, "links": 0, "fields": 1});
        assert!(
            input("input_required", "ok", None, zero)
                .into_event(org)
                .is_err()
        );
        let path = serde_json::json!({"round": 1, "forms": 0, "links": 1, "fields": 0, "link_host": "a.io/x?y"});
        assert!(
            input("input_required", "ok", None, path)
                .into_event(org)
                .is_err()
        );
        // The input detail belongs to the input phases only, and they need it.
        let mut plain = call(None);
        plain.input = serde_json::from_value(ok).ok();
        assert!(plain.into_event(org).is_err());
        let mut bare = input("input_required", "ok", None, serde_json::json!(null));
        bare.input = None;
        assert!(bare.into_event(org).is_err());
    }
}
