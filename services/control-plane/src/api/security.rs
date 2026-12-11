//! Security watch routes (free in every build): plant decoys, list them, and the overview a
//! workspace's owners and admins read. Tuning a detection, security webhooks and automatic
//! response are paid features: their routes live in a paid build, behind the plan's features.
//!
//! A decoy is a secret (`secrets.kind = 'honey'`): the normal secret routes list and delete it
//! like any other, so it is indistinguishable from a real one to anyone who is not a manager.
//! Its value is made here and sealed like any version; no route ever returns it.

use axum::Json;
use axum::extract::State;
use axum::response::Response;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use super::extract::{ApiJson, ApiPath};
use super::responses::{CreateErrors, ReadErrors};
use super::{created, utc, validate_description, validate_name};
use crate::agent_rights::require_manager;
use crate::app::AppState;
use crate::auth::OrgBinding;
use crate::db::sql::{self, PgConnection, Row};
use crate::plans::{self, Counted};
use crate::problem::{ApiError, Kind};
use crate::security::decoy::{self, Template};
use crate::security::{RuleSettings, rule_settings};

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewDecoy {
    /// The name it shows under, like any secret's (`AWS_ACCESS_KEY_ID`).
    pub name: String,
    #[serde(default)]
    pub description: String,
    /// What its generated value looks like.
    pub template: Template,
}

/// A decoy secret. Never its value.
#[derive(Debug, Serialize, ToSchema)]
pub struct Decoy {
    pub id: Uuid,
    pub project_id: Uuid,
    pub environment_id: Uuid,
    /// `project / environment`, for the list.
    pub location: String,
    pub name: String,
    pub template: Template,
    /// How many times something reached for it.
    pub trips: i64,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub last_tripped_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub created_at: OffsetDateTime,
}

/// The decoys of a workspace, newest first.
#[derive(Debug, Serialize, ToSchema)]
pub struct DecoyList {
    pub items: Vec<Decoy>,
}

macro_rules! decoy_cols {
    () => {
        "s.id, s.project_id, s.environment_id, s.name, s.honey_template, s.created_at, \
     p.name || ' / ' || e.name AS location, \
     (SELECT count(*) FROM audit_events a WHERE a.org_id = s.org_id AND a.kind = 'honey.triggered' \
        AND a.target = 'secret:' || s.id::text) AS trips, \
     (SELECT max(a.at) FROM audit_events a WHERE a.org_id = s.org_id AND a.kind = 'honey.triggered' \
        AND a.target = 'secret:' || s.id::text) AS last_tripped_at"
    };
}

macro_rules! decoy_from {
    () => {
        " FROM secrets s \
     JOIN projects p ON p.org_id = s.org_id AND p.id = s.project_id \
     JOIN environments e ON e.org_id = s.org_id AND e.id = s.environment_id \
     WHERE s.kind = 'honey'"
    };
}

fn decoy_row(r: &sql::PgRow) -> sql::Result<Decoy> {
    Ok(Decoy {
        id: r.try_get("id")?,
        project_id: r.try_get("project_id")?,
        environment_id: r.try_get("environment_id")?,
        location: r.try_get("location")?,
        name: r.try_get("name")?,
        template: r
            .try_get::<Option<String>, _>("honey_template")?
            .as_deref()
            .and_then(Template::from_key)
            .unwrap_or(Template::GenericApiKey),
        trips: r.try_get("trips")?,
        last_tripped_at: super::agents::optional_utc(r, "last_tripped_at")?,
        created_at: utc(r, "created_at")?,
    })
}

#[utoipa::path(
    post,
    path = "/v1/projects/{project_id}/environments/{environment_id}/decoys",
    operation_id = "create_decoy",
    tag = "security",
    summary = "Plant a decoy secret (owners and admins)",
    description = "Creates a secret that looks real and is valid nowhere, with a value generated in the template's shape and sealed like any version. It lists and deletes like any secret, so only managers can tell it apart. Every use of it is refused and writes `honey.triggered` to the audit ledger, which notifies the owners.",
    params(("project_id" = Uuid, Path, description = "Project id"), ("environment_id" = Uuid, Path, description = "Environment id")),
    request_body = NewDecoy,
    responses(
        (status = 201, description = "Planted", body = Decoy, headers(("Location" = String, description = "The workspace's decoys"))),
        CreateErrors,
    ),
    security(("dev_org" = []))
)]
pub async fn create(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath((project_id, environment_id)): ApiPath<(Uuid, Uuid)>,
    ApiJson(input): ApiJson<NewDecoy>,
) -> Result<Response, ApiError> {
    require_manager(&org)?;
    validate_name(&input.name)?;
    validate_description(&input.description)?;
    let Some(kms) = state.kms().cloned() else {
        return Err(ApiError::new(
            Kind::Unavailable,
            "secret version storage is not configured (no key service)",
        ));
    };
    let value = decoy::generate(input.template).map_err(|_| ApiError::bare(Kind::Internal))?;
    let org_id = org.org_id;
    let actor = org.actor();
    let access = state.access(org);
    let template = input.template;
    let decoy = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                access
                    .require_environment_write(c, project_id, environment_id, false)
                    .await?;
                plans::room(&mut *c, org_id, Counted::Decoys).await?;
                let secret_id: Uuid = sql::query_scalar(
                    "INSERT INTO secrets (org_id, project_id, environment_id, name, description, kind, honey_template) \
                     VALUES ($1, $2, $3, $4, $5, 'honey', $6) RETURNING id",
                )
                .bind(org_id)
                .bind(project_id)
                .bind(environment_id)
                .bind(input.name)
                .bind(input.description)
                .bind(template.key())
                .fetch_one(&mut *c)
                .await?;
                let sealed =
                    super::versions::seal_and_wrap(kms.as_ref(), org_id, secret_id, 1, &value).await;
                drop(value);
                let (ciphertext, wrapped_dek, key_id) = sealed?;
                sql::query(
                    "INSERT INTO secret_versions (org_id, secret_id, version, ciphertext, wrapped_dek, key_id) \
                     VALUES ($1, $2, 1, $3, $4, $5)",
                )
                .bind(org_id)
                .bind(secret_id)
                .bind(ciphertext)
                .bind(wrapped_dek)
                .bind(key_id)
                .execute(&mut *c)
                .await?;
                crate::audit::append(c, org_id, &decoy::created(actor, secret_id, template))
                    .await?;
                let row = sql::query(concat!("SELECT ", decoy_cols!(), decoy_from!(), " AND s.id = $1"))
                    .bind(secret_id)
                    .fetch_one(&mut *c)
                    .await?;
                Ok::<_, ApiError>(decoy_row(&row)?)
            })
        })
        .await?;
    tracing::info!(secret.id = %decoy.id, "decoy planted");
    Ok(created("/v1/security/decoys".to_owned(), decoy))
}

#[utoipa::path(
    get,
    path = "/v1/security/decoys",
    operation_id = "list_decoys",
    tag = "security",
    summary = "List the workspace's decoys (owners and admins)",
    responses(
        (status = 200, description = "Every decoy, newest first", body = DecoyList),
        ReadErrors,
    ),
    security(("dev_org" = []))
)]
pub async fn list_decoys(
    State(state): State<AppState>,
    org: OrgBinding,
) -> Result<Json<DecoyList>, ApiError> {
    require_manager(&org)?;
    let items = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let rows = sql::query(concat!(
                    "SELECT ",
                    decoy_cols!(),
                    decoy_from!(),
                    " ORDER BY s.created_at DESC, s.id LIMIT 500"
                ))
                .fetch_all(c)
                .await?;
                rows.iter().map(decoy_row).collect::<sql::Result<Vec<_>>>()
            })
        })
        .await?;
    Ok(Json(DecoyList { items }))
}

/// One decoy trip or alert, as the overview lists it.
#[derive(Debug, Serialize, ToSchema)]
pub struct SecurityEvent {
    pub seq: i64,
    /// `honey.triggered` or `security.alert`.
    pub kind: String,
    /// Who acted, as the ledger names them (`agent:<id>`, `user:<id>`, `service:<code>`).
    pub actor: String,
    /// What it was about (`secret:<id>`, `agent:<id>`, `org:<id>`).
    #[schema(required = true)]
    pub target: Option<String>,
    /// An alert's detection (`denied_burst`, `sign_in_failures`); a trip's route (`relay.attempt`, `material`, ...).
    #[schema(required = true)]
    pub detail: Option<String>,
    /// How many events an alert counted.
    #[schema(required = true)]
    pub count: Option<i64>,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub at: OffsetDateTime,
}

/// The audit ledger's integrity, as the server last checked it.
#[derive(Debug, Serialize, ToSchema)]
pub struct LedgerHealth {
    /// Events in the workspace's chain.
    pub events: i64,
    /// Checkpoints signed with Ed25519 and ML-DSA-65 together (post-quantum).
    pub hybrid_checkpoints: i64,
    /// Older checkpoints signed with Ed25519 alone. Any hybrid checkpoint after them covers them too.
    pub classic_checkpoints: i64,
    /// Whether the newest checkpoint is hybrid; `null` when there is none yet.
    #[schema(required = true)]
    pub latest_checkpoint_hybrid: Option<bool>,
    /// The last `locksmith-audit verify` run: `true` when the chain checked out; `null` when never run.
    #[schema(required = true)]
    pub last_verify_ok: Option<bool>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime, required = true)]
    pub last_verified_at: Option<OffsetDateTime>,
}

/// How much of the workspace is sealed against a future quantum computer.
#[derive(Debug, Serialize, ToSchema)]
pub struct QuantumReadiness {
    /// Environment seal keys that are X-Wing (ML-KEM-768 + X25519).
    pub xwing_seal_keys: i64,
    /// Older environment seal keys that are X25519 alone.
    pub classic_seal_keys: i64,
    /// Secret versions whose data key is still sealed with X25519 alone; the gateway re-seals them to X-Wing.
    pub classic_sealed_versions: i64,
}

/// What a workspace's owners and admins see first on the Security page.
#[derive(Debug, Serialize, ToSchema)]
pub struct SecurityOverview {
    pub decoys: i64,
    /// Decoy trips in the last 7 days.
    pub trips_7d: i64,
    /// Detection alerts in the last 7 days.
    pub alerts_7d: i64,
    /// The newest trips and alerts, newest first (20 at most).
    pub recent: Vec<SecurityEvent>,
    /// Each detection's effective settings.
    pub rules: Vec<RuleSettings>,
    pub ledger: LedgerHealth,
    pub quantum: QuantumReadiness,
}

async fn count(c: &mut PgConnection, q: &'static str) -> sql::Result<i64> {
    sql::query_scalar(q).fetch_one(c).await
}

#[utoipa::path(
    get,
    path = "/v1/security/overview",
    operation_id = "get_security_overview",
    tag = "security",
    summary = "The workspace's security overview (owners and admins)",
    description = "Decoys and their trips, detection alerts, each detection's settings, the audit ledger's integrity and how much is sealed post-quantum. Counts and ids only: never a value, a name of a person or a request body.",
    responses(
        (status = 200, description = "OK", body = SecurityOverview),
        ReadErrors,
    ),
    security(("dev_org" = []))
)]
pub async fn overview(
    State(state): State<AppState>,
    org: OrgBinding,
) -> Result<Json<SecurityOverview>, ApiError> {
    require_manager(&org)?;
    let org_id = org.org_id;
    let out = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let decoys = count(c, "SELECT count(*) FROM secrets WHERE kind = 'honey'").await?;
                let trips_7d = count(
                    c,
                    "SELECT count(*) FROM audit_events WHERE kind = 'honey.triggered' \
                     AND at > now() - interval '7 days'",
                )
                .await?;
                let alerts_7d = count(
                    c,
                    "SELECT count(*) FROM audit_events WHERE kind = 'security.alert' \
                     AND at > now() - interval '7 days'",
                )
                .await?;
                let recent = sql::query(
                    "SELECT seq, kind, actor, target, at, \
                            COALESCE(attrs -> 'rule' ->> 'code', attrs -> 'via' ->> 'code') AS detail, \
                            (attrs -> 'count' ->> 'int')::bigint AS count \
                     FROM audit_events WHERE org_id = $1 AND kind IN ('honey.triggered', 'security.alert') \
                     ORDER BY at DESC, seq DESC LIMIT 20",
                )
                .bind(org_id)
                .fetch_all(&mut *c)
                .await?
                .iter()
                .map(|r| {
                    Ok(SecurityEvent {
                        seq: r.try_get("seq")?,
                        kind: r.try_get("kind")?,
                        actor: r.try_get("actor")?,
                        target: r.try_get("target")?,
                        detail: r.try_get("detail")?,
                        count: r.try_get("count")?,
                        at: utc(r, "at")?,
                    })
                })
                .collect::<sql::Result<Vec<_>>>()?;
                let rules = rule_settings(&mut *c).await?;
                let ledger = sql::query(
                    "SELECT (SELECT COALESCE(max(seq), 0) FROM audit_events) AS events, \
                            (SELECT count(*) FROM audit_checkpoints WHERE length(signature) > 64) AS hybrid, \
                            (SELECT count(*) FROM audit_checkpoints WHERE length(signature) = 64) AS classic, \
                            (SELECT length(signature) > 64 FROM audit_checkpoints ORDER BY seq DESC LIMIT 1) AS latest_hybrid, \
                            (SELECT ok FROM audit_verify_runs ORDER BY finished_at DESC LIMIT 1) AS verify_ok, \
                            (SELECT finished_at FROM audit_verify_runs ORDER BY finished_at DESC LIMIT 1) AS verified_at",
                )
                .fetch_one(&mut *c)
                .await?;
                let ledger = LedgerHealth {
                    events: ledger.try_get("events")?,
                    hybrid_checkpoints: ledger.try_get("hybrid")?,
                    classic_checkpoints: ledger.try_get("classic")?,
                    latest_checkpoint_hybrid: ledger.try_get("latest_hybrid")?,
                    last_verify_ok: ledger.try_get("verify_ok")?,
                    last_verified_at: super::agents::optional_utc(&ledger, "verified_at")?,
                };
                let quantum = sql::query(
                    "SELECT (SELECT count(*) FROM environment_seal_keys WHERE octet_length(public_key) = 1216) AS xwing, \
                            (SELECT count(*) FROM environment_seal_keys WHERE octet_length(public_key) = 32) AS classic, \
                            (SELECT count(*) FROM secret_versions WHERE octet_length(wrapped_dek) = 100 \
                               AND get_byte(wrapped_dek, 3) = 3) AS classic_versions",
                )
                .fetch_one(&mut *c)
                .await?;
                Ok::<_, ApiError>(SecurityOverview {
                    decoys,
                    trips_7d,
                    alerts_7d,
                    recent,
                    rules,
                    ledger,
                    quantum: QuantumReadiness {
                        xwing_seal_keys: quantum.try_get("xwing")?,
                        classic_seal_keys: quantum.try_get("classic")?,
                        classic_sealed_versions: quantum.try_get("classic_versions")?,
                    },
                })
            })
        })
        .await?;
    Ok(Json(out))
}
