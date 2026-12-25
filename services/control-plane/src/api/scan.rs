//! Secret scanning (locksmith-roadmap `docs/design/secret-scanning.md`): which repositories are scanned, what their
//! jobs reported, and the two calls a job makes.
//!
//! Locksmith never reads the code. The repository's own CI job runs `smith scan` and reports, for each key it finds, the
//! rule, the file, the line and a fingerprint ([`crate::scan`]). No key, and no line of code, has a field here.
//!
//! - A job proves which repository it runs in with the token its CI signs for it, as for `POST /v1/workload-tokens`. The
//!   token's audience is the source's handle, so it is good for that one source. The first report ties the source to the
//!   repository's id, which a later repository of the same name does not have.
//! - A report is a record of what is so, like the ledger, so no workspace hold stops it.
//! - A finding leaves the open ones only when a user closes it: history keeps a key that was deleted from the code.
//!
//! - A job may also send what it found, sealed to the workspace's key, which only the gateway opens. The gateway answers
//!   a mark of each ([`crate::scan_marks`]), and a finding whose mark a stored version has too is that secret. A
//!   workspace turns this off with `match_stored`. A gateway that does not answer never fails a report.
//!
//! The ledger gets `scan.source_added`, `scan.source_removed`, `scan.finding_decided` and `scan.settings_changed`, with
//! ids only.

use std::collections::HashSet;
use std::time::{Duration, Instant};

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use ls_audit::{Code, kind};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use time::OffsetDateTime;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::agents::no_store;
use super::extract::{ApiJson, ApiPath, ApiQuery, SecretJson};
use super::responses::{CreateErrors, DeleteErrors, ListErrors, ReadErrors, WriteErrors};
use super::sealed::{SealKey, workspace_seal_key};
use super::workload_tokens::Peer;
use super::{Page, PageParams, Paged, all, created, deleted_or_404, one, utc, utc_opt};
use crate::app::AppState;
use crate::audit;
use crate::auth::OrgBinding;
use crate::auth::external::{ExternalToken, TrustAnchor};
use crate::auth::issuers::IssuerError;
use crate::authz::Permission;
use crate::db::sql::{self, PgConnection, PgRow, Row};
use crate::live::{self, Topic};
use crate::plans::{self, Counted};
use crate::problem::{ApiError, Kind};
use crate::project_access::Reach;
use crate::scan;
use crate::scan_marks::{self, FoundMarks, MarkError, SealedFound};
use crate::workload::{GITHUB_ISSUER, encode_ids, parse_ids};

/// The start of a source's handle: what a job names its source by. Not a secret.
pub const HANDLE_PREFIX: &str = "lscan_";
const MAX_SOURCES: i64 = 1000;
/// Findings one report may carry; a longer scan sends several. With ordinary paths this many fit in a request's body.
pub const MAX_REPORT: usize = 250;
/// Open findings kept for one source. Closed ones do not count: a user closes each by hand.
pub const MAX_FINDINGS: i64 = 10_000;
const MAX_RULES_OFF: usize = 500;
const MAX_PATHS: usize = 100;
const MAX_PATH_CHARS: usize = 1024;

/// A repository whose CI job scans it.
#[derive(Debug, Serialize, ToSchema)]
pub struct ScanSource {
    #[schema(value_type = String, example = "scs_4Hq2Lm8Xw1Zt9B")]
    pub id: Uuid,
    /// `owner/name` on GitHub.
    #[schema(example = "acme/api")]
    pub name: String,
    /// What the repository's workflow names this source by. Not a secret.
    pub handle: String,
    /// Findings nobody closed yet.
    pub open_findings: i64,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub created_at: OffsetDateTime,
    /// Absent until its job reports for the first time.
    #[serde(
        with = "time::serde::rfc3339::option",
        skip_serializing_if = "Option::is_none"
    )]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub last_report_at: Option<OffsetDateTime>,
    /// The commit the last report was for.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_commit: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ScanSourceList {
    pub items: Vec<ScanSource>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewScanSource {
    /// `owner/name` on GitHub.
    #[schema(example = "acme/api")]
    pub name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum FindingState {
    Open,
    /// The key does not work any more.
    Resolved,
    NotASecret,
}

impl FindingState {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Resolved => "resolved",
            Self::NotASecret => "not_a_secret",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum FindingReason {
    /// Of `resolved`: a new key took its place.
    Rotated,
    /// Of `resolved`: it was turned off.
    Revoked,
    /// Of `not_a_secret`: made up for a test.
    TestData,
    /// Of `not_a_secret`: an example in documentation.
    Example,
    /// Of `not_a_secret`: the rule matched something else.
    WrongMatch,
}

impl FindingReason {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Rotated => "rotated",
            Self::Revoked => "revoked",
            Self::TestData => "test_data",
            Self::Example => "example",
            Self::WrongMatch => "wrong_match",
        }
    }

    const fn state(self) -> FindingState {
        match self {
            Self::Rotated | Self::Revoked => FindingState::Resolved,
            Self::TestData | Self::Example | Self::WrongMatch => FindingState::NotASecret,
        }
    }
}

/// How sure `smith scan` is that it found a live secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum FindingConfidence {
    /// A format only that kind of key has.
    High,
    /// It looks like a secret beside a name that says so.
    Medium,
    /// Likely a sample.
    Low,
}

impl FindingConfidence {
    const fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
        }
    }
}

/// Whether a found key is a stored secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum StoredMatch {
    /// It is the current value of one.
    Current,
    /// It is only an older value: the secret was changed since.
    Old,
}

/// A stored secret whose value was found. Never the value.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct FoundSecret {
    #[schema(value_type = String, example = "sec_4Hq2Lm8Xw1Zt9B")]
    pub secret_id: Uuid,
    pub name: String,
    #[schema(value_type = String)]
    pub project_id: Uuid,
    pub project: String,
    #[schema(value_type = String)]
    pub environment_id: Uuid,
    pub environment: String,
    /// The newest version with this value.
    pub version: i32,
    /// Whether that is the secret's current version.
    pub current: bool,
}

/// One key found in one repository. Never the key.
#[derive(Debug, Serialize, ToSchema)]
pub struct ScanFinding {
    #[schema(value_type = String, example = "fnd_4Hq2Lm8Xw1Zt9B")]
    pub id: Uuid,
    #[schema(value_type = String, example = "scs_4Hq2Lm8Xw1Zt9B")]
    pub source_id: Uuid,
    /// The repository.
    pub source: String,
    /// The rule that found it, such as `aws-access-token`.
    pub rule: String,
    /// Where it was first reported.
    pub path: String,
    pub line: i32,
    /// The oldest commit that holds it, when it was found in history.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
    /// How many places of the repository the last report found it in.
    pub places: i32,
    /// How sure the scan was: `high`, `medium` or `low`.
    pub confidence: String,
    /// Absent when no stored secret has this value, or none was compared yet.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stored: Option<StoredMatch>,
    /// The stored secrets that have it, at most 20, current ones first. Those the caller may not open are left out.
    pub matches: Vec<FoundSecret>,
    pub state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<String>)]
    pub decided_by: Option<Uuid>,
    #[serde(
        with = "time::serde::rfc3339::option",
        skip_serializing_if = "Option::is_none"
    )]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub decided_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub first_seen_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub last_seen_at: OffsetDateTime,
}

/// List query: which findings, newest first.
#[derive(Debug, Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct FindingFilter {
    /// Only findings in this state.
    #[param(inline)]
    state: Option<FindingState>,
    /// Only findings of this source.
    #[param(value_type = Option<String>)]
    source_id: Option<Uuid>,
    /// Only findings the scan was this sure of.
    #[param(inline)]
    confidence: Option<FindingConfidence>,
    /// Only findings whose file or rule has this text in it, whatever the case.
    #[param(max_length = 200)]
    search: Option<String>,
    /// Page size, 1 to 100 (default 50).
    limit: Option<u32>,
    /// Opaque cursor: the `next` value of the previous page.
    cursor: Option<String>,
}

/// What a user makes of a finding.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct FindingDecision {
    /// `open` opens it again.
    pub state: FindingState,
    /// Why. Required unless `state` is `open`.
    #[serde(default)]
    pub reason: Option<FindingReason>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ScanSettings {
    /// Ids of the rules that are off, such as `generic-api-key`.
    pub rules_off: Vec<String>,
    /// Path patterns no scan reports, written as in `.gitignore`.
    pub ignore_paths: Vec<String>,
    /// Whether a scan sends what it finds, sealed so that only the gateway opens it, to tell which stored secret it is.
    /// On unless turned off. A `PUT` without it leaves it as it is.
    #[serde(default)]
    pub match_stored: Option<bool>,
}

/// A job's proof of the repository it runs in. No `Debug`.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ScanJobRequest {
    /// The source's handle (`lscan_...`).
    pub source: String,
    /// The OIDC token GitHub Actions signed for this job, with the handle as its audience. Never stored or logged.
    #[schema(value_type = String, format = Password, write_only)]
    pub token: ExternalToken,
}

/// What a job scans with. No `Debug`.
#[derive(Serialize, ToSchema)]
pub struct ScanJob {
    /// The key this repository's fingerprints are made with (HMAC-SHA-256), base64. It opens nothing.
    #[schema(content_encoding = "base64")]
    pub fingerprint_key: String,
    pub rules_off: Vec<String>,
    pub ignore_paths: Vec<String>,
    /// The key to seal what is found to. Absent when found keys are not compared with stored secrets.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seal_key: Option<SealKey>,
}

/// Found keys, sealed to the workspace's seal key and bound to the source (`ls_envelope::seal_found`). This API can
/// open neither blob.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SealedFindings {
    /// A0-7 `secret-payload` blob, base64.
    #[schema(content_encoding = "base64")]
    pub ciphertext: String,
    /// A0-7 `dek-wrap` blob with alg_id 4 (HPKE with X-Wing), base64.
    #[schema(content_encoding = "base64")]
    pub wrapped_dek: String,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ReportedFinding {
    /// HMAC-SHA-256 of the key found, 64 hex characters.
    pub fingerprint: String,
    pub rule: String,
    pub path: String,
    pub line: i32,
    #[serde(default)]
    pub commit: Option<String>,
    /// How many places it is in.
    pub places: i32,
    pub confidence: FindingConfidence,
}

/// What a scan found. No `Debug`.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ScanReport {
    /// The source's handle (`lscan_...`).
    pub source: String,
    /// As in `POST /v1/scan/jobs`.
    #[schema(value_type = String, format = Password, write_only)]
    pub token: ExternalToken,
    /// Up to 250, each key once, in a request of at most 100 KB. Empty when the scan found nothing.
    #[schema(max_items = 250)]
    pub findings: Vec<ReportedFinding>,
    /// The keys themselves, sealed, when the job was given a `seal_key`. What is not 16 bytes to 16 KB long stays out.
    #[serde(default)]
    pub sealed: Option<SealedFindings>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ScanReported {
    /// How many of them are new.
    pub new: i64,
    /// How many findings of the repository are open now.
    pub open: i64,
    /// Fingerprints of this report that a user closed: they need not fail the job.
    pub closed: Vec<String>,
}

// ---- sources ----

/// Whether `name` can be `owner/name` on GitHub.
fn repository(name: &str) -> bool {
    let part = |s: &str, max: usize, extra: &[u8]| {
        (1..=max).contains(&s.len())
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || extra.contains(&b))
    };
    name.split_once('/')
        .is_some_and(|(owner, repo)| part(owner, 39, b"-") && part(repo, 100, b"-_."))
}

macro_rules! source_cols {
    () => {
        "s.id, s.name, s.created_at, s.last_report_at, s.last_commit, \
         (SELECT count(*) FROM scan_findings f WHERE f.source_id = s.id AND f.state = 'open') AS open_findings"
    };
}

fn source_of(org_id: Uuid) -> impl Fn(&PgRow) -> sql::Result<ScanSource> {
    move |r| {
        let id = r.try_get("id")?;
        Ok(ScanSource {
            id,
            name: r.try_get("name")?,
            handle: encode_ids(HANDLE_PREFIX, org_id, id),
            open_findings: r.try_get("open_findings")?,
            created_at: utc(r, "created_at")?,
            last_report_at: utc_opt(r, "last_report_at")?,
            last_commit: r.try_get("last_commit")?,
        })
    }
}

fn not_configured() -> ApiError {
    ApiError::new(
        Kind::Unavailable,
        "secret scanning needs the agent signing key, and this server has none",
    )
}

#[utoipa::path(
    get,
    path = "/v1/scan/sources",
    operation_id = "list_scan_sources",
    tag = "scanning",
    summary = "The repositories that are scanned for secrets",
    responses(
        (status = 200, description = "By name", body = ScanSourceList),
        ListErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn list_sources(
    State(state): State<AppState>,
    org: OrgBinding,
) -> Result<Json<ScanSourceList>, ApiError> {
    org.require(Permission::ScanningView)?;
    let org_id = org.org_id;
    let items = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let rows = sql::query(concat!(
                    "SELECT ",
                    source_cols!(),
                    " FROM scan_sources s ORDER BY s.name_key"
                ))
                .fetch_all(c)
                .await?;
                all(&rows, source_of(org_id))
            })
        })
        .await?;
    Ok(Json(ScanSourceList { items }))
}

#[utoipa::path(
    post,
    path = "/v1/scan/sources",
    operation_id = "create_scan_source",
    tag = "scanning",
    summary = "Add a GitHub repository to scan",
    description = "Nothing is read from the repository: its own workflow scans it, with the handle this answers.",
    request_body = NewScanSource,
    responses(
        (status = 201, description = "Added", body = ScanSource),
        CreateErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn create_source(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiJson(input): ApiJson<NewScanSource>,
) -> Result<Response, ApiError> {
    org.require(Permission::ScanningManage)?;
    let name = input.name.trim().to_owned();
    if !repository(&name) {
        return Err(ApiError::validation(
            "`name` must be a GitHub repository, as `owner/name`",
        ));
    }
    let signer = state.agent_signer_arc().ok_or_else(not_configured)?;
    let org_id = org.org_id;
    let actor = org.actor();
    let source = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                plans::room(c, org_id, Counted::ScanRepositories).await?;
                scan::ensure_key(c, &signer, org_id).await?;
                let sources: i64 = sql::query_scalar("SELECT count(*) FROM scan_sources")
                    .fetch_one(&mut *c)
                    .await?;
                if sources >= MAX_SOURCES {
                    return Err(ApiError::conflict(
                        "this workspace already scans 1000 repositories",
                    ));
                }
                let row = sql::query(concat!(
                    "INSERT INTO scan_sources AS s (org_id, name, issuer) VALUES ($1, $2, $3) \
                     ON CONFLICT (org_id, name_key) DO NOTHING RETURNING ",
                    source_cols!()
                ))
                .bind(org_id)
                .bind(&name)
                .bind(GITHUB_ISSUER)
                .fetch_optional(&mut *c)
                .await?
                .ok_or_else(|| ApiError::conflict("this repository is already scanned"))?;
                let source = source_of(org_id)(&row)?;
                audit::append(
                    c,
                    org_id,
                    &audit::scan_source_event(kind::SCAN_SOURCE_ADDED, actor, org_id, source.id),
                )
                .await?;
                Ok::<_, ApiError>(source)
            })
        })
        .await?;
    Ok(created(format!("/v1/scan/sources/{}", source.id), source))
}

#[utoipa::path(
    delete,
    path = "/v1/scan/sources/{source_id}",
    operation_id = "delete_scan_source",
    tag = "scanning",
    summary = "Stop scanning a repository",
    description = "Its findings go with it, and its job's reports are refused.",
    params(("source_id" = Uuid, Path, description = "Source id")),
    responses((status = 204, description = "Removed"), DeleteErrors),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn delete_source(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(source_id): ApiPath<Uuid>,
) -> Result<StatusCode, ApiError> {
    org.require(Permission::ScanningManage)?;
    let org_id = org.org_id;
    let actor = org.actor();
    state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let removed = sql::query("DELETE FROM scan_sources WHERE id = $1")
                    .bind(source_id)
                    .execute(&mut *c)
                    .await?
                    .rows_affected();
                let answer = deleted_or_404(removed)?;
                audit::append(
                    c,
                    org_id,
                    &audit::scan_source_event(kind::SCAN_SOURCE_REMOVED, actor, org_id, source_id),
                )
                .await?;
                Ok::<_, ApiError>(answer)
            })
        })
        .await
}

// ---- findings ----

macro_rules! finding_cols {
    () => {
        "f.id, f.source_id, s.name AS source, f.rule, f.path, f.line, f.commit, f.places, f.confidence, f.state, f.reason, \
         f.decided_by, f.decided_at, f.first_seen_at, f.last_seen_at, \
         (SELECT json_agg(m) FROM ( \
             SELECT * FROM ( \
                 SELECT DISTINCT ON (k.id) k.id AS secret_id, k.name, k.project_id, p.name AS project, k.environment_id, \
                        e.name AS environment, m.version, NOT EXISTS (SELECT 1 FROM secret_versions n \
                            WHERE n.org_id = m.org_id AND n.secret_id = m.secret_id AND n.version > m.version) AS current \
                 FROM secret_marks m \
                 JOIN secrets k ON k.org_id = m.org_id AND k.id = m.secret_id \
                 JOIN environments e ON e.org_id = k.org_id AND e.id = k.environment_id \
                 JOIN projects p ON p.org_id = k.org_id AND p.id = k.project_id \
                 WHERE m.org_id = f.org_id AND m.mark = f.mark AND m.key_id = f.mark_key_id \
                   AND EXISTS (SELECT 1 FROM scan_settings WHERE match_secrets) \
                 ORDER BY k.id, m.version DESC) every \
             ORDER BY current DESC, project, environment, name) m)::text AS matches"
    };
}

/// The stored secrets whose current version has the value of the finding `f`.
macro_rules! in_use {
    () => {
        "SELECT k.project_id, k.environment_id, m.secret_id, m.version \
         FROM secret_marks m JOIN secrets k ON k.org_id = m.org_id AND k.id = m.secret_id \
         WHERE m.org_id = f.org_id AND m.mark = f.mark AND m.key_id = f.mark_key_id \
           AND NOT EXISTS (SELECT 1 FROM secret_versions n \
               WHERE n.org_id = m.org_id AND n.secret_id = m.secret_id AND n.version > m.version)"
    };
}

/// The most stored secrets named for one finding.
const MAX_MATCHES: usize = 20;

fn finding_of(r: &PgRow, reach: &Reach) -> sql::Result<ScanFinding> {
    let mut matches: Vec<FoundSecret> = r
        .try_get::<Option<String>, _>("matches")?
        .map(|s| serde_json::from_str(&s))
        .transpose()
        .map_err(|e| sql::Error::Decode(Box::new(e)))?
        .unwrap_or_default();
    // That the key is in use is said to everyone who sees findings; which secret it is, to those who may open it.
    let stored = matches.first().map(|s| match s.current {
        true => StoredMatch::Current,
        false => StoredMatch::Old,
    });
    matches.retain(|s| reach.sees(s.project_id, s.environment_id, s.secret_id));
    matches.truncate(MAX_MATCHES);
    Ok(ScanFinding {
        stored,
        matches,
        id: r.try_get("id")?,
        source_id: r.try_get("source_id")?,
        source: r.try_get("source")?,
        rule: r.try_get("rule")?,
        path: r.try_get("path")?,
        line: r.try_get("line")?,
        commit: r.try_get("commit")?,
        places: r.try_get("places")?,
        confidence: r.try_get("confidence")?,
        state: r.try_get("state")?,
        reason: r.try_get("reason")?,
        decided_by: r.try_get("decided_by")?,
        decided_at: utc_opt(r, "decided_at")?,
        first_seen_at: utc(r, "first_seen_at")?,
        last_seen_at: utc(r, "last_seen_at")?,
    })
}

#[utoipa::path(
    get,
    path = "/v1/scan/findings",
    operation_id = "list_scan_findings",
    tag = "scanning",
    summary = "The keys scans found, newest first",
    description = "Where each is, never the key itself: Locksmith does not have it.",
    params(FindingFilter),
    responses(
        (status = 200, description = "A page of findings", body = Paged<ScanFinding>),
        ListErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn list_findings(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiQuery(filter): ApiQuery<FindingFilter>,
) -> Result<Json<Paged<ScanFinding>>, ApiError> {
    org.require(Permission::ScanningView)?;
    let access = state.access(org);
    let page: Page = PageParams::of(filter.limit, filter.cursor).resolve()?;
    let search = filter
        .search
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty());
    if search.as_ref().is_some_and(|s| s.chars().count() > 200) {
        return Err(ApiError::validation(
            "`search` must be at most 200 characters",
        ));
    }
    let rows = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let rows = sql::query(concat!(
                    "SELECT ",
                    finding_cols!(),
                    " FROM scan_findings f JOIN scan_sources s ON s.org_id = f.org_id AND s.id = f.source_id \
                     WHERE ($1::uuid IS NULL OR f.id < $1) AND ($2::text IS NULL OR f.state = $2) \
                       AND ($3::uuid IS NULL OR f.source_id = $3) AND ($4::text IS NULL OR f.confidence = $4) \
                       AND ($5::text IS NULL OR strpos(lower(f.path), $5) > 0 OR strpos(f.rule, $5) > 0 \
                            OR strpos(replace(f.rule, '-', ' '), $5) > 0) \
                     ORDER BY f.id DESC LIMIT $6"
                ))
                .bind(page.after)
                .bind(filter.state.map(FindingState::as_str))
                .bind(filter.source_id)
                .bind(filter.confidence.map(FindingConfidence::as_str))
                .bind(search)
                .bind(page.fetch())
                .fetch_all(&mut *c)
                .await?;
                let reach = access.reach(c).await?;
                all(&rows, |r| finding_of(r, &reach))
            })
        })
        .await?;
    Ok(Json(Paged::new(rows, page, |f| f.id)))
}

#[utoipa::path(
    get,
    path = "/v1/scan/findings/{finding_id}",
    operation_id = "get_scan_finding",
    tag = "scanning",
    summary = "One finding",
    params(("finding_id" = Uuid, Path, description = "Finding id")),
    responses(
        (status = 200, description = "OK", body = ScanFinding),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn get_finding(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(finding_id): ApiPath<Uuid>,
) -> Result<Json<ScanFinding>, ApiError> {
    org.require(Permission::ScanningView)?;
    let access = state.access(org);
    let found = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let row = sql::query(concat!(
                    "SELECT ",
                    finding_cols!(),
                    " FROM scan_findings f JOIN scan_sources s ON s.org_id = f.org_id AND s.id = f.source_id \
                     WHERE f.id = $1"
                ))
                .bind(finding_id)
                .fetch_optional(&mut *c)
                .await?;
                let reach = access.reach(c).await?;
                one(row, |r| finding_of(r, &reach))
            })
        })
        .await?;
    Ok(Json(found))
}

#[utoipa::path(
    patch,
    path = "/v1/scan/findings/{finding_id}",
    operation_id = "decide_scan_finding",
    tag = "scanning",
    summary = "Close a finding, or open it again",
    params(("finding_id" = Uuid, Path, description = "Finding id")),
    request_body = FindingDecision,
    responses(
        (status = 200, description = "As it is now", body = ScanFinding),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn decide(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(finding_id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<FindingDecision>,
) -> Result<Json<ScanFinding>, ApiError> {
    org.require(Permission::ScanningManage)?;
    let access = state.access(org);
    if input
        .reason
        .map_or(FindingState::Open, FindingReason::state)
        != input.state
    {
        return Err(ApiError::validation(
            "`reason` must be `rotated` or `revoked` for `resolved`, `test_data`, `example` or `wrong_match` for \
             `not_a_secret`, and absent for `open`",
        ));
    }
    let org_id = org.org_id;
    let actor = org.actor();
    let me = org.user;
    let finding = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let row = sql::query(concat!(
                    "UPDATE scan_findings f SET state = $2, reason = $3, decided_by = $4, decided_at = now() \
                     FROM scan_sources s WHERE f.id = $1 AND s.org_id = f.org_id AND s.id = f.source_id RETURNING ",
                    finding_cols!()
                ))
                .bind(finding_id)
                .bind(input.state.as_str())
                .bind(input.reason.map(FindingReason::as_str))
                .bind(me)
                .fetch_optional(&mut *c)
                .await?;
                let reach = access.reach(c).await?;
                let finding = one(row, |r| finding_of(r, &reach))?;
                audit::append(
                    c,
                    org_id,
                    &audit::scan_finding_decided(
                        actor,
                        org_id,
                        finding.source_id,
                        finding.id,
                        Code::new(input.state.as_str()),
                        input.reason.map(|r| Code::new(r.as_str())),
                    ),
                )
                .await?;
                Ok::<_, ApiError>(finding)
            })
        })
        .await?;
    Ok(Json(finding))
}

// ---- settings ----

async fn settings(c: &mut PgConnection) -> Result<ScanSettings, ApiError> {
    let row: Option<(Vec<String>, Vec<String>, bool)> =
        sql::query_as("SELECT rules_off, ignore_paths, match_secrets FROM scan_settings")
            .fetch_optional(c)
            .await?;
    let (rules_off, ignore_paths, match_secrets) = row.unwrap_or((Vec::new(), Vec::new(), true));
    Ok(ScanSettings {
        rules_off,
        ignore_paths,
        match_stored: Some(match_secrets),
    })
}

/// The id of a rule: lowercase words with dashes.
fn rule_id(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn a_path(s: &str) -> bool {
    !s.trim().is_empty() && s.chars().count() <= MAX_PATH_CHARS && !s.chars().any(char::is_control)
}

#[utoipa::path(
    get,
    path = "/v1/scan/settings",
    operation_id = "get_scan_settings",
    tag = "scanning",
    summary = "What scans leave out",
    responses(
        (status = 200, description = "OK", body = ScanSettings),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn get_settings(
    State(state): State<AppState>,
    org: OrgBinding,
) -> Result<Json<ScanSettings>, ApiError> {
    org.require(Permission::ScanningView)?;
    let found = state
        .db()
        .with_org(org, move |c| Box::pin(async move { settings(c).await }))
        .await?;
    Ok(Json(found))
}

#[utoipa::path(
    put,
    path = "/v1/scan/settings",
    operation_id = "set_scan_settings",
    tag = "scanning",
    summary = "Choose what scans leave out",
    description = "Every repository's next scan uses it. A finding already reported stays.",
    request_body = ScanSettings,
    responses(
        (status = 200, description = "As they are now", body = ScanSettings),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn set_settings(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiJson(mut input): ApiJson<ScanSettings>,
) -> Result<Json<ScanSettings>, ApiError> {
    org.require(Permission::ScanningManage)?;
    input.rules_off.sort();
    input.rules_off.dedup();
    if input.rules_off.len() > MAX_RULES_OFF || !input.rules_off.iter().all(|r| rule_id(r)) {
        return Err(ApiError::validation(
            "`rules_off` must be ids of rules, at most 500",
        ));
    }
    if input.ignore_paths.len() > MAX_PATHS || !input.ignore_paths.iter().all(|p| a_path(p)) {
        return Err(ApiError::validation(
            "`ignore_paths` must be at most 100 patterns of 1 to 1024 characters each, on one line",
        ));
    }
    let signer = state.agent_signer_arc().ok_or_else(not_configured)?;
    let org_id = org.org_id;
    let actor = org.actor();
    let saved = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                scan::ensure_settings(c, &signer, org_id).await?;
                sql::query(
                    "UPDATE scan_settings SET rules_off = $2, ignore_paths = $3, \
                            match_secrets = coalesce($4, match_secrets), updated_at = now() WHERE org_id = $1",
                )
                .bind(org_id)
                .bind(&input.rules_off)
                .bind(&input.ignore_paths)
                .bind(input.match_stored)
                .execute(&mut *c)
                .await?;
                audit::append(c, org_id, &audit::scan_settings_changed(actor, org_id)).await?;
                live::note(org_id, Topic::Syncs);
                settings(c).await
            })
        })
        .await?;
    Ok(Json(saved))
}

// ---- a job's calls ----

/// A job whose token proved which source it may speak for.
struct Job {
    org_id: Uuid,
    source_id: Uuid,
    /// `owner/name` as its token says it.
    repository: String,
    repository_id: String,
    commit: Option<String>,
}

fn is_hex(s: &str, lengths: std::ops::RangeInclusive<usize>) -> bool {
    lengths.contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Checks the token against the source the handle names. Whatever is wrong with either is the same `401`, and a `503`
/// when it could not be checked; a good token of another repository is a `403` that says so, since whoever wrote the workflow has to be able to fix it.
async fn job(
    state: &AppState,
    Peer(peer): Peer,
    handle: &str,
    token: &ExternalToken,
) -> Result<Job, ApiError> {
    // The caller learns little; the log says why, so a GitHub outage is told from a badly written workflow.
    let refused = |ids: Option<(Uuid, Uuid)>, reason: &'static str| {
        tracing::info!(
            org_id = ids.map(|(org, _)| tracing::field::display(org)),
            scan_source_id = ids.map(|(_, source)| tracing::field::display(source)),
            reason,
            "scan job refused"
        );
    };
    let verifier = state.workload_verifier().ok_or_else(not_configured)?;
    let abuse = state.workload_abuse();
    if peer.is_some_and(|ip| !abuse.allow_source(ip)) {
        refused(None, "rate_limit_source");
        return Err(ApiError::bare(Kind::TooManyRequests));
    }
    let handle = handle.trim();
    let (org_id, source_id) = parse_ids(HANDLE_PREFIX, handle).ok_or_else(|| {
        refused(None, "malformed");
        ApiError::unauthenticated()
    })?;
    let ids = Some((org_id, source_id));
    if !abuse.allow_policy(source_id) {
        refused(ids, "rate_limit_policy");
        return Err(ApiError::bare(Kind::TooManyRequests));
    }
    let (name, issuer, bound): (String, String, Option<String>) = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                sql::query_as(
                    "SELECT s.name, s.issuer, s.repository_id FROM scan_sources s JOIN orgs o ON o.id = s.org_id \
                     WHERE s.id = $1 AND o.deleted_at IS NULL",
                )
                .bind(source_id)
                .fetch_optional(c)
                .await
                .map_err(ApiError::from)
            })
        })
        .await?
        .ok_or_else(|| {
            refused(ids, "unknown_source");
            ApiError::unauthenticated()
        })?;
    let claims = verifier
        .verify_external(
            token,
            TrustAnchor {
                issuer: &issuer,
                audience: handle,
            },
        )
        .await
        .map_err(|r| {
            refused(ids, r.0);
            // GitHub did not give its keys: the workflow is fine, and a later run gets through.
            if r.0 == IssuerError::Unavailable.label() {
                return ApiError::new(
                    Kind::Unavailable,
                    "the keys that sign GitHub's tokens could not be read: try again in a few minutes",
                );
            }
            ApiError::unauthenticated()
        })?;
    let claim = |name: &str| text(&claims.0, name);
    let (Some(repository), Some(repository_id)) = (claim("repository"), claim("repository_id"))
    else {
        refused(ids, "claims");
        return Err(ApiError::unauthenticated());
    };
    let same = match &bound {
        Some(id) => *id == repository_id,
        None => name.eq_ignore_ascii_case(&repository),
    };
    if !same {
        refused(ids, "other_repository");
        return Err(ApiError::new(
            Kind::Forbidden,
            "this source is for another repository",
        ));
    }
    Ok(Job {
        org_id,
        source_id,
        repository,
        repository_id,
        commit: claim("sha").filter(|s| is_hex(s, 40..=64)),
    })
}

fn text(claims: &Map<String, Value>, name: &str) -> Option<String> {
    claims.get(name).and_then(Value::as_str).map(str::to_owned)
}

#[utoipa::path(
    post,
    path = "/v1/scan/jobs",
    operation_id = "create_scan_job",
    tag = "scanning",
    summary = "Start a scan in CI: what to scan with",
    description = "Called by `smith scan --report` in the repository's own workflow, with the OIDC token GitHub Actions signs for the job.",
    request_body = ScanJobRequest,
    responses(
        (status = 200, description = "What to scan with", body = ScanJob,
            headers(("Cache-Control" = String, description = "`no-store`"))),
        WriteErrors,
    ),
)]
pub async fn start_job(
    State(state): State<AppState>,
    peer: Peer,
    SecretJson(input): SecretJson<ScanJobRequest>,
) -> Result<Response, ApiError> {
    let signer = state.agent_signer_arc().ok_or_else(not_configured)?;
    let job = job(&state, peer, &input.source, &input.token).await?;
    let (org_id, source_id) = (job.org_id, job.source_id);
    let (mut answer, matching) = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                let key = scan::key(c, &signer, org_id)
                    .await?
                    .ok_or_else(scan::not_readable)?;
                let ScanSettings {
                    rules_off,
                    ignore_paths,
                    match_stored: match_secrets,
                } = settings(c).await?;
                let job = ScanJob {
                    fingerprint_key: B64.encode(scan::source_key(&key, source_id).expose()),
                    rules_off,
                    ignore_paths,
                    seal_key: None,
                };
                Ok::<_, ApiError>((job, match_secrets == Some(true)))
            })
        })
        .await?;
    if matching && state.scan_marks().is_some() {
        // Without the key the scan still says where each find is. Why there is none is logged where it is made.
        answer.seal_key = workspace_seal_key(&state, org_id).await.ok();
    }
    Ok(no_store(Json(answer).into_response()))
}

/// The findings of a report as columns, checked.
#[derive(Default)]
struct Columns {
    fingerprints: Vec<Vec<u8>>,
    rules: Vec<String>,
    paths: Vec<String>,
    lines: Vec<i32>,
    commits: Vec<Option<String>>,
    places: Vec<i32>,
    confidences: Vec<&'static str>,
}

fn columns(findings: Vec<ReportedFinding>) -> Result<Columns, ApiError> {
    if findings.len() > MAX_REPORT {
        return Err(ApiError::validation(
            "`findings` must hold at most 250: send the rest in another report",
        ));
    }
    let mut seen = HashSet::new();
    let mut out = Columns::default();
    for f in findings {
        let fingerprint = hex::decode(&f.fingerprint)
            .ok()
            .filter(|b| b.len() == 32)
            .ok_or_else(|| ApiError::validation("`fingerprint` must be 64 hex characters"))?;
        if !seen.insert(fingerprint.clone()) {
            return Err(ApiError::validation("a report names each fingerprint once"));
        }
        if !rule_id(&f.rule) {
            return Err(ApiError::validation("`rule` must be the id of a rule"));
        }
        if !a_path(&f.path) {
            return Err(ApiError::validation(
                "`path` must be 1 to 1024 characters, on one line",
            ));
        }
        if f.line < 0 || f.places < 1 {
            return Err(ApiError::validation(
                "`line` and `places` must be the numbers `smith scan` counted",
            ));
        }
        if f.commit.as_deref().is_some_and(|c| !is_hex(c, 40..=64)) {
            return Err(ApiError::validation("`commit` must be a full commit id"));
        }
        out.fingerprints.push(fingerprint);
        out.rules.push(f.rule);
        out.paths.push(f.path);
        out.lines.push(f.line);
        out.commits.push(f.commit);
        out.places.push(f.places);
        out.confidences.push(f.confidence.as_str());
    }
    Ok(out)
}

#[utoipa::path(
    post,
    path = "/v1/scan/reports",
    operation_id = "create_scan_report",
    tag = "scanning",
    summary = "Report what a scan in CI found",
    description = "Called by `smith scan --report`. It says where each key is and sends a fingerprint in place of the key. Safe to repeat.",
    request_body = ScanReport,
    responses(
        (status = 200, description = "Kept", body = ScanReported),
        WriteErrors,
    ),
)]
pub async fn report(
    State(state): State<AppState>,
    peer: Peer,
    SecretJson(input): SecretJson<ScanReport>,
) -> Result<Json<ScanReported>, ApiError> {
    let job = job(&state, peer, &input.source, &input.token).await?;
    let found = columns(input.findings)?;
    let (org_id, source_id) = (job.org_id, job.source_id);
    let (answer, matching) = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                let answer = store(c, &job, &found).await?;
                Ok::<_, ApiError>((answer, settings(c).await?.match_stored == Some(true)))
            })
        })
        .await?;
    if let Some(sealed) = input.sealed.filter(|_| matching) {
        compare(&state, org_id, source_id, input.source.trim(), sealed).await;
    }
    Ok(Json(answer))
}

/// How long a report waits for the comparison. The request itself has 10 s, or 5 s after the longest wait for a paused
/// database.
const COMPARING: Duration = Duration::from_millis(4500);

/// Has the gateway mark what was found, and what is stored and has no mark yet. Whatever goes wrong or takes too long
/// here is tried again with the next report, and the report itself is already kept.
async fn compare(
    state: &AppState,
    org_id: Uuid,
    source_id: Uuid,
    handle: &str,
    sealed: SealedFindings,
) {
    let Some(marks) = state.scan_marks() else {
        return;
    };
    let failed = |reason: &'static str| {
        tracing::warn!(org_id = %org_id, scan_source_id = %source_id, reason, "scan findings not compared with stored secrets");
    };
    let sealed = SealedFound {
        source: handle.to_owned(),
        ciphertext: sealed.ciphertext,
        wrapped_dek: sealed.wrapped_dek,
    };
    let until = Instant::now() + COMPARING;
    let found = async {
        let found = marks
            .found(org_id, sealed)
            .await
            .map_err(MarkError::reason)?;
        state
            .db()
            .with_org(org_id, move |c| {
                Box::pin(async move { keep_marks(c, source_id, found).await })
            })
            .await
            .map_err(|_| "not_kept")
    };
    let stored = async {
        scan_marks::mark_secrets(marks.as_ref(), org_id, until)
            .await
            .map_err(MarkError::reason)
    };
    // At the same time, so a slow answer to one does not leave the other undone at every report.
    let (found, stored) = tokio::join!(
        tokio::time::timeout_at(until.into(), found),
        tokio::time::timeout_at(until.into(), stored),
    );
    for done in [found, stored] {
        if let Err(reason) = done.unwrap_or(Err("too_slow")) {
            failed(reason);
        }
    }
    // The comparison is made when findings are read, so an open console reads them again.
    let _ = state
        .db()
        .with_org(org_id, move |_| {
            Box::pin(async move {
                live::note(org_id, Topic::Syncs);
                Ok::<_, ApiError>(())
            })
        })
        .await;
    let recorded = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move { record_in_use(c, org_id).await })
        })
        .await;
    if recorded.is_err() {
        failed("not_recorded");
    }
}

/// The most findings one report records as a secret in use. The next report goes on.
const MAX_RECORDED: i64 = 100;

/// Records once in the audit log each open finding that is the value a stored secret has now. The whole workspace's
/// are looked at: this report may have marked a stored secret that another repository's finding is.
async fn record_in_use(c: &mut PgConnection, org_id: Uuid) -> Result<(), ApiError> {
    // Reports of two jobs take turns, so neither records what the other did.
    sql::query("SELECT 1 FROM scan_settings FOR UPDATE")
        .execute(&mut *c)
        .await?;
    sql::query(concat!(
        "UPDATE scan_findings f SET in_use = false WHERE f.in_use AND NOT EXISTS (",
        in_use!(),
        ")"
    ))
    .execute(&mut *c)
    .await?;
    let found: Vec<(Uuid, Uuid, Uuid, Uuid, Uuid, i32)> = sql::query_as(concat!(
        "WITH now_in_use AS ( \
             UPDATE scan_findings SET in_use = true WHERE id IN ( \
                 SELECT f.id FROM scan_findings f WHERE f.state = 'open' AND NOT f.in_use AND EXISTS (",
        in_use!(),
        ") ORDER BY f.id LIMIT $1) \
             RETURNING id, org_id, source_id, mark, mark_key_id) \
         SELECT f.source_id, f.id, m.project_id, m.environment_id, m.secret_id, m.version \
         FROM now_in_use f CROSS JOIN LATERAL (",
        in_use!(),
        " ORDER BY m.secret_id LIMIT $2) m ORDER BY f.id, m.secret_id"
    ))
    .bind(MAX_RECORDED)
    .bind(MAX_MATCHES as i64)
    .fetch_all(&mut *c)
    .await?;
    for (source_id, finding_id, project_id, environment_id, secret_id, version) in found {
        let facts = audit::StoredSecretFacts {
            source_id,
            finding_id,
            project_id,
            environment_id,
            secret_id,
            version,
        };
        audit::append(c, org_id, &audit::scan_stored_secret_found(&facts)).await?;
    }
    Ok(())
}

async fn keep_marks(
    c: &mut PgConnection,
    source_id: Uuid,
    found: FoundMarks,
) -> Result<(), ApiError> {
    let (fingerprints, marks): (Vec<_>, Vec<_>) = found
        .items
        .into_iter()
        .filter_map(|(fingerprint, mark)| Some((fingerprint, mark?)))
        .unzip();
    sql::query(
        "UPDATE scan_findings f SET mark = x.mark, mark_key_id = $2 \
         FROM unnest($3::bytea[], $4::bytea[]) x (fingerprint, mark) \
         WHERE f.source_id = $1 AND f.fingerprint = x.fingerprint",
    )
    .bind(source_id)
    .bind(found.key_id)
    .bind(fingerprints)
    .bind(marks)
    .execute(c)
    .await?;
    Ok(())
}

async fn store(c: &mut PgConnection, job: &Job, found: &Columns) -> Result<ScanReported, ApiError> {
    // Locks the source, so reports of two jobs count its findings one after the other. The id is compared again: two
    // first reports of different repositories cannot both tie it. A renamed repository brings its new name, unless
    // another source has that name.
    let kept = sql::query(
        "UPDATE scan_sources s SET last_report_at = now(), last_commit = coalesce($4, last_commit), \
                repository_id = $3, \
                name = CASE WHEN EXISTS (SELECT 1 FROM scan_sources o WHERE o.name_key = lower($2) AND o.id <> s.id) \
                            THEN s.name ELSE $2 END \
         WHERE s.id = $1 AND coalesce(s.repository_id, $3) = $3",
    )
    .bind(job.source_id)
    .bind(&job.repository)
    .bind(&job.repository_id)
    .bind(&job.commit)
    .execute(&mut *c)
    .await?
    .rows_affected();
    if kept == 0 {
        return Err(ApiError::unauthenticated());
    }
    let (new, leaked): (i64, i64) = sql::query_as(
        "WITH before AS ( \
             SELECT fingerprint, confidence FROM scan_findings WHERE source_id = $2 AND fingerprint = ANY($3)), \
         kept AS ( \
             INSERT INTO scan_findings AS f (org_id, source_id, fingerprint, rule, path, line, commit, places, confidence) \
             SELECT $1, $2, x.* \
             FROM unnest($3::bytea[], $4::text[], $5::text[], $6::int[], $7::text[], $8::int[], $9::text[]) x \
             ON CONFLICT (org_id, source_id, fingerprint) \
             DO UPDATE SET places = excluded.places, confidence = excluded.confidence, last_seen_at = now() \
             RETURNING f.fingerprint, f.confidence, f.state) \
         SELECT count(*) FILTER (WHERE b.fingerprint IS NULL), \
                count(*) FILTER (WHERE k.confidence <> 'low' AND k.state = 'open' \
                                   AND coalesce(b.confidence, 'low') = 'low') \
         FROM kept k LEFT JOIN before b USING (fingerprint)",
    )
    .bind(job.org_id)
    .bind(job.source_id)
    .bind(&found.fingerprints)
    .bind(&found.rules)
    .bind(&found.paths)
    .bind(&found.lines)
    .bind(&found.commits)
    .bind(&found.places)
    .bind(&found.confidences)
    .fetch_one(&mut *c)
    .await?;
    let open: i64 = sql::query_scalar(
        "SELECT count(*) FROM scan_findings WHERE source_id = $1 AND state = 'open'",
    )
    .bind(job.source_id)
    .fetch_one(&mut *c)
    .await?;
    live::note(job.org_id, Topic::Syncs);
    if new > 0 && open > MAX_FINDINGS {
        return Err(ApiError::conflict(
            "this repository has more than 10000 open findings: close some, or leave paths out in the scanning \
             settings, or turn off the rule that finds them",
        ));
    }
    // Owners are told once of a scan: the parts of a long report come seconds apart, for the same commit.
    if leaked > 0
        && sql::query(
            "UPDATE scan_sources SET alerted_at = now(), alerted_commit = $2 \
             WHERE id = $1 AND (alerted_at IS NULL OR alerted_at < now() - interval '10 minutes' \
                                OR alerted_commit IS DISTINCT FROM $2)",
        )
        .bind(job.source_id)
        .bind(&job.commit)
        .execute(&mut *c)
        .await?
        .rows_affected()
            > 0
    {
        audit::append(
            c,
            job.org_id,
            &audit::leaked_keys(job.org_id, job.source_id, leaked),
        )
        .await?;
    }
    let closed: Vec<Vec<u8>> = sql::query_scalar(
        "SELECT fingerprint FROM scan_findings \
         WHERE source_id = $1 AND fingerprint = ANY($2) AND state <> 'open' ORDER BY fingerprint",
    )
    .bind(job.source_id)
    .bind(&found.fingerprints)
    .fetch_all(&mut *c)
    .await?;
    Ok(ScanReported {
        new,
        open,
        closed: closed.iter().map(hex::encode).collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_source_is_an_owner_and_a_repository() {
        for good in ["acme/api", "a/b", "Acme-Corp/my_repo.js"] {
            assert!(repository(good), "{good}");
        }
        for bad in [
            "acme",
            "/api",
            "acme/",
            "acme/api/x",
            "https://github.com/acme/api",
            "acme/a b",
            "ac_me/api",
        ] {
            assert!(!repository(bad), "{bad}");
        }
    }
}
