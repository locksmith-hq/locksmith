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

macro_rules! source_cols {
    () => {
        "s.id, s.name, s.created_at, s.last_report_at, s.last_commit, \
         (SELECT count(*) FROM scan_findings f WHERE f.source_id = s.id AND f.state = 'open') AS open_findings"
    };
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

mod job;
mod shapes;

pub use job::*;
pub use shapes::*;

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

#[cfg(test)]
mod tests;
