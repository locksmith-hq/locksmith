//! The calls of a scan job.

use super::*;

// ---- a job's calls ----

/// A job whose token proved which source it may speak for.
pub(super) struct Job {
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
pub(super) async fn job(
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

pub(super) fn text(claims: &Map<String, Value>, name: &str) -> Option<String> {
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
