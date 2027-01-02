//! The list of revoked certificates, and the count of those issued.

use super::*;

// ---------------------------------------------------------------------------------------------------------------
// Revocation lists.

/// Sign a new revocation list for an authority and store it. Answers its DER.
pub async fn sign_crl(state: &AppState, org_id: Uuid, ca_id: Uuid) -> Result<Vec<u8>, ApiError> {
    let signer = ca_signer(state)?;
    let now = OffsetDateTime::now_utc();
    let (issuance, number, issuer_key) = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                let s = read_signing(c, ca_id, true).await?;
                let number: i64 = sql::query_scalar(
                    "UPDATE certificate_authorities SET crl_number = crl_number + 1 WHERE id = $1 RETURNING crl_number",
                )
                .bind(ca_id)
                .fetch_one(&mut *c)
                .await?;
                let rows = sql::query(
                    "SELECT serial, revoked_at, revocation_reason FROM certificates \
                     WHERE ca_id = $1 AND revoked_at IS NOT NULL AND not_after > now() ORDER BY revoked_at",
                )
                .bind(ca_id)
                .fetch_all(&mut *c)
                .await?;
                let revoked = rows
                    .iter()
                    .map(|r| {
                        let at: OffsetDateTime = r.try_get("revoked_at")?;
                        let reason: String = r.try_get("revocation_reason")?;
                        Ok(RevokedSpec {
                            serial: r.try_get("serial")?,
                            revoked_at: at.unix_timestamp(),
                            reason: Reason::from_key(&reason).unwrap_or(Reason::Unspecified),
                        })
                    })
                    .collect::<Result<Vec<_>, ApiError>>()?;
                // Intermediates it certified that were turned off.
                let below = sql::query(
                    "SELECT certificate, revoked_at, revocation_reason FROM certificate_authorities \
                     WHERE parent_id = $1 AND revoked_at IS NOT NULL AND not_after > now() ORDER BY revoked_at",
                )
                .bind(ca_id)
                .fetch_all(&mut *c)
                .await?;
                let mut revoked = revoked;
                for r in &below {
                    let der: Vec<u8> = r.try_get("certificate")?;
                    let cert = Certificate::from_der(&der)
                        .map_err(|_| ApiError::new(Kind::Internal, "a stored certificate does not parse"))?;
                    let at: OffsetDateTime = r.try_get("revoked_at")?;
                    let reason: String = r.try_get("revocation_reason")?;
                    revoked.push(RevokedSpec {
                        serial: cert.serial_hex(),
                        revoked_at: at.unix_timestamp(),
                        reason: Reason::from_key(&reason).unwrap_or(Reason::Unspecified),
                    });
                }
                let spec = CrlSpec {
                    number: u64::try_from(number).unwrap_or_default(),
                    this_update: now.unix_timestamp() - BACKDATE_SECS,
                    next_update: (now + Duration::days(CRL_DAYS)).unix_timestamp(),
                    revoked,
                };
                let issuance = insert_issuance(c, org_id, ca_id, "crl", &spec).await?;
                Ok::<_, ApiError>((issuance, number, s.chain[0].clone()))
            })
        })
        .await?;
    let der = signer.sign(org_id, issuance).await.map_err(|e| match e {
        PkiError::Refused => {
            ApiError::unprocessable("the gateway refused to sign this revocation list")
        }
        e => unavailable(e),
    })?;
    let crl = ls_pki::crl::Crl::from_der(&der).map_err(|_| unavailable(PkiError::Malformed))?;
    if !crl.verify_signed_by(&issuer_key) {
        return Err(unavailable(PkiError::Malformed));
    }
    let next = now + Duration::days(CRL_DAYS);
    let stored = der.clone();
    state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                // A newer list signed meanwhile wins.
                sql::query(
                    "UPDATE certificate_authorities SET crl = $2, crl_next_update = $3 WHERE id = $1 AND crl_number = $4",
                )
                .bind(ca_id)
                .bind(stored)
                .bind(next)
                .bind(number)
                .execute(&mut *c)
                .await?;
                Ok::<_, ApiError>(())
            })
        })
        .await?;
    Ok(der)
}

#[utoipa::path(
    get,
    path = "/v1/pki/authorities/{ca_id}/crl",
    operation_id = "get_certificate_revocation_list",
    tag = "certificates",
    summary = "The authority's current revocation list (DER), signed again when it has less than a day left",
    params(("ca_id" = String, Path, description = "Authority id (`ca_...`)")),
    responses(
        (status = 200, description = "DER", content_type = "application/pkix-crl", body = Vec<u8>),
        (status = 503, description = "No list is stored and the gateway is not reachable"),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn crl(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(ca_id_ref): ApiPath<String>,
) -> Result<Response, ApiError> {
    let ca_id = resolve(&state, org, Pid::CertificateAuthority, &ca_id_ref).await?;
    let org_id = org.org_id;
    let stored: Option<Vec<u8>> = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let row = sql::query(
                    "SELECT status, crl, crl_next_update > now() + make_interval(secs => $2) AS fresh \
                     FROM certificate_authorities WHERE id = $1",
                )
                .bind(ca_id)
                .bind(CRL_REFRESH_SECS as f64)
                .fetch_optional(&mut *c)
                .await?
                .ok_or_else(ApiError::not_found)?;
                let status: String = row.try_get("status")?;
                if status == "pending" {
                    return Err(ApiError::conflict("this authority has no certificate yet"));
                }
                let fresh: Option<bool> = row.try_get("fresh")?;
                Ok::<_, ApiError>(if fresh == Some(true) { row.try_get("crl")? } else { None })
            })
        })
        .await?;
    let der = match stored {
        Some(der) => der,
        None => sign_crl(&state, org_id, ca_id).await?,
    };
    let mut r = der.into_response();
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/pkix-crl"),
    );
    Ok(r)
}

// ---------------------------------------------------------------------------------------------------------------
// What the gateway reads back.

#[utoipa::path(
    get,
    path = "/internal/v1/pki/issuances/{issuance_id}",
    operation_id = "read_certificate_issuance",
    tag = "internal",
    summary = "Gateway: what to sign for an issuance, once and within a minute of it being written",
    params(("issuance_id" = Uuid, Path, description = "Issuance id")),
    responses(
        (status = 200, description = "The issuance: the authority's wrapped key and chain, and the certificate or list to sign", content_type = "application/json"),
        InternalReadErrors,
    ),
    security(("service_token" = []))
)]
pub async fn issuance(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
    ApiPath(issuance_id): ApiPath<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let org_id = org.org_id;
    let body = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                // Read once: a second read of the same issuance answers 404.
                let row = sql::query(
                    "UPDATE certificate_issuances i SET completed_at = now() \
                     FROM certificate_authorities ca \
                     WHERE i.id = $1 AND i.org_id = $2 AND ca.org_id = i.org_id AND ca.id = i.ca_id \
                       AND i.completed_at IS NULL AND i.created_at > now() - make_interval(secs => $3) \
                       AND ca.certificate IS NOT NULL \
                       AND (ca.status = 'active' OR (ca.status = 'disabled' AND i.kind = 'crl')) \
                     RETURNING i.kind, i.spec::text AS spec, ca.id AS ca_id, ca.algorithm, ca.wrapped_key, \
                               ca.certificate, ca.chain",
                )
                .bind(issuance_id)
                .bind(org_id)
                .bind(ISSUANCE_WINDOW_SECS)
                .fetch_optional(&mut *c)
                .await?
                .ok_or_else(ApiError::not_found)?;
                let kind: String = row.try_get("kind")?;
                let spec: String = row.try_get("spec")?;
                let alg: String = row.try_get("algorithm")?;
                let own: Vec<u8> = row.try_get("certificate")?;
                let above: Vec<Vec<u8>> = row.try_get("chain")?;
                let internal = |_| ApiError::new(Kind::Internal, "a stored issuance does not parse");
                let issuance = Issuance {
                    issuance_id,
                    ca: IssuingCa {
                        ca_id: row.try_get("ca_id")?,
                        algorithm: Algorithm::from_key(&alg).ok_or_else(|| ApiError::new(Kind::Internal, "algorithm"))?,
                        wrapped_key: wire::b64(&row.try_get::<Vec<u8>, _>("wrapped_key")?),
                        chain: std::iter::once(own).chain(above).map(|d| wire::b64(&d)).collect(),
                    },
                    certificate: if kind == "certificate" { Some(serde_json::from_str(&spec).map_err(internal)?) } else { None },
                    crl: if kind == "crl" { Some(serde_json::from_str(&spec).map_err(internal)?) } else { None },
                };
                serde_json::to_value(issuance).map_err(|_| ApiError::new(Kind::Internal, "issuance"))
            })
        })
        .await?;
    tracing::info!(issuance_id = %issuance_id, "certificate issuance served");
    Ok(Json(body))
}
