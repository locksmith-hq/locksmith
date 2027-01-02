//! Certificates: issuing, listing and revoking them.

use super::*;

fn certificate_of(r: &PgRow, now: OffsetDateTime) -> Result<IssuedCertificate, ApiError> {
    let der: Vec<u8> = r.try_get("der")?;
    let ca: Option<Vec<u8>> = r.try_get("ca_certificate")?;
    let above: Vec<Vec<u8>> = r.try_get("ca_chain")?;
    let pem = ls_pki::pem::encode("CERTIFICATE", &der);
    let chain_pem: String = std::iter::once(der.as_slice())
        .chain(ca.as_deref())
        .chain(above.iter().map(Vec::as_slice))
        .map(|d| ls_pki::pem::encode("CERTIFICATE", d))
        .collect();
    let alt: AltNames =
        serde_json::from_str(&r.try_get::<String, _>("alt_names")?).unwrap_or_default();
    let revoked_at = r
        .try_get::<Option<OffsetDateTime>, _>("revoked_at")?
        .map(|t| t.to_offset(time::UtcOffset::UTC));
    let not_after = utc(r, "not_after")?;
    let key_type: String = r.try_get("key_type")?;
    Ok(IssuedCertificate {
        id: r.try_get("public_id")?,
        ca_id: r.try_get("ca_public_id")?,
        serial: r.try_get("serial")?,
        profile: r.try_get("profile")?,
        subject: r.try_get("subject")?,
        common_name: r.try_get("common_name")?,
        names: CertificateNames::from_alt(&alt),
        post_quantum: Algorithm::from_key(&key_type).is_some_and(Algorithm::is_post_quantum),
        key_type,
        not_before: utc(r, "not_before")?,
        not_after,
        fingerprint: r.try_get("fingerprint")?,
        state: if revoked_at.is_some() {
            "revoked"
        } else if not_after <= now {
            "expired"
        } else {
            "active"
        }
        .to_owned(),
        revoked_at,
        revocation_reason: r.try_get("revocation_reason")?,
        certificate_pem: pem,
        chain_pem,
        created_at: utc(r, "created_at")?,
    })
}

async fn read_certificate(c: &mut PgConnection, id: Uuid) -> Result<IssuedCertificate, ApiError> {
    let row = sql::query(concat!("SELECT ", cert_cols!(), " WHERE cert.id = $1"))
        .bind(id)
        .fetch_optional(&mut *c)
        .await?
        .ok_or_else(ApiError::not_found)?;
    certificate_of(&row, OffsetDateTime::now_utc())
}

#[utoipa::path(
    get,
    path = "/v1/pki/certificates",
    operation_id = "list_certificates",
    tag = "certificates",
    summary = "Certificates the workspace's authorities issued",
    params(CertificateFilter),
    responses((status = 200, description = "Newest first (soonest to expire first with `expires_within_days`)", body = CertificateList), ListErrors),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn list_certificates(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiQuery(filter): ApiQuery<CertificateFilter>,
) -> Result<Json<CertificateList>, ApiError> {
    if filter.expires_within_days.is_some_and(|d| d > 3650) {
        return Err(ApiError::validation(
            "`expires_within_days` must be at most 3650",
        ));
    }
    let (items, truncated) = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let ca_id = match filter.ca_id.as_deref() {
                    Some(p) => Some(Pid::CertificateAuthority.resolve(c, p).await?),
                    None => None,
                };
                let rows = sql::query(concat!(
                    "SELECT ",
                    cert_cols!(),
                    " WHERE ($1::uuid IS NULL OR cert.ca_id = $1) \
                       AND ($2::int IS NULL OR (cert.revoked_at IS NULL AND cert.not_after <= now() + make_interval(days => $2))) \
                     ORDER BY CASE WHEN $2::int IS NULL THEN NULL ELSE cert.not_after END ASC, cert.created_at DESC \
                     LIMIT $3"
                ))
                .bind(ca_id)
                .bind(filter.expires_within_days.map(|d| d as i32))
                .bind(MAX_LIST + 1)
                .fetch_all(&mut *c)
                .await?;
                let mut rows = rows;
                let truncated = super::super::cap(&mut rows, MAX_LIST);
                let now = OffsetDateTime::now_utc();
                let items = rows
                    .iter()
                    .map(|r| certificate_of(r, now))
                    .collect::<Result<Vec<_>, _>>()?;
                Ok::<_, ApiError>((items, truncated))
            })
        })
        .await?;
    Ok(Json(CertificateList { items, truncated }))
}

#[utoipa::path(
    get,
    path = "/v1/pki/certificates/{certificate_id}",
    operation_id = "get_certificate",
    tag = "certificates",
    summary = "One issued certificate, with its chain",
    params(("certificate_id" = String, Path, description = "Certificate id (`crt_...`)")),
    responses((status = 200, description = "The certificate", body = IssuedCertificate), ReadErrors),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn get_certificate(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(id_ref): ApiPath<String>,
) -> Result<Json<IssuedCertificate>, ApiError> {
    let id = resolve(&state, org, Pid::Certificate, &id_ref).await?;
    let cert = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move { read_certificate(c, id).await })
        })
        .await?;
    Ok(Json(cert))
}

pub(super) fn profile(p: Option<&str>) -> Result<Profile, ApiError> {
    match p.map(str::trim) {
        None | Some("server") => Ok(Profile::Server),
        Some("client") => Ok(Profile::Client),
        Some("server_client") => Ok(Profile::ServerClient),
        Some(_) => Err(ApiError::validation(
            "`profile` must be server, client or server_client",
        )),
    }
}

/// Whether the plan has room for a certificate of `subject` and `alt_names`. One that renews an active certificate takes
/// its place, so a workspace at its limit can always renew.
async fn room_for_certificate(
    c: &mut PgConnection,
    org_id: Uuid,
    subject: &str,
    alt_names: &str,
) -> Result<(), ApiError> {
    let renews: bool = sql::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM certificates WHERE revoked_at IS NULL AND not_after > now() \
           AND subject = $1 AND alt_names = $2::text::jsonb)",
    )
    .bind(subject)
    .bind(alt_names)
    .fetch_one(&mut *c)
    .await?;
    if renews {
        return Ok(());
    }
    plans::room(c, org_id, Counted::ActiveCertificates).await
}

fn profile_key(p: Profile) -> &'static str {
    match p {
        Profile::Client => "client",
        Profile::ServerClient => "server_client",
        _ => "server",
    }
}

#[utoipa::path(
    post,
    path = "/v1/pki/authorities/{ca_id}/certificates",
    operation_id = "issue_certificate",
    tag = "certificates",
    summary = "Issue a certificate from a certificate request. Workspace owners and admins.",
    params(("ca_id" = String, Path, description = "The issuing authority (`ca_...`)")),
    request_body = NewCertificate,
    responses(
        (status = 201, description = "Issued", body = IssuedCertificate),
        (status = 503, description = "The gateway is not reachable; nothing was issued"),
        CreateErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn issue(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(ca_id_ref): ApiPath<String>,
    input: Result<ApiJson<NewCertificate>, ApiError>,
) -> Result<Response, ApiError> {
    require_manager(&org)?;
    let ca_id = resolve(&state, org, Pid::CertificateAuthority, &ca_id_ref).await?;
    let ApiJson(input) = input?;
    let profile = profile(input.profile.as_deref())?;
    let lifetime = input.validity_days.unwrap_or(DEFAULT_LEAF_DAYS);
    if lifetime == 0 {
        return Err(ApiError::validation("`validity_days` must be at least 1"));
    }
    let csr = Csr::parse(input.csr.trim().as_bytes()).map_err(|e| {
        ApiError::validation(format!(
            "`csr` is not a valid, signed certificate request: {e}"
        ))
    })?;
    let names = match &input.names {
        Some(n) if !n.is_empty() => n.to_alt()?,
        _ => csr.alt_names.clone(),
    };
    let names = names.normalized().map_err(invalid)?;
    if names.is_empty() {
        return Err(ApiError::validation(
            "a certificate needs at least one name (`names`, or in the request)",
        ));
    }
    let signer = ca_signer(&state)?;
    let org_id = org.org_id;
    let actor = org.actor();
    let user = org.user;
    let now = OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .unwrap_or_else(|_| OffsetDateTime::now_utc());
    let not_before = now - Duration::seconds(BACKDATE_SECS);
    let issuer = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move { read_signing(c, ca_id, false).await })
        })
        .await?;
    if issuer.status != "active" {
        return Err(ApiError::conflict("this authority is not active"));
    }
    // Never before the authority's own start (an outside root may have certified it a moment ago).
    let not_before = not_before.max(OffsetDateTime::from(issuer.chain[0].validity().0));
    let mut not_after = not_before + days(lifetime);
    if let Some(end) = issuer.not_after {
        if end <= now {
            return Err(ApiError::conflict("this authority has expired"));
        }
        not_after = not_after.min(end);
    }
    let template = Template {
        profile,
        subject: csr.subject.clone(),
        public_key: csr.public_key.clone(),
        alt_names: names.clone(),
        not_before: system(not_before),
        not_after: system(not_after),
        path_len: None,
        name_constraints: DnsConstraints::default(),
        crl_url: issuer.crl_url.clone(),
    };
    // The same checks the gateway makes before it signs, so a refusal says why.
    cert::check(&template, &issuer.chain).map_err(invalid)?;
    let spec = CertificateSpec::from_template(&template).map_err(invalid)?;
    let alt_json =
        serde_json::to_string(&names).map_err(|_| ApiError::new(Kind::Internal, "names"))?;
    let (subject, alts) = (csr.subject.to_string(), alt_json.clone());
    let issuance = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                room_for_certificate(c, org_id, &subject, &alts).await?;
                insert_issuance(c, org_id, ca_id, "certificate", &spec).await
            })
        })
        .await?;
    let der = signer.sign(org_id, issuance).await.map_err(|e| match e {
        PkiError::Refused => {
            ApiError::unprocessable("the gateway refused to sign this certificate")
        }
        e => unavailable(e),
    })?;
    let cert = Certificate::from_der(&der).map_err(|_| unavailable(PkiError::Malformed))?;
    let issuer_key = issuer.chain[0].subject_public_key_info();
    if cert.subject_public_key_info() != &csr.public_key
        || !cert.verify_signed_by(issuer_key)
        || cert.is_ca()
        || cert.subject_name() != &csr.subject
    {
        return Err(unavailable(PkiError::Malformed));
    }
    let (nb, na) = cert.validity();
    let serial = cert.serial_hex();
    let key_type = csr.key_type.name();
    let common_name = ls_pki::name::common_name(&csr.subject);
    let row = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                // The plan's room was checked before signing. A signed certificate is always recorded, so it can be revoked,
                // even when two requests at once took the last place.
                let id: Uuid = sql::query_scalar(
                    "INSERT INTO certificates (org_id, ca_id, serial, profile, subject, common_name, alt_names, key_type, \
                         not_before, not_after, der, fingerprint, created_by) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7::text::jsonb, $8, $9, $10, $11, $12, $13) RETURNING id",
                )
                .bind(org_id)
                .bind(ca_id)
                .bind(&serial)
                .bind(profile_key(profile))
                .bind(cert.subject())
                .bind(common_name)
                .bind(alt_json)
                .bind(&key_type)
                .bind(OffsetDateTime::from(nb))
                .bind(OffsetDateTime::from(na))
                .bind(cert.der())
                .bind(cert.fingerprint_sha256())
                .bind(user)
                .fetch_one(&mut *c)
                .await?;
                audit::append(c, org_id, &audit::certificate_issued(actor, org_id, ca_id, id, &serial, &key_type)).await?;
                read_certificate(c, id).await
            })
        })
        .await?;
    Ok(created(format!("/v1/pki/certificates/{}", row.id), row))
}

#[utoipa::path(
    post,
    path = "/v1/pki/certificates/{certificate_id}/revoke",
    operation_id = "revoke_certificate",
    tag = "certificates",
    summary = "Revoke a certificate: it goes on its authority's revocation list, signed again at once. Owners and admins.",
    params(("certificate_id" = String, Path, description = "Certificate id (`crt_...`)")),
    request_body = Revocation,
    responses((status = 200, description = "Revoked", body = IssuedCertificate), WriteErrors),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn revoke(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(id_ref): ApiPath<String>,
    input: Result<ApiJson<Revocation>, ApiError>,
) -> Result<Json<IssuedCertificate>, ApiError> {
    require_manager(&org)?;
    let id = resolve(&state, org, Pid::Certificate, &id_ref).await?;
    let ApiJson(input) = input?;
    let reason = match input.reason.as_deref() {
        None => Reason::Unspecified,
        Some(r) => Reason::from_key(r.trim()).ok_or_else(|| {
            ApiError::validation(
                "`reason` must be unspecified, key_compromise, ca_compromise, affiliation_changed, superseded, \
                 cessation_of_operation or privilege_withdrawn",
            )
        })?,
    };
    let org_id = org.org_id;
    let actor = org.actor();
    let (cert, ca_id) = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let row = sql::query(
                    "UPDATE certificates SET revoked_at = now(), revocation_reason = $2 \
                     WHERE id = $1 AND revoked_at IS NULL RETURNING ca_id, serial",
                )
                .bind(id)
                .bind(reason.key())
                .fetch_optional(&mut *c)
                .await?;
                let Some(row) = row else {
                    let cert = read_certificate(c, id).await?;
                    return Err(if cert.revoked_at.is_some() {
                        ApiError::conflict("this certificate is already revoked")
                    } else {
                        ApiError::not_found()
                    });
                };
                let ca_id: Uuid = row.try_get("ca_id")?;
                let serial: String = row.try_get("serial")?;
                // The next fetch of the list signs a new one even if this one cannot be signed now.
                sql::query(
                    "UPDATE certificate_authorities SET crl_next_update = NULL WHERE id = $1",
                )
                .bind(ca_id)
                .execute(&mut *c)
                .await?;
                audit::append(
                    c,
                    org_id,
                    &audit::certificate_revoked(actor, org_id, ca_id, id, &serial, reason),
                )
                .await?;
                Ok::<_, ApiError>((read_certificate(c, id).await?, ca_id))
            })
        })
        .await?;
    if let Err(e) = sign_crl(&state, org_id, ca_id).await {
        tracing::warn!(ca_id = %ca_id, kind = ?e.kind, "the revocation list was not signed again at once");
    }
    Ok(Json(cert))
}
