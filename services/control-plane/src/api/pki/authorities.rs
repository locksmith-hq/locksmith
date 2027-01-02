//! Certificate authorities.

use super::*;

fn authority_of(r: &PgRow) -> Result<Authority, ApiError> {
    let alg: String = r.try_get("algorithm")?;
    let parent_id: Option<String> = r.try_get("parent_public_id")?;
    let external: bool = r.try_get("external")?;
    let certificate: Option<Vec<u8>> = r.try_get("certificate")?;
    let request: Option<Vec<u8>> = r.try_get("request")?;
    let constraints: DnsConstraints =
        serde_json::from_str(&r.try_get::<String, _>("name_constraints")?).unwrap_or_default();
    let cert = certificate
        .as_deref()
        .map(Certificate::from_der)
        .transpose()
        .map_err(|_| ApiError::new(Kind::Internal, "a stored certificate does not parse"))?;
    let status: String = r.try_get("status")?;
    Ok(Authority {
        id: r.try_get("public_id")?,
        name: r.try_get("name")?,
        kind: if external {
            "external"
        } else if parent_id.is_some() {
            "intermediate"
        } else {
            "root"
        }
        .to_owned(),
        parent_id,
        post_quantum: Algorithm::from_key(&alg).is_some_and(Algorithm::is_post_quantum),
        algorithm: alg,
        subject: r.try_get("subject")?,
        not_before: r
            .try_get::<Option<OffsetDateTime>, _>("not_before")?
            .map(|t| t.to_offset(time::UtcOffset::UTC)),
        not_after: r
            .try_get::<Option<OffsetDateTime>, _>("not_after")?
            .map(|t| t.to_offset(time::UtcOffset::UTC)),
        path_len: r.try_get("path_len")?,
        permitted_dns: constraints.permitted,
        excluded_dns: constraints.excluded,
        crl_url: r.try_get("crl_url")?,
        revoked_at: r
            .try_get::<Option<OffsetDateTime>, _>("revoked_at")?
            .map(|t| t.to_offset(time::UtcOffset::UTC)),
        revocation_reason: r.try_get("revocation_reason")?,
        fingerprint: cert.as_ref().map(Certificate::fingerprint_sha256),
        certificate_pem: cert.as_ref().map(Certificate::to_pem),
        request_pem: match (status.as_str(), request) {
            ("pending", Some(der)) => Some(ls_pki::pem::encode("CERTIFICATE REQUEST", &der)),
            _ => None,
        },
        status,
        created_at: utc(r, "created_at")?,
    })
}

/// One authority of the workspace the connection is bound to.
pub async fn read_authority(c: &mut PgConnection, id: Uuid) -> Result<Authority, ApiError> {
    let row = sql::query(concat!(
        "SELECT ",
        ca_cols!(),
        " FROM certificate_authorities WHERE id = $1"
    ))
    .bind(id)
    .fetch_optional(&mut *c)
    .await?
    .ok_or_else(ApiError::not_found)?;
    authority_of(&row)
}

/// An authority that can sign: its algorithm, wrapped key, and its chain (its own certificate first).
pub(super) struct Signing {
    pub(super) status: String,
    pub(super) chain: Vec<Certificate>,
    path_len: Option<i32>,
    pub(super) not_after: Option<OffsetDateTime>,
    pub(super) crl_url: Option<String>,
}

fn signing_of(r: &PgRow) -> Result<Option<Signing>, ApiError> {
    let Some(own) = r.try_get::<Option<Vec<u8>>, _>("certificate")? else {
        return Ok(None);
    };
    let above: Vec<Vec<u8>> = r.try_get("chain")?;
    let chain = std::iter::once(own)
        .chain(above)
        .map(|d| Certificate::from_der(&d))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| ApiError::new(Kind::Internal, "a stored certificate does not parse"))?;
    Ok(Some(Signing {
        status: r.try_get("status")?,
        chain,
        path_len: r.try_get("path_len")?,
        not_after: r.try_get("not_after")?,
        crl_url: r.try_get("crl_url")?,
    }))
}

pub(super) async fn read_signing(
    c: &mut PgConnection,
    id: Uuid,
    lock: bool,
) -> Result<Signing, ApiError> {
    let q = if lock {
        "SELECT status, certificate, chain, path_len, not_after, crl_url \
         FROM certificate_authorities WHERE id = $1 FOR UPDATE"
    } else {
        "SELECT status, certificate, chain, path_len, not_after, crl_url \
         FROM certificate_authorities WHERE id = $1"
    };
    let row = sql::query(q)
        .bind(id)
        .fetch_optional(&mut *c)
        .await?
        .ok_or_else(ApiError::not_found)?;
    signing_of(&row)?.ok_or_else(|| ApiError::conflict("this authority has no certificate yet"))
}

pub(super) async fn insert_issuance(
    c: &mut PgConnection,
    org_id: Uuid,
    ca_id: Uuid,
    kind: &str,
    spec: &impl Serialize,
) -> Result<Uuid, ApiError> {
    let spec = serde_json::to_string(spec).map_err(|_| ApiError::new(Kind::Internal, "spec"))?;
    Ok(sql::query_scalar(
        "INSERT INTO certificate_issuances (org_id, ca_id, kind, spec) VALUES ($1, $2, $3, $4::text::jsonb) RETURNING id",
    )
    .bind(org_id)
    .bind(ca_id)
    .bind(kind)
    .bind(spec)
    .fetch_one(&mut *c)
    .await?)
}

// ---------------------------------------------------------------------------------------------------------------
// Authorities.

#[utoipa::path(
    get,
    path = "/v1/pki/authorities",
    operation_id = "list_certificate_authorities",
    tag = "certificates",
    summary = "The workspace's certificate authorities",
    responses((status = 200, description = "Oldest first", body = AuthorityList), ListErrors),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn list_authorities(
    State(state): State<AppState>,
    org: OrgBinding,
) -> Result<Json<AuthorityList>, ApiError> {
    let items = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let rows = sql::query(concat!(
                    "SELECT ",
                    ca_cols!(),
                    " FROM certificate_authorities ORDER BY created_at LIMIT $1"
                ))
                .bind(MAX_LIST)
                .fetch_all(&mut *c)
                .await?;
                rows.iter().map(authority_of).collect::<Result<Vec<_>, _>>()
            })
        })
        .await?;
    Ok(Json(AuthorityList { items }))
}

#[utoipa::path(
    get,
    path = "/v1/pki/authorities/{ca_id}",
    operation_id = "get_certificate_authority",
    tag = "certificates",
    summary = "One certificate authority, with its certificate",
    params(("ca_id" = String, Path, description = "Authority id (`ca_...`)")),
    responses((status = 200, description = "The authority", body = Authority), ReadErrors),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn get_authority(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(ca_id_ref): ApiPath<String>,
) -> Result<Json<Authority>, ApiError> {
    let ca_id = resolve(&state, org, Pid::CertificateAuthority, &ca_id_ref).await?;
    let a = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move { read_authority(c, ca_id).await })
        })
        .await?;
    Ok(Json(a))
}

#[utoipa::path(
    post,
    path = "/v1/pki/authorities",
    operation_id = "create_certificate_authority",
    tag = "certificates",
    summary = "Make a root (no parent) or an intermediate (a parent signs it). Workspace owners and admins.",
    request_body = NewAuthority,
    responses(
        (status = 201, description = "Made and active", body = Authority),
        (status = 503, description = "The core or the gateway is not reachable; nothing was made"),
        CreateErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn create_authority(
    State(state): State<AppState>,
    org: OrgBinding,
    input: Result<ApiJson<NewAuthority>, ApiError>,
) -> Result<Response, ApiError> {
    require_manager(&org)?;
    let ApiJson(input) = input?;
    let name = check_name(&input.name)?;
    let alg = algorithm(input.algorithm.as_deref())?;
    let subject = input.subject.subject();
    subject.to_name().map_err(invalid)?;
    let constraints = DnsConstraints {
        permitted: input.permitted_dns.clone(),
        excluded: input.excluded_dns.clone(),
    }
    .normalized()
    .map_err(invalid)?;
    if let Some(url) = &input.crl_url
        && !(url.starts_with("http://") || url.starts_with("https://"))
    {
        return Err(ApiError::validation(
            "`crl_url` must be an http or https URL",
        ));
    }
    if input.path_len.is_some_and(|n| n > MAX_PATH_LEN) {
        return Err(ApiError::validation("`path_len` must be between 0 and 10"));
    }
    // Fail before any work when there is no core to make the key.
    ca_keys(&state)?;
    let now = OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .unwrap_or_else(|_| OffsetDateTime::now_utc());
    let not_before = now - Duration::seconds(BACKDATE_SECS);
    let ca_id = Uuid::now_v7();
    let org_id = org.org_id;
    let actor = org.actor();
    let user = org.user;

    // The name is free (checked again when the row goes in).
    let taken: bool = state
        .db()
        .with_org(org, {
            let name = name.clone();
            move |c| {
                Box::pin(async move {
                    plans::room(c, org_id, Counted::CertificateAuthorities).await?;
                    Ok::<bool, ApiError>(
                        sql::query_scalar(
                            "SELECT EXISTS (SELECT 1 FROM certificate_authorities WHERE name = $1)",
                        )
                        .bind(name)
                        .fetch_one(c)
                        .await?,
                    )
                })
            }
        })
        .await?;
    if taken {
        return Err(ApiError::conflict(
            "an authority with that name already exists",
        ));
    }

    let parent_id = match input.parent_id.as_deref() {
        Some(p) => Some(resolve(&state, org, Pid::CertificateAuthority, p).await?),
        None => None,
    };
    let Some(parent_id) = parent_id else {
        // A root: the core makes the key and signs the root's certificate with it.
        let lifetime = days(input.validity_days.unwrap_or(DEFAULT_ROOT_DAYS));
        let request = ProvisionRequest {
            org_id,
            ca_id,
            algorithm: alg,
            self_sign: Some(RootSpec {
                subject,
                not_before: not_before.unix_timestamp(),
                not_after: (not_before + lifetime).unix_timestamp(),
                path_len: input.path_len,
                name_constraints: constraints.clone(),
                crl_url: input.crl_url.clone(),
            }),
            request: None,
        };
        // The template the core will sign, checked here first so a refusal says why.
        let probe = request
            .self_sign
            .as_ref()
            .map(|r| (r.not_before, r.not_after));
        if let Some((nb, na)) = probe
            && Duration::seconds(na - nb)
                > Duration::try_from(cert::MAX_ROOT_LIFETIME).unwrap_or(Duration::MAX)
        {
            return Err(ApiError::validation("a root lives at most 25 years"));
        }
        let key = provision_key(&state, &request).await?;
        let cert = key
            .certificate
            .clone()
            .ok_or_else(|| unavailable(PkiError::Malformed))?;
        let a = state
            .db()
            .with_org(org, move |c| {
                Box::pin(async move {
                    insert_authority(
                        c,
                        user,
                        org_id,
                        ca_id,
                        &name,
                        None,
                        alg,
                        &key,
                        Some(&cert),
                        &[],
                        &constraints,
                        input.path_len,
                        input.crl_url.as_deref(),
                    )
                    .await?;
                    let facts = AuthorityFacts {
                        org_id,
                        ca_id,
                        parent_id: None,
                        algorithm: alg,
                    };
                    audit::append(c, org_id, &audit::authority_created(actor, &facts)).await?;
                    read_authority(c, ca_id).await
                })
            })
            .await?;
        return Ok(created(format!("/v1/pki/authorities/{}", a.id), a));
    };

    // An intermediate: the core makes the key, the parent signs it at the gateway.
    let signer = ca_signer(&state)?;
    let parent = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move { read_signing(c, parent_id, false).await })
        })
        .await?;
    if parent.status != "active" {
        return Err(ApiError::conflict("the parent authority is not active"));
    }
    if parent.path_len == Some(0) {
        return Err(ApiError::validation(
            "the parent authority may not sign another authority (its path length is 0)",
        ));
    }
    let not_before = not_before.max(OffsetDateTime::from(parent.chain[0].validity().0));
    let mut not_after = not_before + days(input.validity_days.unwrap_or(DEFAULT_INTERMEDIATE_DAYS));
    if input.validity_days.is_none()
        && let Some(end) = parent.not_after
    {
        not_after = not_after.min(end);
    }
    let path_len = input.path_len.or(Some(0));
    let request = ProvisionRequest {
        org_id,
        ca_id,
        algorithm: alg,
        self_sign: None,
        request: None,
    };
    let key = provision_key(&state, &request).await?;
    use der::Decode as _;
    let spki = spki::SubjectPublicKeyInfoOwned::from_der(&key.public_key)
        .map_err(|_| unavailable(PkiError::Malformed))?;
    let template = Template {
        profile: Profile::Intermediate,
        subject: subject.to_name().map_err(invalid)?,
        public_key: spki.clone(),
        alt_names: AltNames::default(),
        not_before: system(not_before),
        not_after: system(not_after),
        path_len,
        name_constraints: constraints.clone(),
        crl_url: parent.crl_url.clone(),
    };
    cert::check(&template, &parent.chain).map_err(invalid)?;
    let spec = CertificateSpec::from_template(&template).map_err(invalid)?;
    let parent_chain: Vec<Vec<u8>> = parent.chain.iter().map(|c| c.der().to_vec()).collect();
    let issuance = state
        .db()
        .with_org(org, {
            let name = name.clone();
            let key = key.clone();
            let constraints = constraints.clone();
            let crl_url = input.crl_url.clone();
            move |c| {
                Box::pin(async move {
                    // Pending until the parent's signature is back.
                    insert_authority(
                        c,
                        user,
                        org_id,
                        ca_id,
                        &name,
                        Some(parent_id),
                        alg,
                        &key,
                        None,
                        &parent_chain,
                        &constraints,
                        path_len,
                        crl_url.as_deref(),
                    )
                    .await?;
                    insert_issuance(c, org_id, parent_id, "certificate", &spec).await
                })
            }
        })
        .await?;
    let signed = signer.sign(org_id, issuance).await;
    let checked = signed.and_then(|der| {
        let c = Certificate::from_der(&der).map_err(|_| PkiError::Malformed)?;
        let ok = c.subject_public_key_info() == &spki
            && c.verify_signed_by(parent.chain[0].subject_public_key_info())
            && c.is_ca()
            && c.subject_name() == &template.subject;
        if ok { Ok(c) } else { Err(PkiError::Malformed) }
    });
    let cert = match checked {
        Ok(c) => c,
        Err(e) => {
            discard_pending(&state, org_id, ca_id, issuance).await;
            return Err(match e {
                PkiError::Refused => {
                    ApiError::unprocessable("the gateway refused to sign this authority")
                }
                e => unavailable(e),
            });
        }
    };
    let a = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                activate(c, ca_id, &cert).await?;
                let facts = AuthorityFacts {
                    org_id,
                    ca_id,
                    parent_id: Some(parent_id),
                    algorithm: alg,
                };
                audit::append(c, org_id, &audit::authority_created(actor, &facts)).await?;
                read_authority(c, ca_id).await
            })
        })
        .await?;
    Ok(created(format!("/v1/pki/authorities/{}", a.id), a))
}

#[allow(clippy::too_many_arguments)]
/// Store a new authority with the key the core made. With no certificate it is `pending`; a key that came with a
/// certificate request is marked as one an outside root certifies.
pub async fn insert_authority(
    c: &mut PgConnection,
    user: Option<Uuid>,
    org_id: Uuid,
    ca_id: Uuid,
    name: &str,
    parent_id: Option<Uuid>,
    alg: Algorithm,
    key: &clients::NewCaKey,
    cert: Option<&Certificate>,
    chain: &[Vec<u8>],
    constraints: &DnsConstraints,
    path_len: Option<u8>,
    crl_url: Option<&str>,
) -> Result<(), ApiError> {
    plans::room(c, org_id, Counted::CertificateAuthorities).await?;
    let (subject, nb, na) = match cert {
        Some(cert) => {
            let (nb, na) = cert.validity();
            (
                cert.subject(),
                Some(OffsetDateTime::from(nb)),
                Some(OffsetDateTime::from(na)),
            )
        }
        None => (String::new(), None, None),
    };
    let constraints = serde_json::to_string(constraints)
        .map_err(|_| ApiError::new(Kind::Internal, "constraints"))?;
    let n = sql::query(
        "INSERT INTO certificate_authorities (id, org_id, name, parent_id, external, algorithm, status, public_key, \
             wrapped_key, wrap_key_id, certificate, chain, request, subject, not_before, not_after, path_len, \
             name_constraints, crl_url, created_by) \
         VALUES ($1, $2, $3, $4, $5, $6, CASE WHEN $11::bytea IS NULL THEN 'pending' ELSE 'active' END, $7, $8, $9, \
             $11, $12, $13, $14, $15, $16, $17, $18::text::jsonb, $19, $10) \
         ON CONFLICT (org_id, name) DO NOTHING",
    )
    .bind(ca_id)
    .bind(org_id)
    .bind(name)
    .bind(parent_id)
    .bind(key.request.is_some())
    .bind(alg.key())
    .bind(&key.public_key)
    .bind(&key.wrapped_key)
    .bind(&key.wrap_key_id)
    .bind(user)
    .bind(cert.map(|c| c.der().to_vec()))
    .bind(chain)
    .bind(&key.request)
    .bind(subject)
    .bind(nb)
    .bind(na)
    .bind(path_len.map(i32::from))
    .bind(constraints)
    .bind(crl_url)
    .execute(&mut *c)
    .await?
    .rows_affected();
    if n == 0 {
        return Err(ApiError::conflict(
            "an authority with that name already exists",
        ));
    }
    Ok(())
}

/// A pending authority takes its certificate and becomes active.
pub async fn activate(
    c: &mut PgConnection,
    ca_id: Uuid,
    cert: &Certificate,
) -> Result<(), ApiError> {
    let (nb, na) = cert.validity();
    let n = sql::query(
        "UPDATE certificate_authorities SET certificate = $2, subject = $3, not_before = $4, not_after = $5, \
             status = 'active', updated_at = now() \
         WHERE id = $1 AND status = 'pending'",
    )
    .bind(ca_id)
    .bind(cert.der())
    .bind(cert.subject())
    .bind(OffsetDateTime::from(nb))
    .bind(OffsetDateTime::from(na))
    .execute(&mut *c)
    .await?
    .rows_affected();
    if n == 0 {
        return Err(ApiError::conflict(
            "this authority is not waiting for a certificate",
        ));
    }
    Ok(())
}

/// Remove an intermediate whose certificate never came back, so its name is free again.
/// Only this intermediate's own issuance goes: other requests on the parent may be in flight.
async fn discard_pending(state: &AppState, org_id: Uuid, ca_id: Uuid, issuance: Uuid) {
    let done = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                sql::query("DELETE FROM certificate_issuances WHERE id = $1 AND completed_at IS NULL")
                    .bind(issuance)
                    .execute(&mut *c)
                    .await?;
                sql::query("DELETE FROM certificate_authorities WHERE id = $1 AND status = 'pending' AND NOT external")
                    .bind(ca_id)
                    .execute(&mut *c)
                    .await?;
                Ok::<_, ApiError>(())
            })
        })
        .await;
    if let Err(e) = done {
        tracing::warn!(org_id = %org_id, ca_id = %ca_id, error.type = e.error_type(), error.source = e.source_line(), "a pending certificate authority could not be removed");
    }
}

/// Why an intermediate is turned off. It goes on its parent's revocation list with this reason.
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
#[serde(deny_unknown_fields)]
pub struct DisableQuery {
    /// For an intermediate: `cessation_of_operation` (the default), `key_compromise`, `ca_compromise`,
    /// `superseded`, `affiliation_changed`, `privilege_withdrawn` or `unspecified`. A root takes none: it is on
    /// no list, so take it out of trust stores instead.
    #[serde(default)]
    pub reason: Option<String>,
}

#[utoipa::path(
    post,
    path = "/v1/pki/authorities/{ca_id}/disable",
    operation_id = "disable_certificate_authority",
    tag = "certificates",
    summary = "Turn an authority off: it issues nothing more. An intermediate is also revoked: it goes on its parent's revocation list, signed again at once. Owners and admins.",
    params(("ca_id" = String, Path, description = "Authority id (`ca_...`)"), DisableQuery),
    responses((status = 200, description = "Turned off", body = Authority), WriteErrors),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn disable_authority(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(ca_id_ref): ApiPath<String>,
    query: Result<ApiQuery<DisableQuery>, ApiError>,
) -> Result<Json<Authority>, ApiError> {
    require_manager(&org)?;
    let ca_id = resolve(&state, org, Pid::CertificateAuthority, &ca_id_ref).await?;
    let ApiQuery(query) = query?;
    let reason = match query.reason.as_deref() {
        None => None,
        Some(r) => Some(Reason::from_key(r.trim()).ok_or_else(|| {
            ApiError::validation(
                "`reason` must be unspecified, key_compromise, ca_compromise, affiliation_changed, superseded, \
                 cessation_of_operation or privilege_withdrawn",
            )
        })?),
    };
    let org_id = org.org_id;
    let actor = org.actor();
    let (a, parent) = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let current = read_authority(c, ca_id).await?;
                let intermediate = current.kind == "intermediate";
                if reason.is_some() && !intermediate {
                    return Err(ApiError::validation(
                        "a root is on no revocation list, so it takes no `reason`: take it out of trust stores instead",
                    ));
                }
                let revocation = intermediate.then(|| reason.unwrap_or(Reason::CessationOfOperation));
                let row = sql::query(
                    "UPDATE certificate_authorities SET status = 'disabled', updated_at = now(), \
                         revoked_at = CASE WHEN $2::text IS NULL THEN NULL ELSE now() END, revocation_reason = $2 \
                     WHERE id = $1 AND status = 'active' RETURNING parent_id, algorithm",
                )
                .bind(ca_id)
                .bind(revocation.map(Reason::key))
                .fetch_optional(&mut *c)
                .await?;
                let Some(row) = row else {
                    // Already off, or never on: say which.
                    return if current.status == "disabled" {
                        Ok((current, None))
                    } else {
                        Err(ApiError::conflict("this authority is not active"))
                    };
                };
                let parent_id: Option<Uuid> = row.try_get("parent_id")?;
                if let Some(parent) = parent_id {
                    // The parent's next list carries this intermediate, even if it cannot be signed now.
                    sql::query("UPDATE certificate_authorities SET crl_next_update = NULL WHERE id = $1")
                        .bind(parent)
                        .execute(&mut *c)
                        .await?;
                }
                let alg: String = row.try_get("algorithm")?;
                let facts = AuthorityFacts {
                    org_id,
                    ca_id,
                    parent_id,
                    algorithm: Algorithm::from_key(&alg).unwrap_or_default(),
                };
                audit::append(c, org_id, &audit::authority_disabled(actor, &facts, revocation)).await?;
                Ok::<_, ApiError>((read_authority(c, ca_id).await?, parent_id))
            })
        })
        .await?;
    if let Some(parent) = parent
        && let Err(e) = sign_crl(&state, org_id, parent).await
    {
        tracing::warn!(ca_id = %parent, kind = ?e.kind, "the revocation list was not signed again at once");
    }
    Ok(Json(a))
}

fn pem_response(content_type: &'static str, body: String) -> Response {
    let mut r = body.into_response();
    r.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    r
}

#[utoipa::path(
    get,
    path = "/v1/pki/authorities/{ca_id}/chain",
    operation_id = "get_certificate_authority_chain",
    tag = "certificates",
    summary = "The authority's certificate and every one above it up to the root (PEM): what clients trust",
    params(("ca_id" = String, Path, description = "Authority id (`ca_...`)")),
    responses(
        (status = 200, description = "PEM, the authority first and the root last", content_type = "application/pem-certificate-chain", body = String),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn authority_chain(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(ca_id_ref): ApiPath<String>,
) -> Result<Response, ApiError> {
    let ca_id = resolve(&state, org, Pid::CertificateAuthority, &ca_id_ref).await?;
    let s = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move { read_signing(c, ca_id, false).await })
        })
        .await?;
    let pem: String = s.chain.iter().map(Certificate::to_pem).collect();
    Ok(pem_response("application/pem-certificate-chain", pem))
}
