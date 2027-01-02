//! Key versions and the operations with a public key.

use super::*;

// ---- versions and public operations ----

#[utoipa::path(
    get,
    path = "/v1/kms/keys/{key_id}/versions",
    operation_id = "list_kms_key_versions",
    tag = "kms",
    summary = "A key's versions, newest first (the project's viewers)",
    params(("key_id" = Uuid, Path, description = "Key id")),
    responses(
        (status = 200, description = "Newest first", body = KmsKeyVersionList),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn list_versions(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(key_id): ApiPath<Uuid>,
) -> Result<Json<KmsKeyVersionList>, ApiError> {
    let access = state.access(org);
    let items = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let key = read_key(c, key_id, false).await?;
                require_viewer(c, &access, key.project_id).await?;
                let rows = sql::query(
                    "SELECT version, public_key IS NOT NULL AS has_public_key, created_at \
                     FROM kms_key_versions WHERE key_id = $1 ORDER BY version DESC",
                )
                .bind(key_id)
                .fetch_all(&mut *c)
                .await?;
                rows.iter()
                    .map(|r| {
                        let version = u32_col(r, "version")?;
                        Ok(KmsKeyVersion {
                            version,
                            retired: version < key.min_version,
                            has_public_key: r.try_get("has_public_key")?,
                            created_at: utc(r, "created_at")?,
                        })
                    })
                    .collect::<sql::Result<Vec<_>>>()
                    .map_err(ApiError::from)
            })
        })
        .await?;
    Ok(Json(KmsKeyVersionList { items }))
}

/// The key and the public key of one of its versions (`None` when the version has none or does not exist).
async fn public_key_of(
    c: &mut PgConnection,
    access: &Access,
    key_id: Uuid,
    version: Option<u32>,
) -> Result<(KmsKey, u32, Option<Vec<u8>>), ApiError> {
    let key = read_key(c, key_id, false).await?;
    require_viewer(c, access, key.project_id).await?;
    let v = version.unwrap_or(key.primary_version);
    let stored = i32::try_from(v).map_err(|_| ApiError::not_found())?;
    let pk: Option<Option<Vec<u8>>> = sql::query_scalar(
        "SELECT public_key FROM kms_key_versions WHERE key_id = $1 AND version = $2",
    )
    .bind(key_id)
    .bind(stored)
    .fetch_optional(&mut *c)
    .await?;
    Ok((key, v, pk.flatten()))
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct PublicKeyParams {
    /// The version; the primary version when left out.
    #[serde(default)]
    pub version: Option<u32>,
}

#[utoipa::path(
    get,
    path = "/v1/kms/keys/{key_id}/public-key",
    operation_id = "get_kms_public_key",
    tag = "kms",
    summary = "The public key of an asymmetric key's version (the project's viewers)",
    description = "Encrypt to an `x-wing` key, or check an `ml-dsa`/`ed25519` signature, anywhere with this and no call to Locksmith.",
    params(("key_id" = Uuid, Path, description = "Key id"), PublicKeyParams),
    responses(
        (status = 200, description = "The public key", body = KmsPublicKey),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn public_key(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(key_id): ApiPath<Uuid>,
    ApiQuery(params): ApiQuery<PublicKeyParams>,
) -> Result<Json<KmsPublicKey>, ApiError> {
    let access = state.access(org);
    let out = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move { public_key_of(c, &access, key_id, params.version).await })
        })
        .await?;
    let (key, version, pk) = out;
    let pk = pk.ok_or_else(ApiError::not_found)?;
    Ok(Json(KmsPublicKey {
        key_id: key.id,
        version,
        spec: key.spec,
        public_key: B64.encode(pk),
    }))
}

#[utoipa::path(
    post,
    path = "/v1/kms/keys/{key_id}/verify",
    operation_id = "verify_kms_signature",
    tag = "kms",
    summary = "Check a signature made with a key (the project's viewers)",
    description = "Uses only the public key of the version the signature names, so a person may check what an agent signed. A retired version or a key pending deletion still verifies: verifying needs no secret.",
    params(("key_id" = Uuid, Path, description = "Key id")),
    request_body = KmsVerifyRequest,
    responses(
        (status = 200, description = "Whether it holds", body = KmsVerifyResult),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn verify(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(key_id): ApiPath<Uuid>,
    ApiJson(input): ApiJson<KmsVerifyRequest>,
) -> Result<Json<KmsVerifyResult>, ApiError> {
    let message = b64("message", &input.message)?;
    let token = b64("signature", &input.signature)?;
    let header = ls_kms::TokenHeader::parse(&token)
        .map_err(|_| ApiError::validation("`signature` is not a Locksmith signature token"))?;
    let access = state.access(org);
    let (key, pk, public_id) = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let (key, _, pk) =
                    public_key_of(c, &access, key_id, Some(header.key_version)).await?;
                let public_id = key_public_id(c, key_id).await?;
                Ok::<_, ApiError>((key, pk, public_id))
            })
        })
        .await?;
    let spec = spec_of_key(&key)?;
    if spec.usage() != Usage::SignVerify {
        return Err(ApiError::unprocessable("this key does not sign"));
    }
    let result = ls_kms::verify_token(
        &token_ids(key.id, &public_id),
        spec,
        |_| pk.clone(),
        &message,
        &token,
    );
    match result {
        Ok(valid) => Ok(Json(KmsVerifyResult {
            valid,
            key_version: header.key_version,
        })),
        Err(ls_kms::KmsError::TooLarge) => {
            Err(ApiError::validation("`message` must be at most 64 KiB"))
        }
        Err(ls_kms::KmsError::WrongKey) => Err(ApiError::unprocessable(
            "the signature was not made with this key",
        )),
        Err(ls_kms::KmsError::VersionUnavailable) => Err(ApiError::unprocessable(
            "the signature names a version this key does not have",
        )),
        Err(_) => Ok(Json(KmsVerifyResult {
            valid: false,
            key_version: header.key_version,
        })),
    }
}
