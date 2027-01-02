//! What the gateway asks and reports of a key.

use super::*;

// ---- internal: the gateway ----

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct MaterialParams {
    /// The agent asking. Its grant decides `operations`.
    pub agent_id: Uuid,
    /// The version a ciphertext, signature or MAC names, when the operation reads one. The answer
    /// carries the primary version and this one (when it is still live), never the whole history.
    #[serde(default)]
    pub version: Option<u32>,
}

/// One version's wrapped seed, for the gateway to unwrap. Never the seed.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct KmsVersionMaterial {
    pub version: u32,
    /// The key service key that wrapped it, e.g. `gateway:v1`.
    pub wrap_key_id: String,
    /// A0-7 `dek-wrap` blob of the seed (binding: org, key id, version, `dek-wrap`), standard base64.
    #[schema(content_encoding = "base64")]
    pub wrapped_key: String,
    /// `rsa-3072` only: the version's private key, encrypted under the seed (AES-256-GCM), standard base64. Useless
    /// without the seed, which only the gateway unwraps.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(content_encoding = "base64")]
    pub sealed_private_key: Option<String>,
}

/// What the gateway needs to run an agent's operation on a key.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct KmsKeyMaterial {
    pub key_id: Uuid,
    /// The key's public id (`kms_...`), the id agents are given. New tokens name
    /// `ls_kms::token_key_id` of it, never `key_id`.
    pub public_id: String,
    pub project_id: Uuid,
    pub spec: String,
    /// `enabled`, `disabled` or `pending_deletion`. Only `enabled` carries versions.
    pub state: String,
    pub primary_version: u32,
    pub min_version: u32,
    /// What the agent's grant allows now: empty without a live grant.
    pub operations: Vec<String>,
    /// The workspace used all the key operations its plan allows this month: the gateway refuses
    /// the operation (`429 operations_limit`), and no versions come.
    #[serde(default)]
    pub operations_limit_reached: bool,
    /// The primary version and the asked `version` when it lies in `min_version..=primary_version`;
    /// empty unless the key is enabled and the agent has a live grant.
    pub versions: Vec<KmsVersionMaterial>,
}

#[utoipa::path(
    get,
    path = "/internal/v1/kms/keys/{key_id}/material",
    operation_id = "get_internal_kms_key_material",
    tag = "internal",
    summary = "A key's wrapped versions and an agent's grant on it (gateway only; never a key)",
    description = "Rotates a key whose schedule is due first, so a scheduled rotation needs no job. Versions come only when the key is enabled and the agent holds an unexpired grant.",
    params(
        ("key_id" = String, Path, description = "The key's public id (`kms_...`), or its uuid"),
        MaterialParams,
        ("X-Locksmith-Org" = Uuid, Header, description = "The org the agent belongs to"),
    ),
    responses(
        (status = 200, description = "The key's state, the agent's operations and the wrapped versions", body = KmsKeyMaterial),
        InternalReadErrors,
    ),
    security(("service_token" = []))
)]
pub async fn internal_material(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
    ApiPath(key): ApiPath<String>,
    ApiQuery(params): ApiQuery<MaterialParams>,
) -> Result<Json<KmsKeyMaterial>, ApiError> {
    let kms = state.kms().cloned();
    let org_id = org.org_id;
    let (out, hold_changed) = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                // Agents are given the public id; the uuid still works for older callers. Inside
                // the bound org, so another org's key is a plain `404`.
                let key_id = match Uuid::parse_str(&key) {
                    Ok(id) => id,
                    Err(_) => crate::public_id::Kind::KmsKey.resolve(c, &key).await?,
                };
                material_for(
                    c,
                    kms.as_deref(),
                    org_id,
                    key_id,
                    params.agent_id,
                    params.version,
                )
                .await
            })
        })
        .await?;
    if hold_changed {
        state.forget_holds(org_id);
    }
    Ok(Json(out))
}

/// The workspace hold the monthly operations limit places. It stops [`OPS_STOP`], which
/// [`material_for`] checks: while any live hold stops it, agents get no key material. Placed when a
/// counted use reaches the plan's limit, lifted when the month's count is under it again (a new
/// month, or a plan with a higher limit or none).
pub const OPS_HOLD: &str = "kms.ops";

/// The stop the KMS checks. Any hold may name it: an admin or a security quarantine can pause key
/// operations the same way.
pub const OPS_STOP: &str = "kms_ops";

const OPS_HOLD_REASON: &str = "This workspace used every key operation its plan allows this month. \
     Agents' key operations start again when the monthly count resets, or on a plan with a higher limit.";

/// The plan's monthly KMS operations limit, `None` when it has none.
async fn ops_limit(c: &mut PgConnection, org_id: Uuid) -> Result<Option<i64>, ApiError> {
    Ok(crate::plans::read(c, org_id)
        .await?
        .limits
        .get(ls_entitlements::Limit::KmsOperationsPerMonth))
}

/// Bring the [`OPS_HOLD`] hold in line with the month's count: placed while the limit is reached, lifted once it is
/// not. Answers whether it changed (so the caller clears the holds cache after its transaction commits) and whether
/// any live hold stops key operations ([`OPS_STOP`]) once it ran, from one read of the holds. With no limit on the
/// plan the month's count is not read.
async fn ops_hold(
    c: &mut PgConnection,
    org_id: Uuid,
    limit: Option<i64>,
) -> Result<(bool, bool), ApiError> {
    let reached = match limit {
        Some(max) => crate::plans::kms_operations_this_month(c).await? >= max,
        None => false,
    };
    let holds = crate::holds::active(c, org_id).await?;
    let held = holds.0.iter().any(|h| h.key == OPS_HOLD);
    let others_stop = holds
        .0
        .iter()
        .any(|h| h.key != OPS_HOLD && h.stops.iter().any(|s| s == OPS_STOP));
    match (reached, held) {
        (true, false) => {
            let changed = crate::holds::place(
                c,
                org_id,
                OPS_HOLD,
                &[OPS_STOP],
                OPS_HOLD_REASON,
                crate::audit::KMS_LIMIT_ACTOR,
            )
            .await?;
            Ok((changed, true))
        }
        (false, true) => {
            let changed =
                crate::holds::lift(c, org_id, OPS_HOLD, crate::audit::KMS_LIMIT_ACTOR).await?;
            Ok((changed, others_stop))
        }
        _ => Ok((false, held || others_stop)),
    }
}

/// The material an agent may use on a key, rotating it first when its schedule is due. Inside the bound org.
///
/// Ordinary reads take no row lock, so concurrent uses of one key do not queue. Only when a
/// scheduled rotation is due is the key read again `FOR UPDATE` and checked again, so a rotation
/// happens once however many requests see it due.
pub async fn material_for(
    c: &mut PgConnection,
    kms: Option<&dyn DekWrapper>,
    org_id: Uuid,
    key_id: Uuid,
    agent_id: Uuid,
    version: Option<u32>,
) -> Result<(KmsKeyMaterial, bool), ApiError> {
    let due = |k: &KmsKey| {
        usable(k)
            && k.next_rotation_at
                .is_some_and(|t| t <= OffsetDateTime::now_utc())
    };
    let mut key = read_key(c, key_id, false).await?;
    if due(&key)
        && let Some(kms) = kms
    {
        let locked = read_key(c, key_id, true).await?;
        key = locked;
        if due(&key) {
            key = rotate_locked(c, kms, org_id, &key).await?;
            crate::audit::append(
                c,
                org_id,
                &key_event(
                    kind::KMS_KEY_ROTATED,
                    crate::audit::KMS_ROTATION_ACTOR,
                    org_id,
                    &key,
                    |a| a.int(attr::VERSION, i64::from(key.primary_version)),
                ),
            )
            .await?;
        }
    }
    let ops: Option<Vec<String>> = sql::query_scalar(
        "SELECT operations FROM kms_key_grants \
         WHERE key_id = $1 AND agent_id = $2 AND (expires_at IS NULL OR expires_at > now())",
    )
    .bind(key_id)
    .bind(agent_id)
    .fetch_optional(&mut *c)
    .await?;
    let operations = ops.unwrap_or_default();
    // The limit is a workspace hold: bring it in line with the count (a new month lifts it), then
    // refuse while any live hold stops key operations.
    let limit = ops_limit(c, org_id).await?;
    let (hold_changed, stopped) = ops_hold(c, org_id, limit).await?;
    let operations_limit_reached = usable(&key) && !operations.is_empty() && stopped;
    let versions = if usable(&key) && !operations.is_empty() && !operations_limit_reached {
        let rows = sql::query(
            "SELECT version, wrap_key_id, wrapped_key, sealed_private_key FROM kms_key_versions \
             WHERE key_id = $1 AND (version = $3 OR (version = $4 AND version BETWEEN $2 AND $3)) \
             ORDER BY version",
        )
        .bind(key_id)
        .bind(key.min_version as i32)
        .bind(key.primary_version as i32)
        .bind(version.and_then(|v| i32::try_from(v).ok()).unwrap_or(-1))
        .fetch_all(&mut *c)
        .await?;
        rows.iter()
            .map(|r| {
                Ok(KmsVersionMaterial {
                    version: u32_col(r, "version")?,
                    wrap_key_id: r.try_get("wrap_key_id")?,
                    wrapped_key: B64.encode(r.try_get::<Vec<u8>, _>("wrapped_key")?),
                    sealed_private_key: r
                        .try_get::<Option<Vec<u8>>, _>("sealed_private_key")?
                        .map(|b| B64.encode(b)),
                })
            })
            .collect::<sql::Result<Vec<_>>>()?
    } else {
        Vec::new()
    };
    let public_id = key_public_id(c, key.id).await?;
    Ok((
        KmsKeyMaterial {
            key_id: key.id,
            public_id,
            project_id: key.project_id,
            spec: key.spec,
            state: key.state,
            primary_version: key.primary_version,
            min_version: key.min_version,
            operations,
            operations_limit_reached,
            versions,
        },
        hold_changed,
    ))
}

/// Why the gateway refused or failed an operation. A closed list, so the ledger holds no free text.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, ToSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum KmsUseReason {
    /// The agent has no live grant on the key.
    NoGrant,
    /// The grant does not include the operation.
    OperationNotAllowed,
    /// The key is turned off.
    KeyDisabled,
    /// The key is pending deletion, or deleted.
    KeyPendingDeletion,
    /// The token names a retired version.
    VersionRetired,
    /// The input was malformed, too large or for another key.
    BadInput,
    /// A ciphertext or MAC failed its integrity check.
    Integrity,
    /// The key service could not unwrap the key.
    KeyService,
    /// The workspace used all the key operations its plan allows this month.
    OperationsLimit,
}

impl KmsUseReason {
    pub(super) fn code(self) -> Code {
        match self {
            Self::NoGrant => Code::new("no_grant"),
            Self::OperationNotAllowed => Code::new("operation_not_allowed"),
            Self::KeyDisabled => Code::new("key_disabled"),
            Self::KeyPendingDeletion => Code::new("key_pending_deletion"),
            Self::VersionRetired => Code::new("version_retired"),
            Self::BadInput => Code::new("bad_input"),
            Self::Integrity => Code::new("integrity"),
            Self::KeyService => Code::new("key_service"),
            Self::OperationsLimit => Code::new("operations_limit"),
        }
    }
}

/// `ok`, `denied` or `error`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, ToSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum KmsUseOutcome {
    Ok,
    Denied,
    Error,
}

/// One use of a key by an agent, as the gateway saw it. Ids and codes only.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewKmsUse {
    pub agent_id: Uuid,
    pub key_id: Uuid,
    /// One of the eight operations.
    pub operation: String,
    pub outcome: KmsUseOutcome,
    /// The key version used, when one was.
    #[serde(default)]
    pub key_version: Option<u32>,
    /// Required unless the outcome is `ok`.
    #[serde(default)]
    pub reason: Option<KmsUseReason>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct KmsUseRecorded {
    pub id: Uuid,
    pub seq: u64,
}

#[utoipa::path(
    post,
    path = "/internal/v1/kms/events",
    operation_id = "append_kms_use",
    tag = "internal",
    summary = "Record an agent's use of a key (gateway only)",
    description = "Appends `kms.used` with the agent as actor. The gateway records each operation before it answers, and answers `503` when this fails: no use goes unrecorded.",
    params(("X-Locksmith-Org" = Uuid, Header, description = "The org the agent belongs to")),
    request_body = NewKmsUse,
    responses(
        (status = 201, description = "Appended", body = KmsUseRecorded),
        InternalWriteErrors,
    ),
    security(("service_token" = []))
)]
pub async fn internal_use(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
    ApiJson(input): ApiJson<NewKmsUse>,
) -> Result<(StatusCode, Json<KmsUseRecorded>), ApiError> {
    let op = Operation::parse(&input.operation)
        .ok_or_else(|| ApiError::validation("`operation` is not a KMS operation"))?;
    let (out, reason) = match (input.outcome, input.reason) {
        (KmsUseOutcome::Ok, None) => (outcome::OK, None),
        (KmsUseOutcome::Ok, Some(_)) => {
            return Err(ApiError::validation("an `ok` use takes no `reason`"));
        }
        (_, None) => return Err(ApiError::validation("`reason` is required")),
        (KmsUseOutcome::Denied, Some(r)) => (outcome::DENIED, Some(r)),
        (KmsUseOutcome::Error, Some(r)) => (outcome::ERROR, Some(r)),
    };
    let counts = input.outcome == KmsUseOutcome::Ok;
    let org_id = org.org_id;
    let (a, hold_changed) = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                let project: Option<Uuid> =
                    sql::query_scalar("SELECT project_id FROM kms_keys WHERE id = $1")
                        .bind(input.key_id)
                        .fetch_optional(&mut *c)
                        .await?;
                let mut attrs = Attrs::new().id(attr::KMS_KEY_ID, input.key_id);
                if let Some(p) = project {
                    attrs = attrs.id(attr::PROJECT_ID, p);
                }
                if let Ok(t) = Text::parse(op.as_str()) {
                    attrs = attrs.text(attr::OPERATION, t);
                }
                if let Some(v) = input.key_version {
                    attrs = attrs.int(attr::VERSION, i64::from(v));
                }
                if let Some(r) = reason {
                    attrs = attrs.code(attr::REASON, r.code());
                }
                let event = Event {
                    kind: kind::KMS_USED,
                    actor: Actor::Agent(input.agent_id),
                    target: Some(Target::Agent(input.agent_id)),
                    outcome: out,
                    attrs,
                };
                let a = crate::audit::append(c, org_id, &event).await?;
                let mut hold_changed = false;
                if counts {
                    crate::plans::count_kms_operation(c, org_id).await?;
                    // With no limit there is nothing to place; a hold left from a lower plan is lifted by the
                    // next operation's own check ([`material_for`]).
                    if let Some(limit) = ops_limit(c, org_id).await? {
                        hold_changed = ops_hold(c, org_id, Some(limit)).await?.0;
                    }
                }
                Ok::<_, ApiError>((a, hold_changed))
            })
        })
        .await?;
    if hold_changed {
        state.forget_holds(org_id);
    }
    Ok((
        StatusCode::CREATED,
        Json(KmsUseRecorded {
            id: a.id,
            seq: a.seq,
        }),
    ))
}
