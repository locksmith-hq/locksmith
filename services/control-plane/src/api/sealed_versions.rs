//! Storing versions the gateway sealed (`services/gateway/src/seal_versions.rs`), several secrets at once.
//!
//! For a private build whose gateway makes values itself, such as one that replaces a secret on a schedule: its internal
//! route takes the gateway's sealed versions and calls [`store`] in its own transaction, with what the route records
//! about the run. This API can open none of them.
//!
//! A build that keeps a sealed value in a table of its own, not as a secret's version, has [`check`] and [`material`].

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use ls_audit::Actor;
use serde::Deserialize;
use uuid::Uuid;

use super::internal::{SealKeyMaterial, SecretVersionMaterial};
use super::reseal::{ResealedDek, active_xwing, check as check_wrapped};
use super::version_restore::payload;
use super::versions::{self, Sealed};
use crate::db::sql::{self, PgConnection, Row};
use crate::problem::{ApiError, Kind};

/// One sealed version. Neither blob is secret.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealedVersion {
    pub secret_id: Uuid,
    /// The secret's next version: the blobs are bound to it.
    pub version: u32,
    /// The environment's active X-Wing seal key the data key is sealed to.
    pub key_id: Uuid,
    /// A0-7 `secret-payload` blob, base64.
    pub ciphertext: String,
    /// A0-7 `dek-wrap` blob, base64.
    pub wrapped_dek: String,
}

/// A sealed version that passed [`check`], as it is stored. Neither blob is secret.
pub struct Checked {
    pub ciphertext: Vec<u8>,
    pub wrapped_dek: Vec<u8>,
    /// `seal:<seal key id>`.
    pub key_id: String,
}

/// Whether `v` has the right shape and its data key is sealed to the active key of `environment_id` (the org's id for
/// the workspace's own): a validation error or `409` otherwise.
pub async fn check(
    c: &mut PgConnection,
    environment_id: Uuid,
    v: SealedVersion,
) -> Result<Checked, ApiError> {
    let key = active_xwing(c, environment_id).await?.map(|k| k.key_id);
    checked(key, v)
}

fn checked(active: Option<Uuid>, v: SealedVersion) -> Result<Checked, ApiError> {
    let ciphertext = payload(&v.ciphertext)?;
    let wrapped_dek = check_wrapped(&ResealedDek {
        key_id: v.key_id,
        wrapped_dek: v.wrapped_dek,
    })?;
    if active != Some(v.key_id) {
        return Err(ApiError::conflict(
            "the key is not the environment's active X-Wing seal key",
        ));
    }
    Ok(Checked {
        ciphertext,
        wrapped_dek,
        key_id: format!("seal:{}", v.key_id),
    })
}

/// What the gateway opens version `version` of `id` with, for a value the caller keeps itself; the same answer as the
/// material route's. `404` when the workspace does not have the seal key.
///
/// The caller decides when a value may be opened: only the gateway may be answered with this.
pub async fn material(
    c: &mut PgConnection,
    id: Uuid,
    version: u32,
    sealed: &Checked,
) -> Result<SecretVersionMaterial, ApiError> {
    let key = sql::query(
        "SELECT COALESCE(environment_id, org_id) AS environment_id, wrap_key_id, wrapped_private_key \
         FROM environment_seal_keys WHERE 'seal:' || id::text = $1",
    )
    .bind(&sealed.key_id)
    .fetch_optional(c)
    .await?
    .ok_or_else(ApiError::not_found)?;
    Ok(SecretVersionMaterial {
        secret_id: id,
        version,
        key_id: sealed.key_id.clone(),
        ciphertext: B64.encode(&sealed.ciphertext),
        wrapped_dek: B64.encode(&sealed.wrapped_dek),
        seal_key: Some(SealKeyMaterial {
            environment_id: key.try_get("environment_id")?,
            wrap_key_id: key.try_get("wrap_key_id")?,
            wrapped_key: B64.encode(key.try_get::<Vec<u8>, _>("wrapped_private_key")?),
        }),
    })
}

/// Stores each as its secret's next version, in `actor`'s name, in the caller's transaction. Every secret must be a
/// stored one of `environment_id` whose next version is the one sealed for, and the key the environment's active one:
/// `409` otherwise, and a validation error for a blob of the wrong shape. After an error the caller must roll back, so
/// either all of them are saved or none.
///
/// It asks nobody for approval ([`crate::secret_changes`]): the caller has checked that this write may happen.
pub async fn store(
    c: &mut PgConnection,
    org_id: Uuid,
    actor: Actor,
    environment_id: Uuid,
    mut sealed: Vec<SealedVersion>,
) -> Result<(), ApiError> {
    // One order of locks for every caller.
    sealed.sort_by_key(|v| v.secret_id);
    let key = active_xwing(c, environment_id).await?.map(|k| k.key_id);
    for v in sealed {
        let (secret_id, sealed_for) = (v.secret_id, v.version);
        let sealed = checked(key, v)?;
        let next: Option<i32> = sql::query_scalar(
            "SELECT COALESCE((SELECT max(v.version) FROM secret_versions v \
                              WHERE v.org_id = s.org_id AND v.secret_id = s.id), 0) + 1 \
             FROM secrets s WHERE s.id = $1 AND s.environment_id = $2 AND s.kind = 'standard' FOR UPDATE OF s",
        )
        .bind(secret_id)
        .bind(environment_id)
        .fetch_optional(&mut *c)
        .await?;
        let next = next.ok_or_else(|| {
            ApiError::conflict("a secret is gone or is not a stored secret of the environment")
        })?;
        if u32::try_from(next).map_err(|_| ApiError::bare(Kind::Internal))? != sealed_for {
            return Err(ApiError::conflict("a secret has a newer version"));
        }
        let version = Sealed {
            version: next,
            ciphertext: sealed.ciphertext,
            wrapped_dek: sealed.wrapped_dek,
            key_id: sealed.key_id,
            client_ref: None,
        };
        versions::store(c, org_id, actor, secret_id, version).await?;
    }
    Ok(())
}
