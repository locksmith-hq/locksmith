//! Storing versions the gateway sealed (`services/gateway/src/seal_versions.rs`), several secrets at once.
//!
//! For a private build whose gateway makes values itself, such as one that replaces a secret on a schedule: its internal
//! route takes the gateway's sealed versions and calls [`store`] in its own transaction, with what the route records
//! about the run. This API can open none of them.

use ls_audit::Actor;
use serde::Deserialize;
use uuid::Uuid;

use super::reseal::{ResealedDek, active_xwing, check as check_wrapped};
use super::version_restore::payload;
use super::versions::{self, Sealed};
use crate::db::sql::{self, PgConnection};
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
        let ciphertext = payload(&v.ciphertext)?;
        let wrapped_dek = check_wrapped(&ResealedDek {
            key_id: v.key_id,
            wrapped_dek: v.wrapped_dek,
        })?;
        if key != Some(v.key_id) {
            return Err(ApiError::conflict(
                "the key is not the environment's active X-Wing seal key",
            ));
        }
        let next: Option<i32> = sql::query_scalar(
            "SELECT COALESCE((SELECT max(v.version) FROM secret_versions v \
                              WHERE v.org_id = s.org_id AND v.secret_id = s.id), 0) + 1 \
             FROM secrets s WHERE s.id = $1 AND s.environment_id = $2 AND s.kind = 'standard' FOR UPDATE OF s",
        )
        .bind(v.secret_id)
        .bind(environment_id)
        .fetch_optional(&mut *c)
        .await?;
        let next = next.ok_or_else(|| {
            ApiError::conflict("a secret is gone or is not a stored secret of the environment")
        })?;
        if u32::try_from(next).map_err(|_| ApiError::bare(Kind::Internal))? != v.version {
            return Err(ApiError::conflict("a secret has a newer version"));
        }
        let version = Sealed {
            version: next,
            ciphertext,
            wrapped_dek,
            key_id: format!("seal:{}", v.key_id),
            client_ref: None,
        };
        versions::store(c, org_id, actor, v.secret_id, version).await?;
    }
    Ok(())
}
