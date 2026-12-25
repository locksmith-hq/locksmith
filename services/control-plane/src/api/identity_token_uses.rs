//! Which platform identity tokens a workspace has already taken, by digest, in `identity_token_uses`: kept in the
//! database, so a token spent on one instance is spent on every other.

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::auth::external::LEEWAY_SECS;
use crate::db::sql::{self, PgConnection};
use crate::problem::ApiError;

/// How much longer than it verifies an identity token is remembered: the database's clock may be ahead of this server's.
const CLOCK_MARGIN_SECS: i64 = 300;

/// What to remember of a verified identity token: a digest of its issuer and `jti`, and when it stops verifying.
/// `None` without a `jti`.
pub(super) fn of(issuer: &str, claims: &Map<String, Value>) -> Option<([u8; 32], i64)> {
    let jti = claims.get("jti")?.as_str().filter(|j| !j.is_empty())?;
    let exp = claims.get("exp")?.as_i64()?;
    let mut h = Sha256::new();
    h.update(issuer.as_bytes());
    h.update([0]);
    h.update(jti.as_bytes());
    let ends = exp.saturating_add(i64::try_from(LEEWAY_SECS).ok()? + CLOCK_MARGIN_SECS);
    Some((h.finalize().into(), ends))
}

/// Whether nobody used this identity token before. Two sign-ins at once wait for each other on the primary key.
pub(super) async fn first_use(
    c: &mut PgConnection,
    org_id: Uuid,
    digest: [u8; 32],
    ends: i64,
) -> Result<bool, ApiError> {
    sql::query("DELETE FROM identity_token_uses WHERE expires_at < now()")
        .execute(&mut *c)
        .await?;
    let added = sql::query(
        "INSERT INTO identity_token_uses (org_id, digest, expires_at) \
         VALUES ($1, $2, to_timestamp($3)) ON CONFLICT DO NOTHING",
    )
    .bind(org_id)
    .bind(&digest[..])
    .bind(ends as f64)
    .execute(&mut *c)
    .await?;
    Ok(added.rows_affected() == 1)
}
