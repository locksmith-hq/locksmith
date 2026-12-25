//! Secret scanning: the key a workspace's fingerprints are made with.
//!
//! A repository's own CI job scans it with `smith scan` and reports where a key is, with a fingerprint in place of the
//! key: HMAC-SHA-256 under a random key of the workspace. The key is stored sealed under
//! [`AgentTokenSigner::account_key`], so nobody can test a guess against a copy of the database, and a job gets one derived
//! from it for its own repository ([`source_key`]), which tells nothing about another repository's findings.
//!
//! While the account key is being replaced a key sealed under the old one still opens and is sealed again then
//! ([`reseal_all`] does it for every workspace).

use std::sync::Arc;

use ls_crypto::aead::{self, Aad, Sealed};
use ls_crypto::{SecretKey32, kdf};
use uuid::Uuid;

use crate::agent_token::AgentTokenSigner;
use crate::db::Database;
use crate::db::sql::{self, PgConnection};
use crate::problem::{ApiError, Kind};

/// How many workspaces [`reseal_all`] reads at a time.
const RESEAL_PAGE: i32 = 500;

fn aad(org_id: Uuid) -> Aad {
    Aad::new()
        .field(b"locksmith.scan-key.v1")
        .field(org_id.as_bytes())
}

fn seal(under: &SecretKey32, org_id: Uuid, key: &SecretKey32) -> Result<Vec<u8>, ApiError> {
    let sealed = aead::seal(under, key.expose(), &aad(org_id))
        .map_err(|_| ApiError::bare(Kind::Internal))?;
    let mut out = sealed.nonce.to_vec();
    out.extend_from_slice(&sealed.ct);
    Ok(out)
}

fn open(under: &SecretKey32, org_id: Uuid, stored: &[u8]) -> Option<SecretKey32> {
    let (nonce, ct) = stored.split_first_chunk::<12>()?;
    let sealed = Sealed {
        nonce: *nonce,
        ct: ct.to_vec(),
    };
    let plain = aead::open(under, &sealed, &aad(org_id)).ok()?;
    Some(SecretKey32::from_bytes(plain.expose().try_into().ok()?))
}

/// The workspace's key: `None` when it has none, or one that no key of this server opens.
pub(crate) async fn key(
    c: &mut PgConnection,
    signer: &AgentTokenSigner,
    org_id: Uuid,
) -> Result<Option<SecretKey32>, ApiError> {
    let stored: Option<Vec<u8>> =
        sql::query_scalar("SELECT sealed_key FROM scan_settings WHERE org_id = $1")
            .bind(org_id)
            .fetch_optional(&mut *c)
            .await?;
    let Some(stored) = stored else {
        return Ok(None);
    };
    for (n, under) in signer.account_keys().enumerate() {
        let Some(found) = open(under, org_id, &stored) else {
            continue;
        };
        if n > 0 {
            // Only over the value it was read from: two callers may do this at once.
            sql::query(
                "UPDATE scan_settings SET sealed_key = $2 WHERE org_id = $1 AND sealed_key = $3",
            )
            .bind(org_id)
            .bind(seal(signer.account_key(), org_id, &found)?)
            .bind(&stored)
            .execute(&mut *c)
            .await?;
        }
        return Ok(Some(found));
    }
    tracing::warn!(org_id = %org_id, "scan fingerprint material not readable with this server's key");
    Ok(None)
}

/// Gives the workspace its row of settings, with a key, unless it has one.
pub(crate) async fn ensure_settings(
    c: &mut PgConnection,
    signer: &AgentTokenSigner,
    org_id: Uuid,
) -> Result<(), ApiError> {
    let new = SecretKey32::random().map_err(|_| ApiError::bare(Kind::Internal))?;
    sql::query(
        "INSERT INTO scan_settings (org_id, sealed_key) VALUES ($1, $2) ON CONFLICT (org_id) DO NOTHING",
    )
    .bind(org_id)
    .bind(seal(signer.account_key(), org_id, &new)?)
    .execute(&mut *c)
    .await?;
    Ok(())
}

/// Gives the workspace a key that opens, or refuses. A key this server cannot open may still be good: another server
/// can already have the new account key while the old one is being replaced. So it is made anew only when no source is
/// left whose findings it would orphan.
pub(crate) async fn ensure_key(
    c: &mut PgConnection,
    signer: &AgentTokenSigner,
    org_id: Uuid,
) -> Result<(), ApiError> {
    ensure_settings(c, signer, org_id).await?;
    if key(c, signer, org_id).await?.is_some() {
        return Ok(());
    }
    let new = SecretKey32::random().map_err(|_| ApiError::bare(Kind::Internal))?;
    let replaced = sql::query(
        "UPDATE scan_settings SET sealed_key = $2 WHERE org_id = $1 AND NOT EXISTS (SELECT 1 FROM scan_sources)",
    )
    .bind(org_id)
    .bind(seal(signer.account_key(), org_id, &new)?)
    .execute(&mut *c)
    .await?
    .rows_affected();
    if replaced == 0 {
        return Err(not_readable());
    }
    Ok(())
}

/// The workspace has a key and this server cannot open it.
pub(crate) fn not_readable() -> ApiError {
    ApiError::new(
        Kind::Unavailable,
        "this server cannot read the workspace's scanning key: try again in a few minutes, and if that does not help, \
         remove every repository under Security > Sources and add them again",
    )
}

/// The key a job of `source_id` makes its fingerprints with.
pub(crate) fn source_key(workspace: &SecretKey32, source_id: Uuid) -> SecretKey32 {
    kdf::hkdf(
        workspace.expose(),
        &format!("locksmith.scan-source.v1/{source_id}"),
    )
}

/// Seals every workspace's key that is still under an account key being replaced under the current one. An error means
/// the old key must stay. Safe to repeat.
pub(crate) async fn reseal_all(
    db: &Database,
    signer: &Arc<AgentTokenSigner>,
) -> Result<(), ApiError> {
    let mut after = Uuid::nil();
    let mut failed = None;
    loop {
        let orgs: Vec<Uuid> = db
            .with_account(Uuid::nil(), move |c| {
                Box::pin(async move {
                    Ok::<_, ApiError>(
                        sql::query_scalar("SELECT scan_key_orgs($1, $2)")
                            .bind(after)
                            .bind(RESEAL_PAGE)
                            .fetch_one(c)
                            .await?,
                    )
                })
            })
            .await?;
        let Some(last) = orgs.last() else {
            return failed.map_or(Ok(()), Err);
        };
        after = *last;
        for org_id in orgs {
            let signer = signer.clone();
            let moved = db
                .with_org(org_id, move |c| {
                    Box::pin(async move { key(c, &signer, org_id).await.map(|_| ()) })
                })
                .await;
            if let Err(e) = moved {
                failed = Some(e);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_opens_only_for_its_workspace_and_under_the_key_that_sealed_it() {
        let under = SecretKey32::from_bytes([1; 32]);
        let (org, other) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let stored = seal(&under, org, &SecretKey32::from_bytes([9; 32])).unwrap();
        assert_eq!(stored.len(), 60);
        assert_eq!(open(&under, org, &stored).unwrap().expose(), &[9; 32]);
        assert!(open(&under, other, &stored).is_none());
        assert!(open(&SecretKey32::from_bytes([2; 32]), org, &stored).is_none());
        assert!(open(&under, org, &stored[..8]).is_none());
    }

    #[test]
    fn each_source_has_a_key_of_its_own() {
        let key = SecretKey32::from_bytes([9; 32]);
        let one = source_key(&key, Uuid::from_u128(1));
        assert_eq!(one.expose(), source_key(&key, Uuid::from_u128(1)).expose());
        assert_ne!(one.expose(), source_key(&key, Uuid::from_u128(2)).expose());
        assert_ne!(one.expose(), key.expose());
    }
}
