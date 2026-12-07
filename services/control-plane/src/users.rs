//! Users and personal orgs (T1 design decision 6).
//!
//! [`resolve`] turns a verified [`HumanIdentity`] into the user's personal org. A first sign-in
//! creates the org and the `users` row in one transaction; a repeat sign-in only reads. The
//! transaction takes a per-identity advisory lock before creating, so concurrent first requests
//! for the same `(issuer, subject)` produce exactly one user and one org.
//!
//! Identity linking: a new identity whose email the issuer reports as verified joins the
//! personal org of an existing user with the same verified email. Nothing links on an unverified
//! email, and an unverified identity is refused before any row is read or written ([`resolve`]).
//!
//! Only public identity claims are stored or logged here; a token never reaches this module.

use uuid::Uuid;

use crate::audit;
use crate::auth::human::HumanIdentity;
use crate::db::{Database, bind_org, sql};
use crate::problem::ApiError;

/// Name of an auto-created personal org. Renaming is a later change (T6).
pub const PERSONAL_ORG_NAME: &str = "Personal";

/// Whose org a verified identity acts in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedUser {
    pub user_id: Uuid,
    pub org_id: Uuid,
    /// The identity was seen for the first time by this call.
    pub created: bool,
    /// A new personal org was created by this call (false when the identity joined an existing
    /// one by verified email).
    pub org_created: bool,
}

/// Find or create the user for `identity` and return its personal org.
///
/// `403` ([`ApiError::email_verification_required`]) when the identity's email is not verified,
/// before the database is touched: an unverified address may be someone else's, so it gets no
/// user, no org and no link.
pub async fn resolve(db: &Database, identity: &HumanIdentity) -> Result<ResolvedUser, ApiError> {
    if !identity.email_verified {
        record_unverified(db, identity).await;
        return Err(ApiError::email_verification_required());
    }
    let email = identity
        .email
        .as_deref()
        .map(str::trim)
        .filter(|e| !e.is_empty());
    let issuer = identity.issuer.clone();
    let subject = identity.subject.clone();
    let email_owned = email.map(str::to_owned);
    db.with_login(&identity.issuer, &identity.subject, email, move |c| {
        Box::pin(async move { resolve_in_tx(c, &issuer, &subject, email_owned.as_deref()).await })
    })
    .await
}

/// The role of `user_id` in `org_id`, or `None` without a membership (T6 design decision 7). No
/// org is bound: the transaction-local `app.login_user` shows exactly that user's own membership
/// rows, so an org the user is not in cannot be told from one that does not exist.
pub async fn role_in(
    db: &Database,
    user_id: Uuid,
    org_id: Uuid,
) -> Result<Option<String>, ApiError> {
    db.without_org(move |c| {
        Box::pin(async move {
            sql::query("SELECT set_config('app.login_user', $1, true)")
                .bind(user_id.to_string())
                .execute(&mut *c)
                .await?;
            let role = sql::query_scalar(
                "SELECT role FROM memberships WHERE org_id = $1 AND user_id = $2",
            )
            .bind(org_id)
            .bind(user_id)
            .fetch_optional(c)
            .await?;
            Ok(role)
        })
    })
    .await
}

/// The org whose public id is `public_id` (the `X-Locksmith-Org` header), when `user_id` may act in it: their
/// personal org, or an org they are a member of (migration 0024 shows those orgs to `app.login_user`). `None`
/// otherwise, the same as an org that does not exist.
pub async fn org_by_public_id(
    db: &Database,
    user_id: Uuid,
    personal_org: Uuid,
    public_id: String,
) -> Result<Option<Uuid>, ApiError> {
    db.with_org(personal_org, move |c| {
        Box::pin(async move {
            sql::query("SELECT set_config('app.login_user', $1, true)")
                .bind(user_id.to_string())
                .execute(&mut *c)
                .await?;
            let id = sql::query_scalar(
                "SELECT id FROM orgs WHERE public_id = $1 AND deleted_at IS NULL",
            )
            .bind(public_id)
            .fetch_optional(c)
            .await?;
            Ok(id)
        })
    })
    .await
}

/// Ledger a refusal for an identity that already has a user (an org to attribute it to). An
/// identity with no user has no org chain to write to and gets no row at all. Best effort: the
/// refusal stands whether or not the event could be written.
async fn record_unverified(db: &Database, identity: &HumanIdentity) {
    let issuer = identity.issuer.clone();
    let subject = identity.subject.clone();
    let result = db
        .with_login(&identity.issuer, &identity.subject, None, move |c| {
            Box::pin(async move {
                let Some((user_id, org_id, _)) = find(c, &issuer, &subject).await? else {
                    return Ok::<_, ApiError>(());
                };
                bind_org(c, org_id).await?;
                let event = audit::auth_verify_failed(
                    user_id,
                    org_id,
                    &issuer,
                    ls_audit::Code::new("email_unverified"),
                );
                audit::append(c, org_id, &event).await?;
                Ok(())
            })
        })
        .await;
    if result.is_err() {
        tracing::warn!("could not record auth.verify_failed");
    }
}

async fn find(
    c: &mut sql::PgConnection,
    issuer: &str,
    subject: &str,
) -> sql::Result<Option<(Uuid, Uuid, Option<String>)>> {
    sql::query_as("SELECT id, personal_org_id, email FROM users WHERE issuer = $1 AND subject = $2")
        .bind(issuer)
        .bind(subject)
        .fetch_optional(c)
        .await
}

async fn resolve_in_tx(
    c: &mut sql::PgConnection,
    issuer: &str,
    subject: &str,
    email: Option<&str>,
) -> Result<ResolvedUser, ApiError> {
    if let Some(found) = find(c, issuer, subject).await? {
        return known(c, found, email).await;
    }

    // Serialise first sign-ins of one identity: the loser waits here, then finds the winner's
    // committed row. The unique `(issuer, subject)` key is the backstop (a violation is a `409`).
    sql::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!("user:{}:{issuer}{subject}", issuer.len()))
        .execute(&mut *c)
        .await?;
    if let Some(found) = find(c, issuer, subject).await? {
        return known(c, found, email).await;
    }

    // Link by verified email: join the personal org of an existing user with the same address.
    let linked: Option<Uuid> = match email {
        Some(email) => {
            sql::query_scalar(
                "SELECT personal_org_id FROM users \
                 WHERE email_verified AND lower(email) = lower($1) \
                 ORDER BY created_at, id LIMIT 1",
            )
            .bind(email)
            .fetch_optional(&mut *c)
            .await?
        }
        None => None,
    };
    let org_id = linked.unwrap_or_else(Uuid::now_v7);
    bind_org(c, org_id).await?;
    if linked.is_none() {
        sql::query("INSERT INTO orgs (id, name) VALUES ($1, $2)")
            .bind(org_id)
            .bind(PERSONAL_ORG_NAME)
            .execute(&mut *c)
            .await?;
    }
    let user_id: Uuid = sql::query_scalar(
        "INSERT INTO users (issuer, subject, email, email_verified, personal_org_id) \
         VALUES ($1, $2, $3, true, $4) RETURNING id",
    )
    .bind(issuer)
    .bind(subject)
    .bind(email)
    .bind(org_id)
    .fetch_one(&mut *c)
    .await?;
    // As the 0023 backfill does for older users: every user is an owner of their personal org.
    sql::query("INSERT INTO memberships (org_id, user_id, role) VALUES ($1, $2, 'owner')")
        .bind(org_id)
        .bind(user_id)
        .execute(&mut *c)
        .await?;
    if linked.is_none() {
        let event = audit::org_personal_created(user_id, org_id, issuer);
        audit::append(c, org_id, &event).await?;
    }
    Ok(ResolvedUser {
        user_id,
        org_id,
        created: true,
        org_created: linked.is_none(),
    })
}

/// A known identity: bind its org and keep its email claim current. A token without an email
/// claim (an access token from an issuer that puts it only in the ID token) keeps the stored one:
/// the console and agent names show it ("Claude Code (dana@acme.example)").
async fn known(
    c: &mut sql::PgConnection,
    (user_id, org_id, stored_email): (Uuid, Uuid, Option<String>),
    email: Option<&str>,
) -> Result<ResolvedUser, ApiError> {
    if email.is_some() && stored_email.as_deref() != email {
        bind_org(c, org_id).await?;
        sql::query("UPDATE users SET email = $1, email_verified = true WHERE id = $2")
            .bind(email)
            .bind(user_id)
            .execute(c)
            .await?;
    }
    Ok(ResolvedUser {
        user_id,
        org_id,
        created: false,
        org_created: false,
    })
}
